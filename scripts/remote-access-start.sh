#!/bin/sh
# 다른 기기에서 AegisLoop 에 접속할 수 있도록 호스트에 원격 접속 포워더를 띄운다.
#
#   ./scripts/remote-access-start.sh        포워더 시작(이미 떠 있으면 상태만 보여 준다)
#   ./scripts/remote-access-stop.sh         포워더 정지
#
# 포워더를 띄워도 바로 접속되지는 않는다. 화면의 시스템 → 접속 허용 IP 에 등록한 주소만 통과한다.
# 접속 주소는 https://<이 기기의 IP>:8790/ 이다. 인증서는 처음 켤 때 이 기기에서 직접 만든 것이라
# 브라우저가 처음 한 번 경고한다. 아래 출력의 지문이 브라우저가 보여 주는 인증서 지문과 같은지 확인한다.
#
# 한 번 켜 두면 ./scripts/local-start.sh 가 서버를 다시 띄울 때 포워더도 같은 설정으로 다시 띄운다.
# remote-access-stop.sh 로 멈추면 다시 띄우지 않는다.
#
# 바꿀 수 있는 값(환경 변수):
#   ARTEX_REMOTE_PORT        다른 기기가 접속할 포트 (기본 8790)
#   ARTEX_REMOTE_BIND        받을 주소 (기본 0.0.0.0 = 모든 네트워크 인터페이스)
#   ARTEX_REMOTE_TLS         1 이면 HTTPS, 0 이면 암호화하지 않은 HTTP (기본 1)
#   ARTEX_LOCAL_REMOTE_PORT  서버의 원격 접속 리스너를 게시한 호스트 포트 (기본 8789)
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
pid_file=.local-runtime/remote-access.pid
log_file=.local-runtime/remote-access.log
state_file=.local-runtime/remote-access.conf
tls_dir=.local-runtime/remote-access-tls
cert_days=825

# --resume: 전에 켜 둔 설정으로 다시 띄운다(local-start.sh 가 쓴다). 켜 둔 적이 없으면 아무것도 하지 않는다.
resume=false
[ "${1:-}" = --resume ] && resume=true
saved() {
  # 설정 파일에서 값 하나를 읽는다. 숫자·점·콜론만 받아, 파일이 바뀌었더라도 명령으로 실행되지 않게 한다.
  sed -n "s/^$1=\\([0-9A-Fa-f.:]*\\)\$/\\1/p" "$state_file" 2>/dev/null | head -n 1
}
if [ "$resume" = true ]; then
  [ -f "$state_file" ] || exit 0
  port=$(saved port)
  bind=$(saved bind)
  tls=$(saved tls)
  upstream_port=$(saved upstream_port)
fi
port=${port:-${ARTEX_REMOTE_PORT:-8790}}
bind=${bind:-${ARTEX_REMOTE_BIND:-0.0.0.0}}
tls=${tls:-${ARTEX_REMOTE_TLS:-1}}
upstream_port=${upstream_port:-${ARTEX_LOCAL_REMOTE_PORT:-8789}}
case "$tls" in
  1) scheme=https ;;
  0) scheme=http ;;
  *) printf 'ARTEX_REMOTE_TLS 는 1 또는 0 이어야 합니다.\n' >&2; exit 1 ;;
esac

addresses() {
  if [ "$bind" != 0.0.0.0 ]; then
    printf '%s\n' "$bind"
  elif command -v ifconfig >/dev/null 2>&1; then
    ifconfig | awk '$1 == "inet" && $2 != "127.0.0.1" { sub(/^addr:/, "", $2); print $2 }'
  else
    hostname -I 2>/dev/null | tr ' ' '\n' | grep . || true
  fi
}
alive() {
  [ -s "$pid_file" ] || return 1
  pid=$(cat "$pid_file")
  ps -p "$pid" -o command= 2>/dev/null | grep -q 'remote-access-forwarder\.py'
}
running_scheme() {
  # 실행 중인 포워더가 HTTPS 로 받는지는 실행 인자로 안다.
  if ps -p "$(cat "$pid_file")" -o command= 2>/dev/null | grep -q -- '--cert'; then
    printf 'https'
  else
    printf 'http'
  fi
}
fingerprint() {
  openssl x509 -in "$tls_dir/cert.pem" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'
}
show() {
  printf '다른 기기에서 접속할 주소:\n'
  addresses | while read -r ip; do printf '  %s://%s:%s/\n' "$1" "$ip" "$port"; done
  if [ "$1" = https ]; then
    printf '인증서 지문(SHA-256): %s\n' "$(fingerprint)"
    printf '브라우저가 처음 접속할 때 경고합니다. 인증서 보기에서 위 지문과 같은지 확인한 뒤 계속하세요.\n'
  else
    printf '통신이 암호화되지 않습니다. 믿을 수 있는 내부망에서만 쓰세요.\n'
  fi
  printf '허용할 주소는 화면의 시스템 → 접속 허용 IP 에서 등록합니다(서버가 있는 기기에서: http://127.0.0.1:%s/system/access).\n' "${ARTEX_LOCAL_PORT:-8787}"
}
make_certificate() {
  # 이 기기에서만 쓰는 인증서를 만든다. 이름에는 지금 이 기기의 주소들을 넣는다.
  command -v openssl >/dev/null 2>&1 || {
    printf 'openssl 이 없어 인증서를 만들 수 없습니다. 설치하거나 ARTEX_REMOTE_TLS=0 으로 실행하세요.\n' >&2
    exit 1
  }
  mkdir -p "$tls_dir"
  names='DNS:localhost,IP:127.0.0.1'
  host=$(hostname 2>/dev/null || true)
  case "$host" in
    '' | *[!A-Za-z0-9.-]*) ;;
    *) names="$names,DNS:$host" ;;
  esac
  for ip in $(addresses); do
    case "$ip" in
      *[!0-9.]*) ;;
      *) names="$names,IP:$ip" ;;
    esac
  done
  config="$tls_dir/openssl.cnf"
  {
    printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
    printf '[dn]\nCN=AegisLoop remote access\n'
    printf '[ext]\nsubjectAltName=%s\nbasicConstraints=critical,CA:FALSE\n' "$names"
    printf 'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n'
  } >"$config"
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days "$cert_days" -config "$config" \
    -keyout "$tls_dir/key.pem.new" -out "$tls_dir/cert.pem.new" >/dev/null 2>&1 || {
    rm -f "$tls_dir/key.pem.new" "$tls_dir/cert.pem.new"
    printf '인증서를 만들지 못했습니다.\n' >&2
    exit 1
  }
  mv "$tls_dir/key.pem.new" "$tls_dir/key.pem"
  mv "$tls_dir/cert.pem.new" "$tls_dir/cert.pem"
  rm -f "$config"
  printf '이 기기에서 쓸 인증서를 만들었습니다 (%s, %s일 동안 유효).\n' "$tls_dir/cert.pem" "$cert_days"
}

if alive; then
  [ "$resume" = true ] && exit 0
  printf '원격 접속 포워더가 이미 실행 중입니다 (pid %s).\n' "$(cat "$pid_file")"
  show "$(running_scheme)"
  exit 0
fi
# 서버의 원격 접속 리스너가 열려 있는지 본다. 헤더 없이 접속하면 서버는 응답 없이 끊으므로 연결 여부만 확인한다.
if ! python3 -I -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3).close()' "$upstream_port" 2>/dev/null; then
  printf '서버의 원격 접속 리스너(127.0.0.1:%s)에 닿지 않습니다. 먼저 ./scripts/local-start.sh 를 실행하세요.\n' "$upstream_port" >&2
  exit 1
fi
mkdir -p .local-runtime
if [ "$tls" = 1 ]; then
  # 인증서가 없거나 한 달 안에 끝나면 새로 만든다. 새로 만들면 브라우저가 다시 한 번 경고한다.
  if [ ! -s "$tls_dir/cert.pem" ] || [ ! -s "$tls_dir/key.pem" ] ||
    ! openssl x509 -in "$tls_dir/cert.pem" -noout -checkend 2592000 >/dev/null 2>&1; then
    make_certificate
  fi
  set -- --cert "$tls_dir/cert.pem" --key "$tls_dir/key.pem"
else
  set --
fi
python3 -I scripts/remote-access-forwarder.py --daemon \
  --listen "$bind:$port" --upstream "127.0.0.1:$upstream_port" \
  --log "$log_file" --pid "$pid_file" "$@"
attempt=0
until alive; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ]; then
    printf '포워더가 뜨지 않았습니다. %s 를 확인하세요.\n' "$log_file" >&2
    exit 1
  fi
  sleep 0.2
done
# 켜 둔 설정을 남긴다. local-start.sh 가 서버를 다시 띄울 때 이 설정으로 포워더를 다시 띄운다.
printf 'port=%s\nbind=%s\ntls=%s\nupstream_port=%s\n' "$port" "$bind" "$tls" "$upstream_port" >"$state_file"
printf '원격 접속 포워더를 시작했습니다 (pid %s, 로그 %s).\n' "$(cat "$pid_file")" "$log_file"
show "$scheme"
