#!/bin/sh
# 다른 기기에서 AegisLoop 에 접속할 수 있도록 원격 접속 포워더를 띄운다.
# 서버에 설치해 두고 팀의 PC 에서 접속해 쓰는 경우를 위한 것이다.
#
#   ./scripts/remote-access-start.sh        포워더 시작(이미 떠 있으면 상태만 보여 준다)
#   ./scripts/remote-access-stop.sh         포워더 정지
#
# 포워더는 기본으로 앱과 같은 compose 스택(artex-local)의 remote-access 서비스로 뜬다. 한 번 켜 두면
# Docker 가 다시 시작될 때 함께 올라오고, local-start.sh 가 스택을 다시 띄울 때도 함께 뜬다.
#
# 포워더를 띄워도 바로 접속되지는 않는다. 화면의 시스템 → 접속 허용 IP 에 등록한 주소만 통과한다.
# 접속 주소는 https://<서버 주소>:8790/ 이다. 인증서는 처음 켤 때 이 기기에서 직접 만든 것이라
# 브라우저가 처음 한 번 경고한다. 아래 출력의 지문이 브라우저가 보여 주는 인증서 지문과 같은지 확인한다.
#
# 접속 주소가 보이는 환경과 보이지 않는 환경:
#   - Linux 의 Docker Engine: 컨테이너에 접속한 기기의 실제 주소가 보인다. 허용 목록이 기기 단위로 동작한다.
#   - Docker Desktop(macOS·Windows), rootless Docker: 출발지가 내부 주소 하나로 바뀐다. 기기별로 막을 수
#     없고, 그 주소를 허용하면 이 포트에 닿는 모든 기기가 통과한다. 이때는 ARTEX_REMOTE_MODE=host 로
#     포워더를 호스트에서 실행한다.
#
# 바꿀 수 있는 값(환경 변수). 주지 않으면 켜 둔 설정을, 켜 둔 것이 없으면 기본값을 쓴다:
#   ARTEX_REMOTE_MODE        container 면 컨테이너, host 면 호스트 프로세스 (기본 container)
#   ARTEX_REMOTE_PORT        다른 기기가 접속할 포트 (기본 8790)
#   ARTEX_REMOTE_BIND        받을 주소 (기본 0.0.0.0 = 모든 네트워크 인터페이스)
#   ARTEX_REMOTE_TLS         1 이면 HTTPS, 0 이면 암호화하지 않은 HTTP (기본 1)
#   ARTEX_REMOTE_HOSTNAMES   인증서에 더 넣을 서버 이름·주소, 쉼표로 구분 (예: aegis.corp.example,10.0.0.5)
#   ARTEX_REMOTE_RENEW_CERT  1 이면 인증서를 새로 만든다(서버 이름·주소가 바뀌었을 때)
#   ARTEX_LOCAL_REMOTE_PORT  호스트 방식에서 서버의 원격 접속 리스너를 게시한 호스트 포트 (기본 8789)
#
# 직접 받은 인증서를 쓰려면 .local-runtime/remote-access-tls/ 에 cert.pem 과 key.pem 을 둔다.
# 이 스크립트가 만든 인증서가 아니면 새로 만들지 않는다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
. scripts/local-env.sh
local_env_load
. scripts/remote-access-env.sh
pid_file=.local-runtime/remote-access.pid
log_file=.local-runtime/remote-access.log
state_file=$remote_access_state
tls_dir=.local-runtime/remote-access-tls
cert_days=825
cert_name='AegisLoop remote access'

# --resume: 호스트 방식으로 켜 둔 설정으로 다시 띄운다(local-start.sh 가 쓴다). 컨테이너 방식은 스택과 함께 뜬다.
resume=false
[ "${1:-}" = --resume ] && resume=true
if [ "$resume" = true ]; then
  [ -f "$state_file" ] || exit 0
  remote_access_container_enabled && exit 0
  port=$(remote_access_saved port)
  bind=$(remote_access_saved bind)
  tls=$(remote_access_saved tls)
  upstream_port=$(remote_access_saved upstream_port)
  mode=host
fi
# 주지 않은 값은 켜 둔 설정을 따른다. 켜 둔 것이 없으면 기본값이다.
saved_mode=
case "$(remote_access_saved container)" in
  1) saved_mode=container ;;
  0) saved_mode=host ;;
esac
saved_port=$(remote_access_saved port)
saved_bind=$(remote_access_saved bind)
saved_tls=$(remote_access_saved tls)
mode=${mode:-${ARTEX_REMOTE_MODE:-${saved_mode:-container}}}
port=${port:-${ARTEX_REMOTE_PORT:-${saved_port:-8790}}}
bind=${bind:-${ARTEX_REMOTE_BIND:-${saved_bind:-0.0.0.0}}}
tls=${tls:-${ARTEX_REMOTE_TLS:-${saved_tls:-1}}}
upstream_port=${upstream_port:-${ARTEX_LOCAL_REMOTE_PORT:-8789}}
case "$tls" in
  1) scheme=https ;;
  0) scheme=http ;;
  *) printf 'ARTEX_REMOTE_TLS 는 1 또는 0 이어야 합니다.\n' >&2; exit 1 ;;
esac
case "$mode" in
  container | host) ;;
  *) printf 'ARTEX_REMOTE_MODE 는 container 또는 host 여야 합니다.\n' >&2; exit 1 ;;
esac
case "$port" in
  '' | *[!0-9]*) printf 'ARTEX_REMOTE_PORT 는 숫자여야 합니다.\n' >&2; exit 1 ;;
esac
case "$bind" in
  '' | *[!0-9A-Fa-f.:]*) printf 'ARTEX_REMOTE_BIND 는 IP 주소여야 합니다.\n' >&2; exit 1 ;;
esac

addresses() {
  if [ "$bind" != 0.0.0.0 ]; then
    printf '%s\n' "$bind"
  else
    local_env_addresses
  fi
}
host_alive() {
  [ -s "$pid_file" ] || return 1
  pid=$(cat "$pid_file")
  ps -p "$pid" -o command= 2>/dev/null | grep -q 'remote-access-forwarder\.py'
}
compose() {
  # 앱과 같은 스택에서 remote-access 서비스만 다룬다. 앱 컨테이너는 건드리지 않는다.
  docker compose --env-file .env.local -f docker-compose.local.yml --profile remote-access "$@"
}
container_id() {
  command -v docker >/dev/null 2>&1 && [ -s .env.local ] || return 0
  compose ps -q remote-access 2>/dev/null || true
}
container_alive() {
  id=$(container_id)
  [ -n "$id" ] && [ "$(docker inspect --format '{{.State.Running}}' "$id" 2>/dev/null || true)" = true ]
}
container_name() {
  docker inspect --format '{{.Name}}' "$(container_id)" 2>/dev/null | sed 's#^/##'
}
listening() {
  python3 -I -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3).close()' "$1" 2>/dev/null
}
fingerprint() {
  openssl x509 -in "$tls_dir/cert.pem" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'
}
masked_addresses() {
  # Docker Desktop 의 가상 머신은 커널 이름에 linuxkit 이 들어간다. 그 안의 컨테이너와 rootless Docker 의
  # 컨테이너에는 실제 접속 주소가 보이지 않는다.
  docker info --format '{{.KernelVersion}} {{.OperatingSystem}} {{.SecurityOptions}}' 2>/dev/null |
    grep -qi -e linuxkit -e 'docker desktop' -e rootless
}
show() {
  # $1 = container | host, $2 = https | http
  printf '다른 기기에서 접속할 주소:\n'
  addresses | while read -r ip; do printf '  %s://%s:%s/\n' "$2" "$ip" "$port"; done
  if [ "$2" = https ]; then
    printf '인증서 지문(SHA-256): %s\n' "$(fingerprint)"
    printf '브라우저가 처음 접속할 때 경고합니다. 인증서 보기에서 위 지문과 같은지 확인한 뒤 계속하세요.\n'
  else
    printf '통신이 암호화되지 않습니다. 믿을 수 있는 내부망에서만 쓰세요.\n'
  fi
  printf '허용할 주소는 화면의 시스템 → 접속 허용 IP 에서 등록합니다(서버가 있는 기기에서: http://127.0.0.1:%s/system/access).\n' "${ARTEX_LOCAL_PORT:-8787}"
  if [ "$1" = container ] && masked_addresses; then
    printf '주의: 이 기기의 Docker(Docker Desktop 또는 rootless)는 접속한 기기의 주소를 내부 주소 하나로 바꿉니다.\n'
    printf '      기기별로 허용·차단할 수 없습니다. Linux 서버의 Docker Engine 에서는 이 제한이 없습니다.\n'
    printf '      이 기기에서 기기별로 막으려면 ARTEX_REMOTE_MODE=host 로 다시 실행하세요.\n'
  fi
}
certificate_names() {
  # 인증서에 넣을 이름. 이 기기의 주소들에 ARTEX_REMOTE_HOSTNAMES 로 준 서버 이름·주소를 더한다.
  names='DNS:localhost,IP:127.0.0.1'
  host=$(hostname 2>/dev/null || true)
  # 쉼표로 나눈 항목 안의 공백은 밑줄로 바꿔, 잘못 쓴 이름이 둘로 쪼개져 통과하지 않게 한다.
  extra=$(printf '%s' "${ARTEX_REMOTE_HOSTNAMES:-}" | sed 's/ *, */,/g; s/^ *//; s/ *$//' | tr ' ,' '_ ')
  for name in $host $(addresses) $extra; do
    case "$name" in
      '' | *[!A-Za-z0-9.:-]*) printf '인증서에 넣을 수 없는 이름을 건너뜁니다: %s\n' "$name" >&2 ;;
      *[!0-9.]*)
        case "$name" in
          *:*) names="$names,IP:$name" ;;
          *) names="$names,DNS:$name" ;;
        esac
        ;;
      *) names="$names,IP:$name" ;;
    esac
  done
  printf '%s' "$names"
}
make_certificate() {
  command -v openssl >/dev/null 2>&1 || {
    printf 'openssl 이 없어 인증서를 만들 수 없습니다. 설치하거나 ARTEX_REMOTE_TLS=0 으로 실행하세요.\n' >&2
    exit 1
  }
  config="$tls_dir/openssl.cnf"
  {
    printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n'
    printf '[dn]\nCN=%s\n' "$cert_name"
    printf '[ext]\nsubjectAltName=%s\nbasicConstraints=critical,CA:FALSE\n' "$(certificate_names)"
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
  printf '이 서버에서 쓸 인증서를 만들었습니다 (%s, %s일 동안 유효).\n' "$tls_dir/cert.pem" "$cert_days"
}
ensure_certificate() {
  # 돌려주는 값: 인증서를 새로 만들었으면 0, 그대로면 1.
  mkdir -p "$tls_dir"
  [ "$tls" = 1 ] || return 1
  if [ ! -s "$tls_dir/cert.pem" ] || [ ! -s "$tls_dir/key.pem" ]; then
    make_certificate
    return 0
  fi
  # 직접 받아 둔 인증서는 건드리지 않는다.
  if ! openssl x509 -in "$tls_dir/cert.pem" -noout -subject 2>/dev/null | grep -q "$cert_name"; then
    openssl x509 -in "$tls_dir/cert.pem" -noout -checkend 2592000 >/dev/null 2>&1 ||
      printf '주의: %s 가 한 달 안에 끝나거나 이미 끝났습니다. 새 인증서로 바꿔 주세요.\n' "$tls_dir/cert.pem" >&2
    return 1
  fi
  # 한 달 안에 끝나거나 새로 만들라고 했으면 새로 만든다. 새로 만들면 브라우저가 다시 한 번 경고한다.
  if [ "${ARTEX_REMOTE_RENEW_CERT:-0}" = 1 ] ||
    ! openssl x509 -in "$tls_dir/cert.pem" -noout -checkend 2592000 >/dev/null 2>&1; then
    make_certificate
    return 0
  fi
  return 1
}
save_state() {
  # 켜 둔 설정을 남긴다. local-start.sh 가 스택을 다시 띄울 때 이 설정으로 포워더를 함께 띄운다.
  printf 'port=%s\nbind=%s\ntls=%s\nupstream_port=%s\ncontainer=%s\n' "$port" "$bind" "$tls" "$upstream_port" "$1" >"$state_file"
}
stop_host() {
  host_alive || return 0
  kill "$(cat "$pid_file")"
  rm -f "$pid_file"
  printf '호스트에서 돌던 포워더를 멈췄습니다.\n'
}

mkdir -p .local-runtime

if [ "$mode" = container ]; then
  command -v docker >/dev/null 2>&1 || { printf 'docker 가 없습니다. ARTEX_REMOTE_MODE=host 로 실행하세요.\n' >&2; exit 1; }
  need_docker
  if [ ! -s .env.local ] || [ -z "$(compose ps -q artex 2>/dev/null || true)" ]; then
    printf '앱이 떠 있지 않습니다. 먼저 ./scripts/local-start.sh 를 실행하세요.\n' >&2
    exit 1
  fi
  renewed=false
  ensure_certificate && renewed=true
  if container_alive && [ "$renewed" = false ] && remote_access_container_enabled &&
    [ "$(remote_access_saved port)" = "$port" ] && [ "$(remote_access_saved bind)" = "$bind" ] &&
    [ "$(remote_access_saved tls)" = "$tls" ]; then
    printf '원격 접속 포워더가 이미 실행 중입니다 (%s).\n' "$(container_name)"
    show container "$scheme"
    exit 0
  fi
  stop_host
  if port_busy "$port" && ! port_ours "$port"; then
    who=$(port_user "$port")
    printf '포트 %s 를 이미 쓰고 있는 곳이 있습니다%s. ARTEX_REMOTE_PORT=%s 처럼 다른 포트를 주고 다시 실행하세요.\n' \
      "$port" "${who:+($who)}" "$(port_next_free "$port" '')" >&2
    exit 1
  fi
  remote_access_export "$port" "$bind" "$tls"
  # --no-deps: 앱 컨테이너는 건드리지 않고 포워더만 만든다. 인증서를 새로 만들었으면 다시 읽도록 새로 띄운다.
  if [ "$renewed" = true ]; then
    set -- --force-recreate
  else
    set --
  fi
  compose up -d --no-deps --build "$@" remote-access >"$log_file" 2>&1 || {
    printf '포워더 컨테이너를 띄우지 못했습니다. %s 를 확인하세요.\n' "$log_file" >&2
    exit 1
  }
  # 게시 포트는 Docker 가 먼저 받아 주므로, 컨테이너 안에서 포워더가 실제로 받는지 본다.
  attempt=0
  until container_alive && docker exec "$(container_id)" python3 -I -c \
    'import socket; socket.create_connection(("127.0.0.1", 8790), 3).close()' >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 30 ]; then
      printf '포워더 컨테이너가 뜨지 않았습니다. docker compose 로그를 확인하세요(서비스 remote-access).\n' >&2
      exit 1
    fi
    sleep 0.5
  done
  save_state 1
  name=$(container_name)
  printf '원격 접속 포워더를 시작했습니다 (%s, 로그: docker logs %s).\n' "$name" "$name"
  show container "$scheme"
  exit 0
fi

# 호스트 방식
if host_alive; then
  [ "$resume" = true ] && exit 0
  printf '원격 접속 포워더가 이미 실행 중입니다 (pid %s).\n' "$(cat "$pid_file")"
  # 실행 중인 포워더가 HTTPS 로 받는지는 실행 인자로 안다.
  if ps -p "$(cat "$pid_file")" -o command= 2>/dev/null | grep -q -- '--cert'; then
    show host https
  else
    show host http
  fi
  exit 0
fi
# 서버의 원격 접속 리스너가 열려 있는지 본다. 헤더 없이 접속하면 서버는 응답 없이 끊으므로 연결 여부만 확인한다.
if ! listening "$upstream_port"; then
  printf '서버의 원격 접속 리스너(127.0.0.1:%s)에 닿지 않습니다. 먼저 ./scripts/local-start.sh 를 실행하세요.\n' "$upstream_port" >&2
  exit 1
fi
ensure_certificate || true
if container_alive; then
  compose rm -sf remote-access >/dev/null 2>&1 || true
  printf '컨테이너로 돌던 포워더를 내렸습니다.\n'
fi
if [ "$tls" = 1 ]; then
  set -- --cert "$tls_dir/cert.pem" --key "$tls_dir/key.pem"
else
  set --
fi
python3 -I scripts/remote-access-forwarder.py --daemon \
  --listen "$bind:$port" --upstream "127.0.0.1:$upstream_port" \
  --log "$log_file" --pid "$pid_file" "$@"
attempt=0
until host_alive; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ]; then
    printf '포워더가 뜨지 않았습니다. %s 를 확인하세요.\n' "$log_file" >&2
    exit 1
  fi
  sleep 0.2
done
save_state 0
printf '원격 접속 포워더를 호스트에서 시작했습니다 (pid %s, 로그 %s).\n' "$(cat "$pid_file")" "$log_file"
show host "$scheme"
