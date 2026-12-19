#!/bin/sh
# 다른 기기에서 AegisLoop 에 접속할 수 있도록 호스트에 원격 접속 포워더를 띄운다.
#
#   ./scripts/remote-access-start.sh        포워더 시작(이미 떠 있으면 상태만 보여 준다)
#   ./scripts/remote-access-stop.sh         포워더 정지
#
# 포워더를 띄워도 바로 접속되지는 않는다. 화면의 시스템 → 접속 허용 IP 에 등록한 주소만 통과한다.
# 접속 주소는 http://<이 기기의 IP>:8790/ 이다. 통신은 암호화되지 않으므로 믿을 수 있는 내부망에서만 쓴다.
#
# 바꿀 수 있는 값(환경 변수):
#   ARTEX_REMOTE_PORT        다른 기기가 접속할 포트 (기본 8790)
#   ARTEX_REMOTE_BIND        받을 주소 (기본 0.0.0.0 = 모든 네트워크 인터페이스)
#   ARTEX_LOCAL_REMOTE_PORT  서버의 원격 접속 리스너를 게시한 호스트 포트 (기본 8789)
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
port=${ARTEX_REMOTE_PORT:-8790}
bind=${ARTEX_REMOTE_BIND:-0.0.0.0}
upstream_port=${ARTEX_LOCAL_REMOTE_PORT:-8789}
pid_file=.local-runtime/remote-access.pid
log_file=.local-runtime/remote-access.log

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
show() {
  printf '다른 기기에서 접속할 주소:\n'
  addresses | while read -r ip; do printf '  http://%s:%s/\n' "$ip" "$port"; done
  printf '허용할 주소는 화면의 시스템 → 접속 허용 IP 에서 등록합니다(서버가 있는 기기에서: http://127.0.0.1:%s/system/access).\n' "${ARTEX_LOCAL_PORT:-8787}"
}

if alive; then
  printf '원격 접속 포워더가 이미 실행 중입니다 (pid %s).\n' "$(cat "$pid_file")"
  show
  exit 0
fi
# 서버의 원격 접속 리스너가 열려 있는지 본다. 헤더 없이 접속하면 서버는 응답 없이 끊으므로 연결 여부만 확인한다.
if ! python3 -I -c 'import socket,sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3).close()' "$upstream_port" 2>/dev/null; then
  printf '서버의 원격 접속 리스너(127.0.0.1:%s)에 닿지 않습니다. 먼저 ./scripts/local-start.sh 를 실행하세요.\n' "$upstream_port" >&2
  exit 1
fi
mkdir -p .local-runtime
python3 -I scripts/remote-access-forwarder.py --daemon \
  --listen "$bind:$port" --upstream "127.0.0.1:$upstream_port" \
  --log "$log_file" --pid "$pid_file"
attempt=0
until alive; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 20 ]; then
    printf '포워더가 뜨지 않았습니다. %s 를 확인하세요.\n' "$log_file" >&2
    exit 1
  fi
  sleep 0.2
done
printf '원격 접속 포워더를 시작했습니다 (pid %s, 로그 %s).\n' "$(cat "$pid_file")" "$log_file"
show
