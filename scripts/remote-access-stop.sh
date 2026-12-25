#!/bin/sh
# remote-access-start.sh 로 띄운 원격 접속 포워더를 멈춘다. 컨테이너로 띄웠든 호스트에서 띄웠든 함께 멈춘다.
# 허용 목록과 인증서는 그대로 남는다.
# 멈춘 뒤에는 Docker 나 local-start.sh 가 포워더를 다시 띄우지 않는다. 다시 쓰려면 remote-access-start.sh 를 실행한다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh
. scripts/remote-access-env.sh
pid_file=.local-runtime/remote-access.pid
# 컨테이너로 켜 둔 포워더는 Docker 가 꺼져 있으면 내릴 수 없고, Docker 를 켤 때 다시 뜬다. 껐다고 말하지 않는다.
if remote_access_container_enabled && ! docker_ready; then
  printf '%s\n' "$docker_why" >&2
  printf '원격 접속 포워더를 끄지 못했습니다. 이대로 두면 Docker 를 켤 때 포워더도 다시 떠서, 허용한 기기가 접속할 수 있습니다.\n' >&2
  exit 1
fi
rm -f "$remote_access_state"
stopped=false

# 앱과 같은 스택의 remote-access 서비스만 내린다. 앱 컨테이너는 건드리지 않는다.
if command -v docker >/dev/null 2>&1 && [ -s .env.local ]; then
  compose() { docker compose --env-file .env.local -f docker-compose.local.yml --profile remote-access "$@"; }
  if [ -n "$(compose ps -aq remote-access 2>/dev/null || true)" ]; then
    compose rm -sf remote-access >/dev/null 2>&1
    printf '원격 접속 포워더 컨테이너를 내렸습니다.\n'
    stopped=true
  fi
fi

if [ -s "$pid_file" ]; then
  pid=$(cat "$pid_file")
  # 기록된 pid 가 다른 프로그램에 다시 쓰였을 수 있으므로 포워더인지 확인하고 멈춘다.
  if ps -p "$pid" -o command= 2>/dev/null | grep -q 'remote-access-forwarder\.py'; then
    kill "$pid"
    printf '원격 접속 포워더를 멈췄습니다 (pid %s).\n' "$pid"
    stopped=true
  fi
  rm -f "$pid_file"
fi

[ "$stopped" = true ] || printf '실행 중인 원격 접속 포워더가 없습니다.\n'
