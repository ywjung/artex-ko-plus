#!/bin/sh
# remote-access-start.sh 로 띄운 원격 접속 포워더를 멈춘다. 허용 목록은 그대로 남는다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
pid_file=.local-runtime/remote-access.pid
if [ ! -s "$pid_file" ]; then
  printf '실행 중인 원격 접속 포워더가 없습니다.\n'
  exit 0
fi
pid=$(cat "$pid_file")
# 기록된 pid 가 다른 프로그램에 다시 쓰였을 수 있으므로 포워더인지 확인하고 멈춘다.
if ps -p "$pid" -o command= 2>/dev/null | grep -q 'remote-access-forwarder\.py'; then
  kill "$pid"
  printf '원격 접속 포워더를 멈췄습니다 (pid %s).\n' "$pid"
else
  printf '실행 중인 원격 접속 포워더가 없습니다.\n'
fi
rm -f "$pid_file"
