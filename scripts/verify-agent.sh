#!/bin/sh
# 돌고 있는 설치본에서 에이전트의 실행 환경이 제대로 갖춰졌는지 확인한다. 아무것도 바꾸지 않는다.
#   ./scripts/verify-agent.sh
# 확인하는 것(에이전트 계정 권한으로, 밖으로 접속하지 않음):
#   - 브라우저 도구 셋(playwright·playwright-cli·@playwright/mcp)이 실제로 브라우저를 띄우는지
#   - 자주 쓰는 프로그램(requests·xxd)이 깔려 있는지
# 다른 서버에 올린 뒤나 이미지를 바꾼 뒤, 환경이 완전한지 한 번 돌려 보는 용도다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh

if [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음). 먼저 ./scripts/local-start.sh 로 시작하세요.\n' >&2
  exit 1
fi
need_docker

compose() { docker compose --env-file .env.local -f docker-compose.local.yml "$@"; }

app=$(compose ps -q artex 2>/dev/null || true)
if [ -z "$app" ]; then
  printf '앱 컨테이너가 돌고 있지 않습니다. 먼저 ./scripts/local-start.sh 로 시작하세요.\n' >&2
  exit 1
fi
if [ "$(docker inspect --format '{{.State.Running}}' "$app" 2>/dev/null || true)" != true ]; then
  printf '앱 컨테이너가 멈춰 있습니다(%s). 먼저 ./scripts/local-start.sh 로 시작하세요.\n' "$app" >&2
  exit 1
fi

agent=/usr/local/lib/artex/as-agent
problems=0
ok() { printf '  OK  %s\n' "$1"; }
bad() { printf '  !!  %s\n' "$1"; problems=$((problems + 1)); }

printf '[브라우저 도구]\n'
# check-browser-tools.cjs 가 셋을 모두 띄워 보고 결과를 줄별로 찍는다. 에이전트 계정으로 돌려 실제 사용 환경과 맞춘다.
if docker exec -i "$app" "$agent" node - < scripts/check-browser-tools.cjs; then
  ok '세 도구 모두 브라우저를 띄웁니다.'
else
  bad '브라우저 도구 중 하나 이상이 브라우저를 띄우지 못합니다(위 출력 참고).'
fi

printf '\n[자주 쓰는 프로그램]\n'
if ver=$(docker exec "$app" "$agent" python3 -c 'import requests; print(requests.__version__)' 2>/dev/null) && [ -n "$ver" ]; then
  ok "requests $ver"
else
  bad 'python3 requests 를 쓸 수 없습니다.'
fi
if docker exec "$app" "$agent" sh -c 'command -v xxd >/dev/null 2>&1'; then
  ok 'xxd'
else
  bad 'xxd 를 쓸 수 없습니다.'
fi

printf '\n'
if [ "$problems" -eq 0 ]; then
  printf '에이전트 실행 환경이 모두 갖춰졌습니다.\n'
else
  printf '%d개 항목이 빠져 있습니다. 이미지를 다시 받거나 ./scripts/local-start.sh 로 다시 세우세요.\n' "$problems" >&2
  exit 1
fi
