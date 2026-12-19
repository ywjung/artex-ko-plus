#!/bin/sh
# 로컬 실습 대상(OWASP Juice Shop)을 띄우고 AegisLoop 앱이 http://juice-shop:3000 으로 닿게 한다.
# 여러 번 실행해도 안전하다. local-start.sh 는 실습 대상이 떠 있으면 앱 컨테이너를 다시 만든 뒤 네트워크를 스스로 다시 붙인다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
app=artex-local-artex-1
direct=artex-practice_default
observed=artex-practice-observe
member() {
  docker inspect --format '{{json .NetworkSettings.Networks}}' "$1" |
    python3 -c 'import json,sys; sys.exit(0 if sys.argv[1] in json.load(sys.stdin) else 1)' "$2"
}

docker compose -f docker-compose.practice.yml up -d --wait --wait-timeout 180

if [ "$(docker inspect --format '{{.State.Running}}' "$app" 2>/dev/null || true)" != true ]; then
  printf 'Juice Shop 준비 완료: http://localhost:3000/\n'
  printf '%s 가 실행 중이 아닙니다. ./scripts/local-start.sh 후 이 스크립트를 다시 실행하세요.\n' "$app" >&2
  exit 1
fi
# practice-logs-start.sh 로 감사 프록시 경로를 쓰는 중이면 그 경로를 유지한다.
if member "$app" "$observed"; then
  printf '감사 프록시 경로(%s)를 사용 중이라 직접 경로는 연결하지 않습니다.\n' "$observed"
elif ! member "$app" "$direct"; then
  docker network connect "$direct" "$app"
fi
if ! docker exec "$app" curl --noproxy '*' --fail --silent --max-time 10 -o /dev/null http://juice-shop:3000/; then
  printf 'AegisLoop 앱에서 http://juice-shop:3000 에 닿지 않습니다.\n' >&2
  exit 1
fi
printf 'Juice Shop 준비 완료\n'
printf '  브라우저:        http://localhost:3000/\n'
printf '  AegisLoop 대상:  http://juice-shop:3000\n'
