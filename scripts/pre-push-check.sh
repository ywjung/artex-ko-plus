#!/usr/bin/env bash
#
# 올리기(push) 전에 CI(.github/workflows/ci.yml)의 go·web·repo 검사를 이 컴퓨터에서 한 번에 돌린다.
# 서로 기대지 않는 검사는 함께 돌리고, 검사마다 한 줄로 결과를 알리며, 실패한 것만 기록 끝부분을 보여 준다.
# 앱·데이터베이스·OpenSearch·.env.local 은 건드리지 않는다. DB 시험은 빈 Postgres 를 임시 포트에 띄웠다가 지운다.
#
# 사용법: scripts/pre-push-check.sh [go] [web] [repo]     (고르지 않으면 셋 다)
# 환경 변수: PLAYWRIGHT_CHANNEL  화면 시험에 쓸 브라우저. 없으면 Playwright 의 Chromium, 그것도 없으면 Google Chrome
#
# CI 에 검사를 더하면 여기에도 같은 이름으로 넣는다. scripts/tests/test_pre_push_check.py 가 빠진 것을 찾는다.
# 스택을 처음부터 띄우는 통합 시험(stack.yml)과 알려진 취약점 조회(advisory)는 돌리지 않는다.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

jobs_wanted=("$@")
[ $# -gt 0 ] || jobs_wanted=(go web repo)
for job in "${jobs_wanted[@]}"; do
  case "$job" in
    go|web|repo) ;;
    *) printf '사용법: %s [go] [web] [repo]\n' "$0" >&2; exit 2 ;;
  esac
done

work=$(mktemp -d "${TMPDIR:-/tmp}/artex-pre-push.XXXXXX") || exit 1
pg="artex-pre-push-pg-$$"
cleanup() {
  docker rm -f "$pg" >/dev/null 2>&1
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# check 이름 명령... : 검사 하나를 돌려 결과를 한 줄로 알린다. 실패하면 기록 끝부분을 함께 보인다.
check() {
  local name=$1 log start=$SECONDS
  shift
  log=$(mktemp "$work/log.XXXXXX")
  if "$@" >"$log" 2>&1 </dev/null; then
    printf '  통과  %s (%d초)\n' "$name" $((SECONDS - start))
    return 0
  fi
  printf '%s\n' "$name" >>"$work/failed"
  { printf '  실패  %s (%d초)\n' "$name" $((SECONDS - start)); tail -n 40 "$log" | sed 's/^/        /'; }
  return 1
}

# ---- go ----
go_fmt() {
  local unformatted
  unformatted=$(gofmt -l .) || return 1
  [ -z "$unformatted" ] || { printf 'gofmt 가 필요한 파일:\n%s\n' "$unformatted"; return 1; }
}
go_test() {
  local port tries=0
  docker run -d --rm --name "$pg" -e POSTGRES_PASSWORD=ci-only -e POSTGRES_DB=artex_test \
    -p 127.0.0.1::5432 --tmpfs /var/lib/postgresql/data postgres:16-alpine \
    -c fsync=off -c synchronous_commit=off -c full_page_writes=off || return 1 # 버리는 DB 라 디스크를 기다리지 않는다
  # 초기화 중에 잠깐 뜨는 서버는 소켓으로만 받으므로, TCP 로 물어 진짜 서버를 기다린다.
  until docker exec "$pg" pg_isready -q -h 127.0.0.1 -U postgres -d artex_test; do
    tries=$((tries + 1))
    [ "$tries" -le 60 ] || { echo '시험용 Postgres 가 60초 안에 준비되지 않았습니다'; return 1; }
    sleep 1
  done
  port=$(docker port "$pg" 5432/tcp | head -n 1) || return 1
  export ARTEX_PG_DSN="postgres://postgres:ci-only@127.0.0.1:${port##*:}/artex_test?sslmode=disable"
  go test -race ./... || return 1 # 고루틴끼리 잠그지 않고 같은 값을 쓰면 실패한다
  go test -run '^TestLargeInputIsFast$' ./targetgate || return 1 # 속도는 -race 없이 잰다
  # 연결 문자열이 틀려도 DB 시험은 건너뛰기만 해 통과한다. 하나를 골라 실제로 돌았는지 본다.
  go test -count=1 -run '^TestSaveSecuritySourceDashboardsURL$' -v ./db | tee "$work/db-check"
  grep -q -- '--- PASS: TestSaveSecuritySourceDashboardsURL' "$work/db-check"
}
job_go() {
  check 'gofmt' go_fmt &
  check 'go vet' go vet ./... &
  check '앱 부품의 라이선스 원문' sh scripts/collect-licenses.sh go "$work/licenses-go.txt" &
  check 'go test, DB 시험이 돌았는지 확인' go_test &
  wait
}

# ---- web ----
# 괄호로 감싸 폴더를 옮긴 것이 다음 검사에 남지 않게 한다.
in_web() ( cd web && "$@" )
lib_tests() ( cd web && node --test src/lib/*.test.mjs )
screen_tests() (
  cd web || exit 1
  # Playwright 의 Chromium 을 받아 두지 않았으면 설치된 Google Chrome 으로 돌린다.
  if [ -z "${PLAYWRIGHT_CHANNEL:-}" ] &&
    ! node -e 'process.exit(require("fs").existsSync(require("@playwright/test").chromium.executablePath()) ? 0 : 1)'; then
    export PLAYWRIGHT_CHANNEL=chrome
    echo "Playwright 의 Chromium 이 없어 Google Chrome 으로 돌립니다. 받으려면: cd web && npx playwright install chromium"
  fi
  # CI=1 이면 이미 떠 있는 옛 화면을 쓰지 않고, 방금 만든 정적 빌드를 새로 띄운다.
  CI=1 npm run test:e2e -- --workers=4 --reporter=list --output="$work/test-results"
)
job_web() {
  if [ ! -d web/node_modules ]; then
    check 'web 패키지 설치 확인' sh -c 'echo "web/node_modules 가 없습니다. 먼저 실행하세요: cd web && npm ci"; exit 1'
    return
  fi
  check '도움말 문서 동기화' in_web node scripts/sync-help.mjs || return
  check 'biome' in_web npx biome check --diagnostic-level=error &
  check '타입 검사' in_web npx tsc --noEmit &
  check '라이브러리 테스트' lib_tests &
  check '감사 프록시 테스트' node --test scripts/practice-audit-proxy.test.mjs &
  check '화면 부품의 라이선스 원문' in_web sh ../scripts/collect-licenses.sh web "$work/licenses-web.txt" &
  wait
  # 빌드는 타입 검사가 읽는 .next 를 다시 쓰므로 그 뒤에 한다.
  check '정적 빌드' in_web npm run build:static && check '화면 시험' screen_tests
}

# ---- repo ----
shell_syntax() {
  local file code=0
  for file in scripts/*.sh *.sh; do
    case "$(head -n 1 "$file")" in
      *bash*) bash -n "$file" || code=1 ;;
      *) sh -n "$file" || code=1 ;;
    esac
  done
  return $code
}
forwarder_syntax() { PYTHONPYCACHEPREFIX="$work/pycache" python3 -m py_compile scripts/remote-access-forwarder.py; }
compose_file() {
  # 설치의 .env.local 은 읽지도 쓰지도 않는다.
  printf 'POSTGRES_PASSWORD=ci-only\n' >"$work/env" &&
    docker compose --env-file "$work/env" -f docker-compose.local.yml --profile remote-access --profile opensearch config --quiet
}
python_tests() {
  local dir code=0
  for dir in scripts/tests lab/attack-range/tests lab/purple/tests; do
    printf '== %s\n' "$dir"
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s "$dir" -p 'test_*.py' || code=1
  done
  return $code
}
job_repo() {
  check '문서 링크' python3 scripts/check-doc-links.py &
  check '셸 스크립트 문법' shell_syntax &
  check '포워더 문법' forwarder_syntax &
  check 'compose 파일' compose_file &
  check 'Python 테스트' python_tests &
  check '실습 탐지 규칙' lab/practice-opensearch/tests/run.sh &
  check '로그 수집기 중복' python3 -I lab/practice-opensearch/tests/log_shipper.py &
  wait
}

printf '올리기 전 검사: %s\n' "${jobs_wanted[*]}"
for job in "${jobs_wanted[@]}"; do "job_$job" & done
wait

if [ -s "$work/failed" ]; then
  printf '\n실패 %d개: %s\n' "$(wc -l <"$work/failed")" "$(paste -sd, "$work/failed" | sed 's/,/, /g')"
  exit 1
fi
printf '\n모두 통과했습니다 (%d초).\n' "$SECONDS"
if [ -n "$(git status --porcelain)" ]; then
  printf '커밋하지 않은 변경이 있습니다. 검사한 것은 지금 폴더이고, 올라가는 것은 커밋뿐입니다.\n'
fi
