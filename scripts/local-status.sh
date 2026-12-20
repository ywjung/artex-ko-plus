#!/bin/sh
# AegisLoop 의 상태를 한 번에 보여 준다. 아무것도 바꾸지 않는다.
#   ./scripts/local-status.sh
# 보여 주는 것: 버전과 DB 상태, 컨테이너, 원격 접속(포워더·인증서 만료·허용 목록), 마지막 백업, 디스크.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

if [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음). ./scripts/local-start.sh 로 시작하세요.\n' >&2
  exit 1
fi
compose() { docker compose --env-file .env.local -f docker-compose.local.yml --profile remote-access --profile opensearch "$@"; }
running() { [ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null || true)" = true ]; }
title() { printf '\n[%s]\n' "$1"; }
problems=0
problem() {
  printf '  ! %s\n' "$1"
  problems=$((problems + 1))
}

title '앱'
port=${ARTEX_LOCAL_PORT:-8787}
if health=$(curl --noproxy '*' --silent --max-time 5 "http://127.0.0.1:$port/api/health" 2>/dev/null) && [ -n "$health" ]; then
  field() { printf '%s' "$health" | sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p"; }
  printf '  주소   http://127.0.0.1:%s\n' "$port"
  printf '  버전   %s\n' "$(field version)"
  case "$(field db)" in
    ok) printf '  DB     정상\n' ;;
    down) problem 'DB 에 닿지 못합니다. postgres 컨테이너를 확인하세요.' ;;
    *) printf '  DB     (이 버전은 DB 상태를 알려 주지 않습니다)\n' ;;
  esac
else
  problem "앱이 응답하지 않습니다(http://127.0.0.1:$port). ./scripts/local-start.sh 로 띄우세요."
fi

title '컨테이너'
compose ps -a --format '{{.Service}}|{{.Status}}' 2>/dev/null | awk -F '|' '{ printf "  %-21s %s\n", $1, $2 }'
for service in postgres artex; do
  id=$(compose ps -q "$service" 2>/dev/null || true)
  if [ -z "$id" ] || ! running "$id"; then
    problem "$service 컨테이너가 떠 있지 않습니다."
  fi
done

. scripts/practice-env.sh
if practice_opensearch_enabled; then
  for service in opensearch log-shipper dashboards; do
    id=$(compose ps -q "$service" 2>/dev/null || true)
    if [ -z "$id" ] || ! running "$id"; then
      problem "$service 컨테이너가 떠 있지 않습니다. ./scripts/practice-opensearch-start.sh 로 띄우세요."
    fi
  done
  if command -v openssl >/dev/null 2>&1 &&
    ! openssl x509 -in "$practice_tls/node.pem" -noout -checkend 2592000 >/dev/null 2>&1; then
    problem 'OpenSearch 인증서가 30일 안에 끝납니다. ARTEX_PRACTICE_OS_RENEW_CERT=1 ./scripts/practice-opensearch-start.sh 로 새로 만드세요.'
  fi
elif practice_opensearch_outdated; then
  problem 'OpenSearch 가 개인 키가 공개된 데모 인증서와 기본 계정으로 되어 있습니다. ./scripts/practice-opensearch-start.sh 로 바꾸세요(바꾼 뒤 로그 연결의 인증서 지문을 고쳐야 합니다).'
fi

title '원격 접속'
. scripts/remote-access-env.sh
if [ ! -f "$remote_access_state" ]; then
  printf '  포워더를 켠 적이 없습니다. 서버가 있는 기기에서만 접속할 수 있습니다.\n'
else
  mode=호스트
  remote_access_container_enabled && mode=컨테이너
  scheme=https
  [ "$(remote_access_saved tls)" = 1 ] || scheme=http
  printf '  포워더  %s 방식, %s, 포트 %s\n' "$mode" "$scheme" "$(remote_access_saved port)"
  if remote_access_container_enabled; then
    id=$(compose ps -q remote-access 2>/dev/null || true)
    if [ -z "$id" ] || ! running "$id"; then
      problem '포워더 컨테이너가 떠 있지 않습니다. ./scripts/remote-access-start.sh 로 띄우세요.'
    fi
  fi
  cert=.local-runtime/remote-access-tls/cert.pem
  if [ "$scheme" = https ] && [ -f "$cert" ] && command -v openssl >/dev/null 2>&1; then
    until=$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
    printf '  인증서  %s 까지\n' "$until"
    if ! openssl x509 -in "$cert" -noout -checkend 2592000 >/dev/null 2>&1; then
      problem '인증서가 30일 안에 끝납니다. ARTEX_REMOTE_RENEW_CERT=1 ./scripts/remote-access-start.sh 로 새로 만드세요.'
    fi
  fi
fi
app=$(compose ps -q artex 2>/dev/null || true)
if [ -n "$app" ] && running "$app"; then
  if list=$(compose exec -T artex /app/artex remote-access list 2>/dev/null); then
    printf '  허용 목록\n'
    printf '%s\n' "$list" | sed 's/^/    /'
  fi
fi

title '백업'
latest=$(ls -1d backups/aegisloop-*/manifest.txt 2>/dev/null | sort | tail -n 1 || true)
if [ -z "$latest" ]; then
  problem 'backups/ 에 백업이 없습니다. ./scripts/local-backup.sh 로 받아 두세요.'
else
  folder=$(dirname "$latest")
  printf '  마지막  %s (%s)\n' "$folder" "$(sed -n 's/^created=//p' "$latest")"
  printf '  개수    %s\n' "$(ls -1d backups/aegisloop-*/manifest.txt 2>/dev/null | wc -l | tr -d ' ')"
  if [ -z "$(find "$latest" -mtime -7 2>/dev/null)" ]; then
    problem '마지막 백업이 7일보다 오래됐습니다.'
  fi
fi

title '디스크'
df -h . | awk 'NR == 2 { printf "  이 폴더가 있는 디스크  남은 공간 %s (사용 %s)\n", $4, $5 }'
printf '  data/    %s\n' "$(du -sh data 2>/dev/null | cut -f 1)"
[ -d backups ] && printf '  backups/ %s\n' "$(du -sh backups 2>/dev/null | cut -f 1)"
cache=$(docker system df --format '{{.Type}}\t{{.Size}}\t{{.Reclaimable}}' 2>/dev/null | awk -F '\t' '$1 == "Build Cache" { print $2 " (지울 수 있는 것 " $3 ")" }')
[ -n "$cache" ] && printf '  Docker 빌드 캐시  %s\n' "$cache"

printf '\n'
if [ "$problems" -gt 0 ]; then
  printf '확인할 것이 %s건 있습니다(위의 ! 표시).\n' "$problems"
  exit 1
fi
printf '문제가 보이지 않습니다.\n'
