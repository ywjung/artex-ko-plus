#!/bin/sh
# AegisLoop 의 상태를 한 번에 보여 준다. 아무것도 바꾸지 않는다.
#   ./scripts/local-status.sh
# 보여 주는 것: 버전과 DB 상태, 컨테이너, 원격 접속(포워더·인증서 만료·허용 목록), 마지막 백업, 디스크.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh
local_env_load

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

docker=true
if ! docker_ready; then
  docker=false
  title 'Docker'
  problem "$docker_why"
fi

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
elif [ "$docker" = false ]; then
  printf '  Docker 를 쓸 수 없어 응답하지 않습니다. local-stop.sh 로 멈춰 둔 것이 아니면 Docker 를 켤 때 함께 올라옵니다.\n'
else
  problem "앱이 응답하지 않습니다(http://127.0.0.1:$port). ./scripts/local-start.sh 로 띄우세요."
fi

containers() {
  title '컨테이너'
  compose ps -a --format '{{.Service}}|{{.Status}}' 2>/dev/null | awk -F '|' '{ printf "  %-21s %s\n", $1, $2 }'
  for service in postgres artex; do
    id=$(compose ps -q "$service" 2>/dev/null || true)
    if [ -z "$id" ] || ! running "$id"; then
      problem "$service 컨테이너가 떠 있지 않습니다."
    fi
  done

  # 시험 대상(일부러 취약하게 만든 앱)은 밖으로 나가지 못하는 네트워크 하나에만 붙어 있어야 한다.
  # 다른 네트워크에 붙거나 그 네트워크가 internal 이 아니면, 대상이 뚫렸을 때 DB 와 앱에 닿을 수 있다.
  target_id=$(compose ps -q test-juice-shop 2>/dev/null || true)
  if [ -n "$target_id" ] && running "$target_id"; then
    target_nets=$(docker inspect --format '{{range $name, $net := .NetworkSettings.Networks}}{{$name}} {{end}}' "$target_id" 2>/dev/null || true)
    target_open=false
    for net in $target_nets; do
      [ "$(docker network inspect --format '{{.Internal}}' "$net" 2>/dev/null || true)" = true ] || target_open=true
    done
    if [ "$target_open" = true ] || [ "$(printf '%s' "$target_nets" | wc -w | tr -d ' ')" != 1 ]; then
      problem "시험 대상(test-juice-shop)이 격리되어 있지 않습니다(붙은 네트워크: $target_nets). ./scripts/local-start.sh 로 다시 띄우세요."
    fi
  fi

  # 에이전트가 시킨 명령은 앱과 다른 사용자로 돌고, 로그인 서명 키와 앱의 환경 변수를 읽지 못해야 한다.
  app_id=$(compose ps -q artex 2>/dev/null || true)
  if [ -n "$app_id" ] && running "$app_id"; then
    # docker exec 는 컨테이너의 환경 변수를 이 점검에도 넣어 준다. 그것을 앱의 것으로 잘못 보지 않게 비우고 시작한다.
    # shellcheck disable=SC2016 # 컨테이너 안에서 풀린다.
    agent_view=$(docker exec "$app_id" env -i PATH=/usr/bin:/bin /usr/local/lib/artex/as-agent sh -c '
      id -un
      { cat /app/private/jwt.key || cat /app/jwt.key; } >/dev/null 2>&1 && echo key
      cat /proc/[0-9]*/environ 2>/dev/null | tr "\0" "\n" | grep -q "^ARTEX_PG_DSN=" && echo env
      true' 2>/dev/null | sort -u | tr '\n' ' ')
    if [ "$agent_view" = 'agent ' ]; then
      printf '  에이전트 명령은 별도 사용자로 실행되고 앱의 비밀값을 읽지 못합니다.\n'
    else
      problem '에이전트가 시킨 명령이 앱의 비밀값과 분리되어 있지 않습니다. ./scripts/local-start.sh 로 이미지를 다시 만들어 띄우세요.'
    fi
    # 앱이 자산 차단 규칙을 방화벽(nftables)에 넣어 두었는지 본다(netguard 패키지).
    if docker exec "$app_id" nft list table inet artex_guard >/dev/null 2>&1; then
      printf '  에이전트가 차단된 주소로 보내는 연결을 네트워크에서도 막습니다.\n'
    else
      problem '자산 차단이 명령에 적힌 주소만 검사합니다. 네트워크에서도 막으려면 ./scripts/local-start.sh 로 이미지를 다시 만들어 띄우세요. 까닭은 앱 로그의 [netguard] 줄에 있습니다.'
    fi
  fi
}
[ "$docker" = false ] || containers

. scripts/practice-env.sh

# OpenSearch 가 떠 있을 때 더 보는 것: 클러스터 상태, 로그 수집기, 저장해 둔 로그 연결의 인증서 지문.
opensearch_checks() {
  os_id=$(compose ps -q opensearch 2>/dev/null || true)
  [ -n "$os_id" ] && running "$os_id" || return 0
  if command -v python3 >/dev/null 2>&1; then
    if os_health=$(python3 -I scripts/opensearch-setup.py --secrets "$practice_secrets" \
      --port "${ARTEX_PRACTICE_OS_PORT:-9201}" --step health 2>/dev/null); then
      printf '  OpenSearch  %s\n' "$os_health"
    else
      problem "OpenSearch 클러스터가 green 이 아닙니다: ${os_health:-응답 없음}. ./scripts/opensearch-start.sh 를 실행해 보세요."
    fi
  fi
  # 로그 수집기는 죽지 않고도, 스스로는 정상이라고 하면서도 보내기에 실패할 수 있다.
  # 그래서 양 끝을 견준다: 감사 기록 파일의 마지막 요청이 OpenSearch 에 들어와 있는지.
  shipper_id=$(compose ps -q log-shipper 2>/dev/null || true)
  if [ -n "$shipper_id" ] && running "$shipper_id" && command -v python3 >/dev/null 2>&1 && [ "${os_health+set}" = set ] && [ "${os_health#green}" != "$os_health" ]; then
    if shipped=$(python3 -I scripts/opensearch-setup.py --secrets "$practice_secrets" \
      --port "${ARTEX_PRACTICE_OS_PORT:-9201}" --step shipping --logs "$practice_logs" 2>/dev/null); then
      printf '  로그 수집  %s\n' "$shipped"
    else
      problem "로그가 OpenSearch 에 쌓이지 않고 있습니다: ${shipped:-확인하지 못함}. docker logs 로 log-shipper 를 확인하세요."
    fi
  fi
  # 로그 연결은 인증서의 지문을 기억한다. 인증서를 새로 만들면 화면에서 지문을 고치기 전까지 연결되지 않는다.
  if command -v openssl >/dev/null 2>&1; then
    os_pin=$(openssl x509 -in "$practice_tls/node.pem" -outform DER 2>/dev/null | { shasum -a 256 2>/dev/null || sha256sum; } | cut -d' ' -f1)
    stale=$(compose exec -T postgres psql -U artex -d artex -At -v "pin=$os_pin" 2>/dev/null <<'SQL' || true
select name from security_sources
 where enabled
   and config::jsonb->>'base_url' ~ '^https://(practice-)?opensearch:9200'
   and lower(replace(coalesce(config::jsonb->>'tls_fingerprint', ''), ':', '')) <> :'pin';
SQL
    )
    if [ -n "$stale" ]; then
      problem "로그 연결 '$(printf '%s' "$stale" | head -n 1)' 의 인증서 지문이 지금 인증서와 다릅니다. Defensive → 로그 연결에서 $practice_secrets/connection.txt 의 값으로 고치세요."
    fi
  fi
}

if [ "$docker" = true ] && practice_opensearch_enabled; then
  for service in opensearch log-shipper dashboards; do
    id=$(compose ps -q "$service" 2>/dev/null || true)
    if [ -z "$id" ] || ! running "$id"; then
      problem "$service 컨테이너가 떠 있지 않습니다. ./scripts/opensearch-start.sh 로 띄우세요."
    fi
  done
  if command -v openssl >/dev/null 2>&1 &&
    ! openssl x509 -in "$practice_tls/node.pem" -noout -checkend 2592000 >/dev/null 2>&1; then
    problem 'OpenSearch 인증서가 30일 안에 끝납니다. ARTEX_PRACTICE_OS_RENEW_CERT=1 ./scripts/opensearch-start.sh 로 새로 만드세요.'
  fi
  opensearch_checks
elif practice_opensearch_outdated; then
  problem 'OpenSearch 가 개인 키가 공개된 데모 인증서와 기본 계정으로 되어 있습니다. ./scripts/opensearch-start.sh 로 바꾸세요(바꾼 뒤 로그 연결의 인증서 지문을 고쳐야 합니다).'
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
  if [ "$docker" = true ] && remote_access_container_enabled; then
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
