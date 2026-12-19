#!/bin/sh
# 로컬 실습용 OpenSearch 를 띄우고 ARTEX 「로그 연결 → OpenSearch」로 바로 시험할 수 있게 준비한다.
# 여러 번 실행해도 안전하다: 비밀번호와 데이터는 유지하고, 샘플 로그만 현재 시각 기준으로 다시 만든다.
# local-start.sh 로 앱 컨테이너가 다시 만들어지면 네트워크 연결이 풀리므로 이 스크립트를 다시 실행한다.
# 정지: docker compose --env-file .local-runtime/practice-opensearch/compose.env \
#         -f docker-compose.practice-opensearch.yml down      (데이터 유지, 끝에 -v 를 붙이면 초기화)
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
app=artex-local-artex-1
project=artex-practice-opensearch
network=${project}_default
secrets=.local-runtime/practice-opensearch
env_file=$secrets/compose.env
logs=evidence-local/juice-shop-defense/logs
member() {
  docker inspect --format '{{json .NetworkSettings.Networks}}' "$1" |
    python3 -c 'import json,sys; sys.exit(0 if sys.argv[1] in json.load(sys.stdin) else 1)' "$2"
}
# OpenSearch 기본 비밀번호 정책(대·소문자, 숫자, 특수문자, 8자 이상)을 만족하는 무작위 값.
secret() { printf 'Pr%s!9z' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"; }
compose() { docker compose --env-file "$env_file" -f docker-compose.practice-opensearch.yml "$@"; }

mkdir -p "$secrets" "$logs"
chmod 700 "$secrets" evidence-local/juice-shop-defense "$logs"
if [ ! -s "$env_file" ]; then
  if docker volume inspect "${project}_practice-os-data" >/dev/null 2>&1; then
    printf '%s 가 없는데 이전 OpenSearch 데이터가 남아 있어 관리자 비밀번호를 알 수 없습니다.\n' "$env_file" >&2
    printf '초기화하려면: docker volume rm %s_practice-os-data %s_practice-os-shipper-state\n' "$project" "$project" >&2
    exit 1
  fi
  printf 'PRACTICE_OS_ADMIN_PASSWORD=%s\nPRACTICE_OS_WRITER_PASSWORD=%s\n' "$(secret)" "$(secret)" > "$env_file"
fi
[ -s "$secrets/reader.password" ] || secret > "$secrets/reader.password"
chmod 600 "$env_file" "$secrets/reader.password"

compose config --quiet
compose up -d --wait --wait-timeout 240 practice-opensearch
compose exec -T practice-opensearch cat /usr/share/opensearch/config/esnode.pem > "$secrets/esnode.pem"
python3 -I scripts/practice-opensearch-setup.py --secrets "$secrets"
compose up -d practice-log-shipper

if [ "$(docker inspect --format '{{.State.Running}}' "$app" 2>/dev/null || true)" != true ]; then
  printf '\n%s 가 실행 중이 아닙니다. ./scripts/local-start.sh 후 이 스크립트를 다시 실행하세요.\n' "$app" >&2
  exit 1
fi
member "$app" "$network" || docker network connect "$network" "$app"
status=$(docker exec "$app" curl --noproxy '*' -ks -o /dev/null -w '%{http_code}' --max-time 10 https://practice-opensearch:9200/ || true)
if [ "$status" != 401 ]; then
  printf 'ARTEX 앱에서 https://practice-opensearch:9200 에 닿지 않습니다 (HTTP %s).\n' "$status" >&2
  exit 1
fi
printf '\nARTEX 앱 → https://practice-opensearch:9200 연결 확인 완료\n'
printf '호스트에서 직접 확인: https://127.0.0.1:9201 (연결 정보: %s/connection.txt)\n' "$secrets"
printf '실제 공격 로그까지 쌓으려면 ./scripts/practice-logs-start.sh 로 감사 프록시 경로를 켜세요.\n'
