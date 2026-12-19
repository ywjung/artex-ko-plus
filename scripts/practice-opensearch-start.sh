#!/bin/sh
# 로컬 실습용 OpenSearch 를 띄우고 ARTEX 「로그 연결 → OpenSearch」로 바로 시험할 수 있게 준비한다.
# 로그를 눈으로 보는 OpenSearch Dashboards(http://127.0.0.1:5602)도 함께 띄운다.
# 여러 번 실행해도 안전하다: 비밀번호와 데이터는 유지하고, 샘플 로그만 현재 시각 기준으로 다시 만든다.
# local-start.sh 는 이 실습 환경이 떠 있으면 앱 컨테이너를 다시 만든 뒤 네트워크를 스스로 다시 붙인다.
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
grep -q '^PRACTICE_OS_DASHBOARDS_PASSWORD=' "$env_file" ||
  printf 'PRACTICE_OS_DASHBOARDS_PASSWORD=%s\n' "$(secret)" >> "$env_file"
[ -s "$secrets/reader.password" ] || secret > "$secrets/reader.password"
chmod 600 "$env_file" "$secrets/reader.password"

compose config --quiet
compose up -d --wait --wait-timeout 240 practice-opensearch
compose exec -T practice-opensearch cat /usr/share/opensearch/config/esnode.pem > "$secrets/esnode.pem"
compose exec -T practice-opensearch cat /usr/share/opensearch/config/root-ca.pem > "$secrets/root-ca.pem"
chmod 644 "$secrets/root-ca.pem" # 공개 데모 CA. Dashboards 컨테이너(uid 1000)가 읽는다.
python3 -I scripts/practice-opensearch-setup.py --secrets "$secrets"
compose up -d practice-log-shipper

# Dashboards 서버 계정 kibanaserver 는 데모 기본 비밀번호를 가진 예약 계정이라 관리자 API 로는
# 바꿀 수 없다. 노드 안에서 데모 슈퍼 관리자 인증서로 바꾼다(비밀번호는 표준 입력으로만 넘긴다).
dash_password=$(sed -n 's/^PRACTICE_OS_DASHBOARDS_PASSWORD=//p' "$env_file")
printf '{"password":"%s","description":"실습 Dashboards 서버 계정"}' "$dash_password" |
  compose exec -T practice-opensearch curl -sS --fail -o /dev/null -X PUT \
    --cacert config/root-ca.pem --cert config/kirk.pem --key config/kirk-key.pem \
    -H 'Content-Type: application/json' --data-binary @- \
    https://localhost:9200/_plugins/_security/api/internalusers/kibanaserver
unset dash_password
compose up -d --wait --wait-timeout 300 practice-dashboards
python3 -I scripts/practice-opensearch-setup.py --secrets "$secrets" --step dashboards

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
printf 'Dashboards: http://127.0.0.1:5602  계정 admin, 비밀번호: sed -n %s %s\n' "'s/^PRACTICE_OS_ADMIN_PASSWORD=//p'" "$env_file"
printf '실제 공격 로그까지 쌓으려면 ./scripts/practice-logs-start.sh 로 감사 프록시 경로를 켜세요.\n'
