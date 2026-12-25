#!/bin/sh
# OpenSearch(OpenSearch, Dashboards, 로그 수집기)를 끈다. 앱과 실습 대상은 그대로 둔다.
#   ./scripts/opensearch-stop.sh                 끈다. 데이터와 비밀번호는 남는다.
#   ./scripts/opensearch-stop.sh --delete-data   끄고 데이터와 비밀번호까지 지운다(되돌릴 수 없다).
# 끈 뒤로는 local-start.sh 가 함께 띄우지 않는다. 다시 켜려면 ./scripts/opensearch-start.sh.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh
local_env_load
. scripts/practice-env.sh
project=${ARTEX_PROJECT_NAME:-artex-local}
delete=false
case "${1:-}" in
  '') ;;
  --delete-data) delete=true ;;
  *)
    printf '사용법: %s [--delete-data]\n' "$0" >&2
    exit 2
    ;;
esac
if [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음). 끌 것이 없습니다.\n' >&2
  exit 1
fi
# Docker 가 꺼져 있으면 컨테이너도 데이터도 지울 수 없고, 켤 때 다시 떠오른다. 껐다고 말하지 않는다.
need_docker
compose() { docker compose --env-file .env.local -f docker-compose.local.yml --profile opensearch "$@"; }

rm -f "$practice_secrets/enabled"
compose rm -sf dashboards log-shipper opensearch >/dev/null 2>&1 || true
if [ "$delete" = true ]; then
  for name in practice-os-data practice-os-shipper-state; do
    docker volume rm "${project}_$name" >/dev/null 2>&1 || true
  done
  for file in compose.env reader.password esnode.pem root-ca.pem connection.txt internal_users.yml; do
    rm -f "$practice_secrets/$file"
  done
  rm -rf "$practice_secrets/tls"
  printf 'OpenSearch 를 끄고 데이터와 비밀번호를 지웠습니다.\n'
else
  printf 'OpenSearch 를 껐습니다. 데이터와 비밀번호는 남아 있습니다.\n'
fi
printf '다시 켜려면 ./scripts/opensearch-start.sh 를 실행하세요.\n'
