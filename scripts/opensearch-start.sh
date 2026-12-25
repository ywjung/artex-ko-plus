#!/bin/sh
# OpenSearch 를 AegisLoop 스택 안에 띄우고 ARTEX 「로그 연결 → OpenSearch」로 바로 시험할 수 있게 준비한다.
# 로그를 눈으로 보는 OpenSearch Dashboards(http://127.0.0.1:5602)와 로그 수집기도 함께 띄운다.
# 한 번 켜면 그 뒤로는 ./scripts/local-start.sh 가 스택과 함께 띄운다. 끄기는 ./scripts/opensearch-stop.sh.
# 여러 번 실행해도 안전하다: 비밀번호와 데이터는 유지하고, 샘플 로그만 현재 시각 기준으로 다시 만든다.
#
# 인증서는 이 기기에서 직접 만든다(.local-runtime/practice-opensearch/tls). OpenSearch 이미지의 데모 인증서는
# 개인 키가 공개되어 있어 쓰지 않는다. 데모 인증서로 쓰던 설치는 이 스크립트를 실행할 때 자체 인증서로 바뀌고,
# 데모 구성의 기본 계정도 지워진다. 인증서가 바뀌면 ARTEX 에 저장한 로그 연결의 인증서 지문을 새 값으로 고쳐야 한다.
# 인증서를 다시 만들려면 ARTEX_PRACTICE_OS_RENEW_CERT=1 을 준다.
#
# 예전 방식(스택과 따로 된 compose 프로젝트 artex-practice-opensearch)으로 쓰던 데이터가 있으면 처음 실행할 때
# 이 스택의 볼륨으로 복사해 그대로 이어 쓴다. 예전 볼륨은 지우지 않는다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
. scripts/local-env.sh
local_env_load
. scripts/practice-env.sh
project=${ARTEX_PROJECT_NAME:-artex-local}
secrets=$practice_secrets
env_file=$secrets/compose.env
os_port=${ARTEX_PRACTICE_OS_PORT:-9201}
dash_port=${ARTEX_PRACTICE_DASHBOARDS_PORT:-5602}
data_volumes='practice-os-data practice-os-shipper-state'
# OpenSearch 기본 비밀번호 정책(대·소문자, 숫자, 특수문자, 8자 이상)을 만족하는 무작위 값.
secret() { printf 'Pr%s!9z' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"; }
compose() {
  docker compose --env-file .env.local --env-file "$env_file" -f docker-compose.local.yml --profile opensearch "$@"
}
running() { [ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null || true)" = true ]; }
volume_exists() { docker volume inspect "$1" >/dev/null 2>&1; }

if [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음). ./scripts/local-start.sh 로 먼저 시작하세요.\n' >&2
  exit 1
fi
if [ -f offline/images.txt ] && ! grep -q 'opensearchproject/opensearch:' offline/images.txt; then
  printf '이 설치 묶음에는 OpenSearch 이미지가 없습니다. make-offline-bundle.sh --with-opensearch 로 만든 묶음을 쓰세요.\n' >&2
  exit 1
fi
need_docker
practice_prepare
mkdir -p "$secrets"
chmod 700 "$secrets"

# 예전 방식으로 쓰던 데이터가 있고 이 스택에는 아직 없으면 옮긴다.
legacy=$(practice_opensearch_legacy_project)
migrate=false
if [ -n "$legacy" ] && volume_exists "${legacy}_practice-os-data" && ! volume_exists "${project}_practice-os-data"; then
  migrate=true
fi

if [ ! -s "$env_file" ]; then
  if [ "$migrate" = true ] || volume_exists "${project}_practice-os-data"; then
    printf '%s 가 없는데 이전 OpenSearch 데이터가 남아 있어 관리자 비밀번호를 알 수 없습니다.\n' "$env_file" >&2
    printf '초기화하려면 ./scripts/opensearch-stop.sh --delete-data 를 실행하세요.\n' >&2
    exit 1
  fi
  printf 'PRACTICE_OS_ADMIN_PASSWORD=%s\nPRACTICE_OS_WRITER_PASSWORD=%s\n' "$(secret)" "$(secret)" > "$env_file"
fi
grep -q '^PRACTICE_OS_DASHBOARDS_PASSWORD=' "$env_file" ||
  printf 'PRACTICE_OS_DASHBOARDS_PASSWORD=%s\n' "$(secret)" >> "$env_file"
[ -s "$secrets/reader.password" ] || secret > "$secrets/reader.password"
chmod 600 "$env_file" "$secrets/reader.password"

# 인증서와 첫 기동용 계정 파일을 준비한다. 데모 인증서로 쓰던 설치(esnode.pem 이 남아 있다)나
# 인증서를 다시 만들라고 한 경우에는 인증서가 바뀐다.
had_data=false
if [ "$migrate" = true ] || volume_exists "${project}_practice-os-data"; then
  had_data=true
fi
# 처음 켤 때 포트가 겹치면 빈 포트로 바꾼다. 쓰던 설치라면 알리고 멈춘다.
ports=fix
[ "$had_data" = false ] || ports=check
local_env_check_ports "$ports" opensearch || exit 1
os_port=${ARTEX_PRACTICE_OS_PORT:-9201}
dash_port=${ARTEX_PRACTICE_DASHBOARDS_PORT:-5602}
if [ "${ARTEX_PRACTICE_OS_RENEW_CERT:-0}" = 1 ]; then
  rm -rf "$practice_tls"
fi
practice_opensearch_identity
cert_changed=false
if [ "$practice_tls_created" = true ] && [ "$had_data" = true ]; then
  cert_changed=true # 쓰던 설치의 인증서가 바뀌었다. 처음 설치라면 바뀐 것이 아니라 처음 만든 것이다.
fi
practice_prepare # 방금 만든 인증서의 내용 표시를 다시 계산한다.

app=$(compose ps -q artex 2>/dev/null || true)
if [ -z "$app" ] || ! running "$app"; then
  printf 'AegisLoop 앱이 실행 중이 아닙니다. ./scripts/local-start.sh 후 이 스크립트를 다시 실행하세요.\n' >&2
  exit 1
fi

# 서비스 이름을 바꾸기 전의 컨테이너(practice-opensearch)가 남아 있으면 같은 포트를 쓰고 있어 새 이름으로 띄울 수 없다.
if [ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$project" --filter 'label=com.docker.compose.service=practice-opensearch')" ]; then
  printf '예전 이름(practice-*)의 컨테이너가 남아 있습니다. ./scripts/local-start.sh 를 먼저 실행하세요.\n' >&2
  exit 1
fi

if [ "$migrate" = true ]; then
  printf '예전 방식(%s)의 OpenSearch 데이터를 이 스택으로 옮깁니다.\n' "$legacy"
  # 같은 포트와 같은 이름(practice-opensearch)을 쓰므로 예전 컨테이너를 먼저 내린다. 볼륨은 남는다.
  docker network disconnect "${legacy}_default" "$app" >/dev/null 2>&1 || true
  legacy_ids=$(practice_project_containers "$legacy")
  if [ -n "$legacy_ids" ]; then
    # shellcheck disable=SC2086 # 컨테이너 ID 여러 개를 낱말로 나눠 넘긴다.
    docker rm -f $legacy_ids >/dev/null
  fi
  docker network rm "${legacy}_default" >/dev/null 2>&1 || true
  # compose 가 이 스택의 볼륨을 만들게 한 뒤(컨테이너는 띄우지 않는다) 내용을 복사한다.
  compose create opensearch log-shipper >/dev/null 2>&1
  image=$(docker inspect --format '{{.Config.Image}}' "$(compose ps -aq opensearch)")
  undo_migration() {
    compose rm -sf log-shipper opensearch >/dev/null 2>&1 || true
    for name in $data_volumes; do
      docker volume rm "${project}_$name" >/dev/null 2>&1 || true
    done
    printf '데이터를 옮기지 못했습니다. 예전 볼륨은 그대로이며, 이 스택에 만든 볼륨은 지웠습니다.\n' >&2
    exit 1
  }
  for name in $data_volumes; do
    volume_exists "${legacy}_$name" || continue
    docker run --rm --user 0 --network none --entrypoint sh \
      -v "${legacy}_$name:/from:ro" -v "${project}_$name:/to" "$image" \
      -c 'cp -a /from/. /to/ && chown --reference=/from /to' || undo_migration
  done
fi

compose config --quiet
compose up -d --wait --wait-timeout 240 opensearch
# 데모 계정을 지우고, 계정·규칙·샘플을 준비한다. Dashboards 서버 계정의 비밀번호도 여기서 맞춘다.
# 탐지기의 규칙은 앱도 읽을 수 있게 파일로 남긴다. SIEM 개요가 지난 로그를 다시 검사할 때 쓴다.
python3 -I scripts/opensearch-setup.py --secrets "$secrets" --port "$os_port" --rules-file "$practice_rules"
rm -f "$secrets/esnode.pem" "$secrets/root-ca.pem" # 데모 인증서 시절에 꺼내 두던 사본
compose up -d log-shipper
compose up -d --wait --wait-timeout 300 dashboards
python3 -I scripts/opensearch-setup.py --secrets "$secrets" --port "$os_port" --dashboards-port "$dash_port" --step dashboards
# 여기까지 왔으면 켜 둔 것으로 표시한다. 이 표시가 있으면 local-start.sh 가 스택과 함께 띄운다.
: > "$secrets/enabled"

# Docker Desktop 은 컨테이너의 네트워크가 바뀐 뒤 게시 포트 전달을 잃을 때가 있다. 그때는 앱만 다시 시작한다.
if [ "$migrate" = true ]; then
  app_port=$(compose port artex 8787 | sed 's/.*://')
  if ! curl --noproxy '*' --fail --silent --max-time 5 "http://127.0.0.1:$app_port/api/health" >/dev/null; then
    docker restart "$app" >/dev/null
    compose up -d --wait --wait-timeout 120 --no-deps artex >/dev/null 2>&1 || true
  fi
fi
status=$(compose exec -T artex curl --noproxy '*' -ks -o /dev/null -w '%{http_code}' --max-time 10 https://practice-opensearch:9200/ || true)
if [ "$status" != 401 ]; then
  printf 'ARTEX 앱에서 https://practice-opensearch:9200 에 닿지 않습니다 (HTTP %s).\n' "$status" >&2
  exit 1
fi
printf '\nARTEX 앱 → https://practice-opensearch:9200 연결 확인 완료\n'
printf '호스트에서 직접 확인: https://127.0.0.1:%s (연결 정보: %s/connection.txt)\n' "$os_port" "$secrets"
printf 'Dashboards: http://127.0.0.1:%s  계정 admin, 비밀번호: sed -n %s %s\n' "$dash_port" "'s/^PRACTICE_OS_ADMIN_PASSWORD=//p'" "$env_file"
# 앱의 로그 연결도 등록한다. 한 번만 한다: 그 뒤에 화면에서 지우거나 고쳤다면 그대로 둔다.
if [ ! -f "$secrets/connected" ]; then
  if python3 -I scripts/opensearch-setup.py --secrets "$secrets" --port "$os_port" --step source |
    compose exec -T artex /app/artex logs connect; then
    : > "$secrets/connected"
  else
    printf '로그 연결은 등록하지 못했습니다. 화면의 Defensive → 로그 연결에서 %s/connection.txt 의 값으로 추가하세요.\n' "$secrets" >&2
  fi
fi
printf '실습 대상(http://juice-shop:3000)으로 간 요청은 감사 프록시가 기록하고 로그 수집기가 OpenSearch 로 보냅니다.\n'
if [ "$cert_changed" = true ]; then
  printf '\n! OpenSearch 인증서가 바뀌었습니다. ARTEX 에 저장해 둔 로그 연결은 예전 인증서의 지문을 기억하고 있어,\n'
  printf '  고치기 전에는 연결되지 않습니다. Defensive → 로그 연결에서 연결을 열어 「인증서 SHA-256」을\n'
  printf '  위에 출력된 새 값으로 바꿔 저장하세요(같은 값이 %s/connection.txt 에 있습니다).\n' "$secrets"
fi
if [ "$migrate" = true ]; then
  printf '\n예전 데이터를 옮겼습니다. 예전 볼륨은 남겨 두었습니다. 확인한 뒤 지우려면:\n'
  printf '  docker volume rm %s_practice-os-data %s_practice-os-shipper-state\n' "$legacy" "$legacy"
fi
