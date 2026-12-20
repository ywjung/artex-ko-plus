# 실습 환경(Juice Shop, 감사 프록시, OpenSearch)을 compose 로 띄울 때 쓰는 값과 함수.
# local-start.sh 와 practice-opensearch-*.sh 가 불러 쓴다(실행하지 않는다).
#
# 실습 환경은 docker-compose.local.yml 의 서비스다. Juice Shop 과 감사 프록시는 기본으로 뜨고,
# OpenSearch 는 프로필로 묶여 있어 켜 둔 표시(enabled 파일)가 있을 때만 스택과 함께 뜬다.
practice_secrets=.local-runtime/practice-opensearch
practice_logs=evidence-local/juice-shop-defense/logs

# 감사 프록시가 기록 폴더에 쓸 수 있게 폴더를 만들고, 컨테이너를 지금 사용자로 실행하게 한다.
practice_prepare() {
  mkdir -p "$practice_logs"
  chmod 700 evidence-local/juice-shop-defense "$practice_logs"
  PRACTICE_UID=$(id -u)
  PRACTICE_GID=$(id -g)
  export PRACTICE_UID PRACTICE_GID
}

# OpenSearch 를 켜 둔 상태인지. 비밀값 파일과 CA 파일이 없으면 compose 가 띄울 수 없으므로 함께 본다.
practice_opensearch_enabled() {
  [ -f "$practice_secrets/enabled" ] && [ -s "$practice_secrets/compose.env" ] && [ -s "$practice_secrets/root-ca.pem" ]
}

# 예전에는 실습 환경이 스택과 따로 된 compose 프로젝트였다. 그때 OpenSearch 프로젝트의 이름.
# 기본 스택(artex-local)일 때만 찾는다. 다른 이름으로 띄운 스택이 기본 스택의 데이터를 가져가지 않게 한다.
practice_opensearch_legacy_project() {
  if [ -n "${PRACTICE_OS_LEGACY_PROJECT+x}" ]; then
    printf '%s' "$PRACTICE_OS_LEGACY_PROJECT"
  elif [ "${ARTEX_PROJECT_NAME:-artex-local}" = artex-local ]; then
    printf 'artex-practice-opensearch'
  fi
}

practice_project_containers() {
  docker ps -aq --filter "label=com.docker.compose.project=$1"
}

# 예전 방식의 Juice Shop 과 감사 프록시를 치운다. 같은 포트와 이름을 쓰므로 남아 있으면 새 서비스가 뜨지 못한다.
# 컨테이너에 남는 데이터는 없다(Juice Shop 은 뜰 때마다 초기 상태다). 요청 기록(evidence-local)은 그대로다.
# OpenSearch 는 데이터가 있으므로 여기서 건드리지 않고 practice-opensearch-start.sh 가 옮긴다.
practice_retire_legacy() {
  [ "${ARTEX_PROJECT_NAME:-artex-local}" = artex-local ] || return 0
  practice_retired=false
  for practice_old in artex-practice-observer artex-practice; do
    practice_ids=$(practice_project_containers "$practice_old")
    [ -n "$practice_ids" ] || continue
    # shellcheck disable=SC2086 # 컨테이너 ID 여러 개를 낱말로 나눠 넘긴다.
    docker rm -f $practice_ids >/dev/null
    practice_retired=true
  done
  for practice_net in artex-practice-observe artex-practice_default; do
    docker network inspect "$practice_net" >/dev/null 2>&1 || continue
    docker network disconnect "$practice_net" artex-local-artex-1 >/dev/null 2>&1 || true
    docker network rm "$practice_net" >/dev/null 2>&1 || true
    practice_retired=true
  done
  if [ "$practice_retired" = true ]; then
    printf '예전 방식으로 떠 있던 실습 대상(Juice Shop, 감사 프록시)을 정리했습니다. 이제 스택과 함께 뜹니다.\n'
  fi
}

# 서비스 이름을 바꾸기 전의 이름(practice-*)으로 떠 있는 컨테이너를 치운다. 같은 포트를 쓰므로 남아 있으면
# 새 이름의 서비스가 뜨지 못한다. 데이터는 볼륨에 있어 그대로 이어진다.
practice_retire_renamed() {
  practice_renamed=false
  for practice_old in practice-juice-shop practice-observer practice-dashboards practice-log-shipper practice-opensearch; do
    practice_ids=$(docker ps -aq --filter "label=com.docker.compose.project=${ARTEX_PROJECT_NAME:-artex-local}" \
      --filter "label=com.docker.compose.service=$practice_old")
    [ -n "$practice_ids" ] || continue
    # shellcheck disable=SC2086 # 컨테이너 ID 여러 개를 낱말로 나눠 넘긴다.
    docker rm -f $practice_ids >/dev/null
    practice_renamed=true
  done
  if [ "$practice_renamed" = true ]; then
    printf '예전 이름(practice-*)의 컨테이너를 정리했습니다. 새 이름으로 다시 뜹니다.\n'
  fi
}
