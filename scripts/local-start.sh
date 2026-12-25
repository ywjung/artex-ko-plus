#!/bin/sh
# 이 폴더의 소스로 스택을 띄운다. 같은 커밋으로 만들어 둔 이미지가 있으면 받고, 없으면 빌드한다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
. scripts/local-env.sh
local_env_load

# 사전 점검: 새 기기에서도 무엇이 빠졌는지 바로 알도록, docker 와 docker compose(v2)와
# 데몬을 확인한 뒤 분명한 안내를 남기고 멈춘다(없으면 아래 docker compose 가 날 오류만 낸다).
if ! command -v docker >/dev/null 2>&1; then
  printf 'docker 를 찾을 수 없습니다. 먼저 Docker 를 설치하세요(설치 도우미: ./install.sh).\n' >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  printf 'docker compose(v2)를 찾을 수 없습니다. Docker 를 최신으로 올리거나 compose 플러그인을 설치하세요.\n' >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  printf 'Docker 데몬에 연결하지 못했습니다. Docker 가 실행 중인지, 이 사용자에게 권한이 있는지 확인하세요(리눅스: docker 그룹에 추가한 뒤 다시 로그인).\n' >&2
  exit 1
fi

first_install=false
if [ ! -e .env.local ]; then
  first_install=true
  password=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
  printf 'POSTGRES_PASSWORD=%s\n' "$password" > .env.local
  local_env_remember
fi
mkdir -p .local-runtime data
if [ ! -e .local-runtime/jwt.key ]; then
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > .local-runtime/jwt.key
fi
if [ ! -s .env.local ] || [ ! -s .local-runtime/jwt.key ]; then
  printf 'Existing .env.local or JWT key is empty; restore it instead of rotating credentials.\n' >&2
  exit 1
fi
chmod 600 .env.local .local-runtime/jwt.key

# 인터넷이 없는 서버용 묶음(scripts/make-offline-bundle.sh)이면 함께 온 이미지를 먼저 불러온다. 이미 있으면 넘어간다.
if [ -f offline/images.txt ]; then
  missing=false
  while IFS= read -r image; do
    docker image inspect "$image" >/dev/null 2>&1 || missing=true
  done <offline/images.txt
  if [ "$missing" = true ]; then
    printf '함께 온 이미지를 불러오는 중... (몇 분 걸립니다)\n'
    gzip -dc offline/images.tar.gz | docker load
  fi
fi

set -- --env-file .env.local -f docker-compose.local.yml
if [ -f .local-runtime/attack-range/bridge/compose.env ]; then
  set -- "$@" --env-file .local-runtime/attack-range/bridge/compose.env -f docker-compose.range-bridge.yml
fi
if docker network inspect aegis-offensive-lab aegis-vuln-bank-lab >/dev/null 2>&1; then
  set -- "$@" -f docker-compose.offensive-app.yml
fi
# 원격 접속 포워더를 컨테이너로 켜 뒀으면 같은 설정으로 함께 띄운다(scripts/remote-access-start.sh).
. scripts/remote-access-env.sh
if remote_access_container_enabled; then
  remote_access_export_saved
  mkdir -p .local-runtime/remote-access-tls
  set -- "$@" --profile remote-access
fi
# 실습 환경: Juice Shop 과 감사 프록시는 기본으로 함께 뜬다. OpenSearch 는 켜 뒀을 때만 함께 띄운다
# (scripts/opensearch-start.sh). 비밀값 파일을 함께 줘야 컨테이너가 같은 설정으로 유지된다.
. scripts/practice-env.sh
practice_prepare
practice_retire_legacy
practice_retire_renamed
opensearch_outdated=false
if practice_opensearch_enabled; then
  set -- "$@" --env-file "$practice_secrets/compose.env" --profile opensearch
elif practice_opensearch_outdated; then
  # 데모 인증서로 쓰던 설치. 인증서를 바꾸면 저장해 둔 로그 연결의 지문도 고쳐야 하므로 여기서 바꾸지 않는다.
  # 떠 있는 OpenSearch 컨테이너는 건드리지 않고 그대로 둔다.
  opensearch_outdated=true
fi
# 다른 프로그램이 쓰고 있는 포트가 있으면 여기서 알린다. 처음 설치할 때는 빈 포트로 바꿔 띄운다.
ports=check
[ "$first_install" = false ] || ports=fix
if practice_opensearch_enabled; then
  local_env_check_ports "$ports" opensearch || exit 1
else
  local_env_check_ports "$ports" || exit 1
fi
ARTEX_VERSION=${ARTEX_VERSION:-$(local_env_version)}
. scripts/prebuilt-image.sh
app_image=${ARTEX_LOCAL_IMAGE:-artex-ko-local:dev}
old_image=$(docker image inspect --format '{{.Id}}' "$app_image" 2>/dev/null || true)
# OS 패키지는 업데이트할 때 새로 받는다(local-update.sh 가 ARTEX_OS_WEEK 를 준다). 다시 띄우거나 고친 소스로 빌드할 때는
# 지금 이미지가 받아 둔 것을 그대로 쓴다. 그래야 빠르고, 인터넷이 없어도 빌드된다.
if [ -n "$old_image" ] && [ -z "${ARTEX_OS_WEEK+x}" ]; then ARTEX_OS_WEEK=$(prebuilt_os "$app_image"); fi
ARTEX_OS_WEEK=$(local_env_os_week)
export ARTEX_VERSION ARTEX_OS_WEEK
docker compose "$@" config --quiet
if prebuilt_use "$app_image"; then
  # 앱 말고 직접 빌드하는 것(켜 둔 원격 접속 포워더 등)은 작으므로 그대로 빌드한다.
  # 그런 것이 없을 때 나오는 경고는 숨긴다.
  # shellcheck disable=SC2046 # 서비스 이름을 낱말로 나눠 넘긴다.
  docker --log-level error compose "$@" build --quiet $(docker compose "$@" config --services | grep -vx artex)
  docker compose "$@" up -d --no-build --wait --wait-timeout 300
  # 받아 쓰던 예전 버전의 이미지는 지운다. 다른 곳에서 쓰고 있으면 Docker 가 남겨 둔다.
  if [ -n "$old_image" ] && [ "$old_image" != "$(docker image inspect --format '{{.Id}}' "$app_image")" ] &&
    [ -n "$(prebuilt_revision "$old_image")" ]; then
    docker image rm "$old_image" >/dev/null 2>&1 || true
  fi
else
  [ -f offline/images.txt ] || printf '%s 소스에서 빌드합니다.\n' "$prebuilt_why"
  docker compose "$@" up -d --build --wait --wait-timeout 300
fi

app=$(docker compose "$@" ps -q artex)
if [ "$opensearch_outdated" = true ]; then
  printf '\n! OpenSearch 가 예전 구성(개인 키가 공개된 데모 인증서와 기본 계정)으로 되어 있어 이번에는 건드리지 않았습니다.\n'
  printf '  ./scripts/opensearch-start.sh 를 실행하면 이 기기에서 만든 인증서로 바꾸고 기본 계정을 지웁니다.\n'
  printf '  데이터는 그대로입니다. 바꾼 뒤에는 로그 연결의 인증서 지문을 새 값으로 고쳐야 합니다.\n\n'
fi
# 예전 방식(스택과 따로 된 프로젝트)의 OpenSearch 가 아직 떠 있으면, 옮기기 전까지 앱이 닿도록 네트워크를 붙여 둔다.
legacy=$(practice_opensearch_legacy_project)
if [ -n "$legacy" ] && ! practice_opensearch_enabled && [ -n "$(practice_project_containers "$legacy")" ]; then
  docker network connect "${legacy}_default" "$app" >/dev/null 2>&1 || true
  printf '예전 방식의 OpenSearch 가 떠 있습니다. ./scripts/opensearch-start.sh 를 실행하면 데이터를 그대로 이 스택으로 옮깁니다.\n'
fi
# Docker Desktop 은 컨테이너의 네트워크가 바뀐 뒤 게시 포트 전달을 잃을 때가 있다. 그때는 컨테이너만 다시 시작한다.
port=$(docker compose "$@" port artex 8787 | sed 's/.*://')
if ! curl --noproxy '*' --fail --silent --max-time 5 "http://127.0.0.1:$port/api/health" >/dev/null; then
  docker restart "$app" >/dev/null
  attempt=0
  until curl --noproxy '*' --fail --silent --max-time 3 "http://127.0.0.1:$port/api/health" >/dev/null; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 20 ]; then
      printf '게시 포트가 돌아오지 않았습니다. 컨테이너 상태를 확인하세요.\n' >&2
      exit 1
    fi
    sleep 1
  done
fi
# 원격 접속 포워더를 호스트 방식으로 켜 둔 적이 있으면 같은 설정으로 다시 띄운다. 이미 떠 있으면 건드리지 않는다.
# 컨테이너 방식은 위에서 스택과 함께 떴다.
if [ -f .local-runtime/remote-access.conf ] && ! remote_access_container_enabled; then
  ./scripts/remote-access-start.sh --resume ||
    printf '원격 접속 포워더를 다시 띄우지 못했습니다. ./scripts/remote-access-start.sh 를 직접 실행해 보세요.\n' >&2
fi

# 무엇이 떴고 다음에 무엇을 하면 되는지. 다른 스크립트가 이어서 할 일이 있을 때는 ARTEX_START_SUMMARY=0 으로 끈다.
[ "${ARTEX_START_SUMMARY:-1}" = 1 ] || exit 0
ask_app() { curl --noproxy '*' --silent --max-time 5 "http://127.0.0.1:$port/api/$1" 2>/dev/null || true; }
printf '\nAegisLoop 가 떴습니다 (버전 %s).\n' "$(ask_app health | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')"
printf '  주소      http://127.0.0.1:%s/\n' "$port"
case "$(ask_app auth/status)" in
  *'"initialized":false'*)
    printf '  처음이면  http://127.0.0.1:%s/setup/ 에서 관리자(ARTEX) 비밀번호를 정하세요.\n' "$port"
    printf '            화면이 없는 서버라면 ./scripts/local-reset-password.sh 로 정합니다.\n'
    printf '  그다음    시스템 → LLM 에서 모델을 연결합니다. 순서는 앱의 도움말 → 「처음 시작하기」에 있습니다.\n'
    ;;
esac
printf '  상태 확인 ./scripts/local-status.sh\n'
