#!/bin/sh
# Build and start the local source checkout without changing upstream deployment.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077

if [ ! -e .env.local ]; then
  password=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
  printf 'POSTGRES_PASSWORD=%s\n' "$password" > .env.local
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
# 화면 상단에 보이는 버전: 커밋 날짜와 커밋 ID. 커밋하지 않은 변경이 있으면 -dirty 가 붙는다.
# git 저장소가 아니면(압축 파일로 받은 소스) local-dev 로 둔다.
if [ -z "${ARTEX_VERSION:-}" ] && commit=$(git describe --always --dirty --abbrev=7 2>/dev/null); then
  ARTEX_VERSION="$(git log -1 --format=%cd --date=format:%Y%m%d 2>/dev/null)-$commit"
fi
case "${ARTEX_VERSION:-}" in
  '' | *[!A-Za-z0-9._-]*) ARTEX_VERSION=local-dev ;;
esac
export ARTEX_VERSION
docker compose "$@" config --quiet
docker compose "$@" up -d --build --wait --wait-timeout 180

# 앱 컨테이너가 다시 만들어지면 compose 밖에서 붙인 실습 네트워크가 풀린다. 실습 환경이 떠 있으면
# 여기서 다시 붙여, 재빌드 뒤에 실습 스크립트를 따로 돌리지 않아도 되게 한다.
# 감사 프록시 경로와 직접 경로는 둘 다 juice-shop 이름을 내주므로 하나만 붙인다(감사 프록시 우선).
app=$(docker compose "$@" ps -q artex)
running() { [ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null || true)" = true ]; }
member() {
  docker inspect --format '{{json .NetworkSettings.Networks}}' "$app" |
    python3 -c 'import json,sys; sys.exit(0 if sys.argv[1] in json.load(sys.stdin) else 1)' "$1"
}
attach() {
  member "$1" && return 0
  docker network connect "$1" "$app"
  printf '실습 네트워크 다시 연결: %s\n' "$1"
  reattached=true
}
reattached=false
if running artex-practice-observer-observer-1; then
  attach artex-practice-observe
elif running artex-practice-juice-shop-1; then
  attach artex-practice_default
fi
if running artex-practice-opensearch-practice-opensearch-1; then
  attach artex-practice-opensearch_default
fi
# Docker Desktop 은 네트워크가 바뀐 뒤 게시 포트 전달을 잃을 때가 있다. 그때는 컨테이너만 다시 시작한다.
if [ "$reattached" = true ]; then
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
fi
# 원격 접속 포워더를 호스트 방식으로 켜 둔 적이 있으면 같은 설정으로 다시 띄운다. 이미 떠 있으면 건드리지 않는다.
# 컨테이너 방식은 위에서 스택과 함께 떴다.
if [ -f .local-runtime/remote-access.conf ] && ! remote_access_container_enabled; then
  ./scripts/remote-access-start.sh --resume ||
    printf '원격 접속 포워더를 다시 띄우지 못했습니다. ./scripts/remote-access-start.sh 를 직접 실행해 보세요.\n' >&2
fi
