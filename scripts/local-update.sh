#!/bin/sh
# AegisLoop 를 새 버전으로 올린다: 백업 → 소스 받기 → 이미지 받기(없으면 빌드) → 상태 확인.
#
#   ./scripts/local-update.sh               새 커밋이 있으면 올린다
#   ./scripts/local-update.sh --rebuild     새 커밋이 없어도 소스에서 다시 빌드한다
#   ./scripts/local-update.sh --no-backup   백업을 건너뛴다(방금 받아 뒀을 때)
#
# 소스는 지금 브랜치가 따라가는 원격에서 `git pull --ff-only` 로 받는다. 직접 고친 파일이 있어 그대로
# 받을 수 없으면 아무것도 바꾸지 않고 멈춘다. 이미지를 준비하는 동안에는 예전 버전이 계속 돌고, 그 뒤
# 컨테이너를 바꾸는 잠깐만 끊긴다. 진행 중인 작업이 있으면 끝난 뒤에 올린다.
#
# 올린 뒤 문제가 생기면 예전 커밋으로 돌아가 다시 빌드한다(스크립트가 끝에 명령을 알려 준다). DB 까지
# 되돌려야 하면 올리기 전에 받은 백업으로 ./scripts/local-restore.sh 를 쓴다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh
local_env_load

backup=1
rebuild=0
for arg in "$@"; do
  case "$arg" in
    --no-backup) backup=0 ;;
    --rebuild) rebuild=1 ;;
    *)
      printf '알 수 없는 옵션입니다: %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done
if [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음). ./scripts/local-start.sh 로 시작하세요.\n' >&2
  exit 1
fi
if ! git rev-parse --git-dir >/dev/null 2>&1; then
  printf 'git 저장소가 아닙니다. 새 소스를 이 폴더에 풀고 ./scripts/local-start.sh 를 실행하세요.\n' >&2
  exit 1
fi

before=$(git rev-parse HEAD)
printf '새 버전이 있는지 확인하는 중...\n'
if ! git fetch --quiet; then
  printf '원격 저장소에 닿지 못했습니다. 네트워크와 접근 권한을 확인하세요.\n' >&2
  exit 1
fi
if ! upstream=$(git rev-parse '@{upstream}' 2>/dev/null); then
  printf '지금 브랜치가 따라가는 원격 브랜치가 없습니다. git branch -u origin/main 처럼 정해 주세요.\n' >&2
  exit 1
fi
if [ "$before" = "$upstream" ] && [ "$rebuild" = 0 ]; then
  printf '이미 최신입니다(%s). 다시 빌드하려면 --rebuild 를 붙이세요.\n' "$(git rev-parse --short HEAD)"
  exit 0
fi
if ! git merge-base --is-ancestor "$before" "$upstream"; then
  printf '이 폴더에 원격에 없는 커밋이 있어 그대로 올릴 수 없습니다. git status 로 확인하세요.\n' >&2
  exit 1
fi
if [ "$before" != "$upstream" ]; then
  printf '받을 변경:\n'
  git log --oneline "$before..$upstream" | sed 's/^/  /'
fi

if [ "$backup" = 1 ]; then
  printf '\n올리기 전에 백업합니다.\n'
  ./scripts/local-backup.sh
fi

if [ "$before" != "$upstream" ]; then
  printf '\n소스를 받는 중...\n'
  if ! git pull --ff-only --quiet; then
    printf '소스를 받지 못했습니다. 직접 고친 파일과 겹치는지 git status 로 확인하세요. 아무것도 바꾸지 않았습니다.\n' >&2
    exit 1
  fi
fi

if [ "$rebuild" = 1 ]; then export ARTEX_PREBUILT=0; fi
printf '\n새 버전을 준비해 띄우는 중... (몇 분 걸립니다)\n'
if ! ARTEX_START_SUMMARY=0 ./scripts/local-start.sh; then
  printf '\n띄우지 못했습니다. 예전 버전으로 돌아가려면:\n  git reset --hard %s && ./scripts/local-start.sh\n' "$before" >&2
  exit 1
fi

port=${ARTEX_LOCAL_PORT:-8787}
health=$(curl --noproxy '*' --silent --max-time 10 "http://127.0.0.1:$port/api/health" || true)
version=$(printf '%s' "$health" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
if [ -z "$version" ]; then
  printf '\n올렸지만 앱이 응답하지 않습니다. ./scripts/local-status.sh 로 확인하세요.\n' >&2
  exit 1
fi
printf '\n올렸습니다. 지금 버전: %s\n' "$version"
if [ "$before" != "$(git rev-parse HEAD)" ]; then
  printf '문제가 있으면 예전 버전으로: git reset --hard %s && ./scripts/local-start.sh\n' "$(git rev-parse --short "$before")"
fi
printf '소스에서 빌드하면 Docker 빌드 캐시가 늘어납니다. 디스크가 모자라면 docker builder prune 으로 비우세요.\n'
