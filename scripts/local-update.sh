#!/bin/sh
# AegisLoop 를 새 버전으로 올린다: 백업 → 소스 받기 → 이미지 받기(없으면 빌드) → 상태 확인.
#
#   ./scripts/local-update.sh               검사를 통과한 새 버전이나 새로 만든 이미지가 있으면 올린다
#   ./scripts/local-update.sh --unverified  검사가 안 끝났거나 통과하지 못한 커밋까지 모두 받는다
#   ./scripts/local-update.sh --rebuild     새 커밋이 없어도 OS 패키지를 새로 받아 소스에서 다시 빌드한다
#   ./scripts/local-update.sh --no-backup   백업을 건너뛴다(방금 받아 뒀을 때)
#   ./scripts/local-update.sh --source-only 소스만 받는다(update.sh 의 로컬 컴파일이 쓴다)
#
# 소스는 지금 브랜치가 따라가는 원격에서 받되, 자동 검사와 새 기기 설치를 모두 통과한 마지막 커밋에서 멈춘다. 직접
# 고친 파일이 있어 그대로 받을 수 없으면 아무것도 바꾸지 않고 멈춘다. 이미지를 준비하는 동안에는 예전 버전이 계속
# 돌고, 그 뒤 컨테이너를 바꾸는 잠깐만 끊긴다. 진행 중인 작업이 있으면 끝난 뒤에 올린다.
#
# 새 커밋이 없어도 공개 이미지는 주마다 OS 패키지(에이전트가 쓰는 Chromium 등)의 보안 수정을 받아 다시 나온다. 그것도
# 새 버전으로 보고 받는다.
#
# 올린 뒤 문제가 생기면 예전 커밋으로 돌아가 다시 빌드한다(스크립트가 끝에 명령을 알려 준다). DB 까지
# 되돌려야 하면 올리기 전에 받은 백업으로 ./scripts/local-restore.sh 를 쓴다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh
local_env_load
. scripts/prebuilt-image.sh

backup=1
rebuild=0
source_only=0
unverified=0
for arg in "$@"; do
  case "$arg" in
    --no-backup) backup=0 ;;
    --rebuild) rebuild=1 ;;
    --source-only) source_only=1 ;;
    --unverified) unverified=1 ;;
    *)
      printf '알 수 없는 옵션입니다: %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done
if [ "$source_only" = 0 ] && [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음). ./scripts/local-start.sh 로 시작하세요.\n' >&2
  exit 1
fi
[ "$source_only" = 1 ] || need_docker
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
if ! git merge-base --is-ancestor "$before" "$upstream"; then
  printf '이 폴더에 원격에 없는 커밋이 있어 그대로 올릴 수 없습니다. git status 로 확인하세요.\n' >&2
  exit 1
fi

# 어디까지 받을지 정한다. 검사를 통과한 버전이 어느 것인지 모르면 짐작하지 않고 멈춘다.
target=$upstream
answered=1
prebuilt_ask_verified || answered=0
if [ "$before" != "$upstream" ] && [ "$unverified" = 0 ]; then
  if [ "$answered" = 0 ]; then
    printf '새 커밋이 있지만, 검사를 통과한 것이 어디까지인지 %s 에서 알아내지 못했습니다. 잠시 뒤 다시 실행하세요.\n' "${prebuilt_repository%%/*}" >&2
    printf '검사와 관계없이 모두 받으려면 --unverified 를 붙이세요. 아무것도 바꾸지 않았습니다.\n' >&2
    exit 1
  fi
  if ! git merge-base --is-ancestor "$prebuilt_verified" "$upstream" 2>/dev/null; then
    printf '지금 브랜치가 따라가는 원격에는 검사를 통과한 버전(%.7s)이 없어, 새 커밋이 통과했는지 알 수 없습니다.\n' "$prebuilt_verified" >&2
    printf '그래도 받으려면 --unverified 를 붙이세요. 아무것도 바꾸지 않았습니다.\n' >&2
    exit 1
  fi
  # 지금 버전이 통과한 마지막 버전보다 새로우면 되돌리지 않고 그대로 둔다.
  target=$before
  if git merge-base --is-ancestor "$before" "$prebuilt_verified"; then target=$prebuilt_verified; fi
fi
waiting=$(git rev-list --count "$target..$upstream")
if [ "$before" != "$target" ]; then
  printf '받을 변경:\n'
  git log --oneline "$before..$target" | sed 's/^/  /'
fi
if [ "$waiting" != 0 ]; then
  printf '새 커밋 %s개는 검사가 아직 끝나지 않았거나 통과하지 못해 받지 않습니다(--unverified 를 붙이면 받습니다).\n' "$waiting"
  printf '  검사 상태: https://github.com/%s/actions\n' "${prebuilt_repository#*/}"
fi
this_week=$(local_env_os_week)
if [ "$before" = "$target" ] && [ "$rebuild" = 0 ]; then
  app_image=${ARTEX_LOCAL_IMAGE:-artex-ko-local:dev}
  if [ "$source_only" = 0 ] && prebuilt_renewed "$app_image"; then
    printf '소스는 이미 최신입니다(%s). 같은 버전으로 새로 만든 이미지가 있어 그것으로 바꿉니다.\n' "$(git rev-parse --short HEAD)"
    printf 'OS 패키지(에이전트가 쓰는 Chromium 등)의 보안 수정이 들어 있습니다.\n'
    export ARTEX_PREBUILT=new
  else
    if [ "$waiting" = 0 ]; then
      printf '이미 최신입니다(%s). 다시 빌드하려면 --rebuild 를 붙이세요.\n' "$(git rev-parse --short HEAD)"
    else
      printf '검사를 통과한 버전 가운데서는 이미 최신입니다(%s).\n' "$(git rev-parse --short HEAD)"
    fi
    [ "$source_only" = 0 ] || exit 0
    if prebuilt_wanted; then
      [ "$answered" = 1 ] ||
        printf '%s 에 닿지 못해, 이 버전의 이미지가 새로 나왔는지는 확인하지 못했습니다.\n' "${prebuilt_repository%%/*}"
    elif os_week=$(prebuilt_os "$app_image") && [ "${os_week%%.*}" != "$this_week" ]; then
      printf '%s 소스에서 빌드한 이미지를 쓰고 있습니다. OS 패키지(에이전트가 쓰는 Chromium 등)의 보안 수정은 --rebuild 로 받습니다.\n' "$prebuilt_why"
    fi
    exit 0
  fi
fi

if [ "$backup" = 1 ] && [ "$source_only" = 0 ]; then
  printf '\n올리기 전에 백업합니다.\n'
  ./scripts/local-backup.sh
fi

if [ "$before" != "$target" ]; then
  printf '\n소스를 받는 중...\n'
  if ! git merge --ff-only --quiet "$target"; then
    printf '소스를 받지 못했습니다. 직접 고친 파일과 겹치는지 git status 로 확인하세요. 아무것도 바꾸지 않았습니다.\n' >&2
    exit 1
  fi
fi
[ "$source_only" = 0 ] || exit 0

if [ "$rebuild" = 1 ]; then export ARTEX_PREBUILT=0; fi
# 받을 이미지가 없어 소스에서 빌드하게 되면 OS 패키지도 이번 주의 것으로 받는다.
export ARTEX_OS_WEEK="$this_week"
printf '\n새 버전을 준비해 띄우는 중... (몇 분 걸립니다)\n'
if ! ARTEX_START_SUMMARY=0 ./scripts/local-start.sh; then
  if [ "$before" = "$target" ]; then
    printf '\n띄우지 못했습니다. ./scripts/local-status.sh 로 확인하세요.\n' >&2
  else
    printf '\n띄우지 못했습니다. 예전 버전으로 돌아가려면:\n  git reset --hard %s && ./scripts/local-start.sh\n' "$before" >&2
  fi
  exit 1
fi

if [ "${ARTEX_PREBUILT:-1}" = new ] && prebuilt_renewed "$app_image"; then
  printf '\n새 이미지를 받지 못해 바꾸지 않았습니다. 지금 이미지로 계속 돌고 있습니다. 잠시 뒤 다시 실행하세요.\n' >&2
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
