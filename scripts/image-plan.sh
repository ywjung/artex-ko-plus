#!/bin/sh
# 공개 이미지를 무엇으로 만들고 어떤 이름을 붙일지 정한다(.github/workflows/publish-image.yml 이 부른다).
#
#   ./scripts/image-plan.sh build push <커밋>         그 커밋. OS 패키지는 이번 주에 받은 것이 있으면 다시 쓴다
#   ./scripts/image-plan.sh build schedule            검사를 통과한 마지막 커밋. OS 패키지가 지난주 것이면 새로 받는다
#   ./scripts/image-plan.sh build workflow_dispatch   위와 같되, 이번 주에 받았더라도 다시 받는다
#   ./scripts/image-plan.sh names <커밋>              검사를 모두 통과한 이미지에 붙일 이름. 이력이 있는 저장소에서 부른다
#
# build 는 commit=…, os=… 두 줄을 낸다. 만들 것이 없으면 commit 이 비어 있다. os 는 OS 패키지를 받은 주이고,
# 같은 주에 다시 받으면 2026-52.2 처럼 번호가 붙는다. 이 값이 같으면 지난 이미지의 층을 그대로 다시 쓴다. 그래야 새
# 커밋을 받는 사람이 OS 패키지까지 다시 내려받지 않는다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh
. scripts/prebuilt-image.sh

known=true
prebuilt_ask_verified || known=false
need_known() {
  [ "$known" = true ] || {
    printf '공개 이미지의 latest 가 어느 커밋인지 %s 에서 읽지 못했습니다.\n' "${prebuilt_repository%%/*}" >&2
    exit 1
  }
}

case "${1:-} ${2:-}" in
  'build push')
    commit=$3 os=$(local_env_os_week)
    case "$prebuilt_verified_os" in "$os".*) os=$prebuilt_verified_os ;; esac
    ;;
  'build schedule' | 'build workflow_dispatch')
    need_known
    commit=$prebuilt_verified os=$(local_env_os_week)
    case "$prebuilt_verified_os" in
      "$os" | "$os".*)
        if [ "$2" = schedule ]; then
          printf 'OS 패키지를 이번 주(%s)에 이미 받았습니다. 만들 것이 없습니다.\n' "$os" >&2
          commit=
        else
          again=${prebuilt_verified_os#"$os"}
          again=${again#.}
          os=$os.$((${again:-1} + 1))
        fi
        ;;
    esac
    ;;
  names\ ?*)
    # 예전 커밋의 이미지를 다시 만드는 동안 더 새로운 커밋이 통과했을 수 있다. 그때 latest 를 되돌리지 않는다.
    need_known
    printf '%s\n' "$2"
    if [ "$2" != "$prebuilt_verified" ] && git merge-base --is-ancestor "$2" "$prebuilt_verified"; then
      printf 'latest 는 이미 더 새로운 커밋(%.7s)을 가리켜 그대로 둡니다.\n' "$prebuilt_verified" >&2
    else
      printf 'latest\n'
    fi
    exit 0
    ;;
  *)
    sed -n '2,/^set /s/^# \{0,1\}//p' "$0" >&2
    exit 2
    ;;
esac
printf 'commit=%s\nos=%s\n' "$commit" "$os"
