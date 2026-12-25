#!/bin/sh
# 인터넷이 없는 서버에 설치할 묶음을 만든다. 소스와 필요한 컨테이너 이미지가 파일 하나에 들어간다.
# 인터넷이 되는 기기에서 만들고, 서버로 옮겨 풀면 빌드도 내려받기도 없이 뜬다. 서버의 메모리가 작아
# 빌드하기 어려울 때도 쓴다.
#
#   ./scripts/make-offline-bundle.sh                          이 기기와 같은 CPU 의 서버용
#   ./scripts/make-offline-bundle.sh --platform linux/amd64   Intel·AMD 서버용(Apple Silicon Mac 에서 만들 때)
#   ./scripts/make-offline-bundle.sh --with-opensearch        OpenSearch, 로그 수집기, Dashboards 도 담는다
#
# release-artifacts/aegisloop-offline-<버전>-<CPU>.tar.gz 를 만든다. 서버에서:
#   tar xzf aegisloop-offline-….tar.gz && cd aegisloop-offline-… && ./install.sh --server
# 서버에는 Docker Engine 과 compose 플러그인이 이미 있어야 한다. 새 버전으로 올릴 때는 새 묶음을 쓰던 폴더에
# 덮어 풀고(tar --strip-components=1) ./scripts/local-start.sh 를 실행한다. 데이터와 비밀값은 그대로다.
#
# 커밋한 소스만 담는다. 비밀값, 데이터, 백업은 들어가지 않는다. 이 기기에서 쓰는 설치와 이미지는 건드리지 않는다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh
umask 022

platform=
with_opensearch=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --platform)
      [ "$#" -ge 2 ] || { printf '%s\n' '--platform 뒤에 linux/amd64 나 linux/arm64 를 적어 주세요.' >&2; exit 2; }
      platform=$2
      shift
      ;;
    --with-opensearch) with_opensearch=true ;;
    *)
      printf '사용법: %s [--platform linux/amd64|linux/arm64] [--with-opensearch]\n' "$0" >&2
      exit 2
      ;;
  esac
  shift
done
for tool in docker git python3 gzip tar; do
  command -v "$tool" >/dev/null 2>&1 || { printf '%s 이(가) 필요합니다.\n' "$tool" >&2; exit 1; }
done
need_docker
[ -n "$platform" ] || platform=linux/$(docker version --format '{{.Server.Arch}}')
case "$platform" in
  linux/amd64 | linux/arm64) ;;
  *) printf '만들 수 있는 것은 linux/amd64 와 linux/arm64 입니다: %s\n' "$platform" >&2; exit 2 ;;
esac
if ! git rev-parse --git-dir >/dev/null 2>&1; then
  printf 'git 으로 받은 소스에서 실행하세요. 커밋한 파일만 골라 담는 데 씁니다.\n' >&2
  exit 1
fi
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  printf '커밋하지 않은 변경이 있습니다. 묶음에는 마지막 커밋의 소스만 들어가므로 먼저 커밋하세요.\n' >&2
  exit 1
fi

version=$(git log -1 --format=%cd --date=format:%Y%m%d)-$(git rev-parse --short=7 HEAD)
name=aegisloop-offline-$version-${platform#linux/}
work=$(mktemp -d "${TMPDIR:-/tmp}/aegisloop-offline.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM
root=$work/$name
mkdir -p "$root" release-artifacts
git archive --format=tar HEAD | tar -xf - -C "$root"
mkdir "$root/offline"
printf '%s\n' "$version" >"$root/offline/version"

# 묶음 안의 compose 파일을 고친다: 빌드하지 않고, 함께 담는 이미지만 쓴다. 이미지 이름은 이 묶음만의 것으로
# 바꾼다. 원래 이름의 digest 는 docker load 로 옮기면 사라져서, 그대로 두면 서버가 다시 받으려고 한다.
set --
[ "$with_opensearch" = false ] || set -- --opensearch
python3 -I scripts/offline-compose.py --version "$version" "$@" "$root/docker-compose.local.yml" >"$work/images"

# fetch <이름> <저장소> <붙일 이름>: 그 CPU 의 이미지를 받는다. 이름으로 받으면 이 기기에서 쓰는 같은 이름의
# 이미지가 다른 CPU 의 것으로 바뀔 수 있으므로 내용(digest)으로 받는다.
fetch() {
  digest=$(docker buildx imagetools inspect --raw "$1" | python3 -I scripts/offline-compose.py --digest "$platform")
  docker pull --quiet --platform "$platform" "$2@$digest" >/dev/null
  docker tag "$2@$digest" "$3"
}
. scripts/prebuilt-image.sh
local_env_load
if prebuilt_wanted && prebuilt_published; then
  printf '이미지를 받습니다(%s)...\n' "$platform"
else
  prebuilt_ref=
  printf '앱 이미지를 빌드합니다(%s). 이 기기와 CPU 가 다르면 오래 걸립니다...\n' "$platform"
fi
while IFS='|' read -r kind source target; do
  printf '  %s\n' "$target"
  case "$kind" in
    build)
      if [ "$source" = Dockerfile.local ] && [ -n "$prebuilt_ref" ]; then
        fetch "$prebuilt_ref" "$prebuilt_repository" "$target"
        docker image rm "$prebuilt_repository@$digest" >/dev/null 2>&1 || true
        printf '%s\n' "$target" >>"$root/offline/images.txt"
        continue
      fi
      # shellcheck disable=SC2086 # 빌드 인자는 한 이미지에만 있다.
      docker build --quiet --platform "$platform" --build-arg "ARTEX_VERSION=$version" \
        --build-arg "ARTEX_OS_WEEK=$(local_env_os_week)" -f "$source" -t "$target" . >/dev/null
      ;;
    pull)
      repository=${source%@*}
      last=${repository##*/}
      repository=${repository%"$last"}${last%%:*}
      fetch "$source" "$repository" "$target"
      ;;
  esac
  printf '%s\n' "$target" >>"$root/offline/images.txt"
done <"$work/images"

printf '이미지를 묶는 중...\n'
# shellcheck disable=SC2046 # 이미지 이름을 낱말로 나눠 넘긴다.
docker save $(cat "$root/offline/images.txt") | gzip -1 >"$root/offline/images.tar.gz"
out=release-artifacts/$name.tar.gz
tar -cf - -C "$work" "$name" | gzip -1 >"$out.new"
mv "$out.new" "$out"
# 이 묶음만의 이름표를 뗀다. 이 기기에서 쓰던 이름의 이미지는 그대로 남는다.
# shellcheck disable=SC2046
docker image rm $(cat "$root/offline/images.txt") >/dev/null 2>&1 || true

sum=$({ sha256sum "$out" 2>/dev/null || shasum -a 256 "$out"; } | cut -d ' ' -f 1)
printf '\n만들었습니다: %s (%s)\n' "$out" "$(du -h "$out" | cut -f 1 | tr -d ' ')"
printf 'SHA-256: %s\n' "$sum"
printf '\n서버로 옮긴 뒤(Docker 가 설치되어 있어야 합니다):\n'
printf '  sha256sum %s.tar.gz        # 위 값과 같은지 확인\n' "$name"
printf '  tar xzf %s.tar.gz && cd %s\n' "$name" "$name"
printf '  ./install.sh --server\n'
