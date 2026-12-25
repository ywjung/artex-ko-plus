# 이 커밋으로 미리 만들어 둔 앱 이미지를 찾아 받는다. 스크립트가 불러 쓴다(실행하지 않는다).
#
# CI 는 main 의 커밋이 모든 검사를 통과하면 그 이미지를 공개 저장소에 올린다(.github/workflows/publish-image.yml).
# 새 커밋이 없어도 주마다 OS 패키지를 새로 받아 다시 만든다.
# 이 폴더의 소스가 그 커밋과 똑같을 때만 받아서 쓴다. 고친 파일이 있거나, 아직 올라오지 않았거나, 인터넷이
# 없으면 소스에서 빌드한다.
#
#   ARTEX_PREBUILT=0     늘 직접 빌드한다(.env.local 에 적는다)
#   ARTEX_PREBUILT=new   같은 커밋의 이미지가 이미 있어도 새로 나온 것을 받는다(local-update.sh 가 쓴다)
#   ARTEX_PREBUILT_REF   받을 이미지. 아직 이름을 붙이지 않은 이미지를 CI 가 시험할 때 쓴다
prebuilt_repository=ghcr.io/ywjung/artex-ko-plus
# 이미지에 든 OS 패키지를 받은 주가 적힌 이름표. 이미지(Dockerfile.local)와 공개 저장소의 묶음에 같은 값이 있다.
prebuilt_os_label=io.github.ywjung.artex.os-packages

# 받아 쓸 수 있는 폴더인지 보고 prebuilt_commit 과 prebuilt_ref 를 정한다. 안 되면 prebuilt_why 에 까닭을 남긴다.
prebuilt_wanted() {
  prebuilt_commit='' prebuilt_ref='' prebuilt_why=''
  if [ "${ARTEX_PREBUILT:-1}" = 0 ]; then
    prebuilt_why='ARTEX_PREBUILT=0 이라'
  elif [ -f offline/images.txt ]; then
    prebuilt_why='오프라인 묶음이라'
  elif ! prebuilt_prefix=$(git rev-parse --show-prefix 2>/dev/null) || [ -n "$prebuilt_prefix" ] ||
    ! prebuilt_commit=$(git rev-parse --verify --quiet HEAD) || ! prebuilt_changes=$(git status --porcelain 2>/dev/null); then
    prebuilt_why='git 으로 받은 소스가 아니라'
  elif [ -n "$prebuilt_changes" ]; then
    prebuilt_why='커밋하지 않은 파일이 있어'
  else
    prebuilt_ref=${ARTEX_PREBUILT_REF:-$prebuilt_repository:$prebuilt_commit}
    return 0
  fi
  return 1
}

prebuilt_label() { docker image inspect --format "{{index .Config.Labels \"$2\"}}" "$1" 2>/dev/null || true; }
# $1 이미지를 만든 커밋. 여기서 빌드한 이미지에는 없다.
prebuilt_revision() { prebuilt_label "$1" org.opencontainers.image.revision; }
prebuilt_os() { prebuilt_label "$1" "$prebuilt_os_label"; }

# 검사를 모두 통과한 마지막 커밋을 prebuilt_verified 에, 그 이미지의 OS 패키지를 받은 주를 prebuilt_verified_os 에 넣는다.
# latest 는 CI 와 새 기기 설치까지 통과한 커밋으로만 옮겨 가므로, 이미지는 받지 않고 거기 적힌 것만 읽는다.
# 알아내지 못하면 1 로 끝난다.
prebuilt_ask_verified() {
  prebuilt_host=${prebuilt_repository%%/*} prebuilt_path=${prebuilt_repository#*/}
  prebuilt_token=$(curl --fail --silent --max-time 30 "https://$prebuilt_host/token?scope=repository:$prebuilt_path:pull" |
    sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
  prebuilt_verified='' prebuilt_verified_os=''
  [ -n "$prebuilt_token" ] || return 1
  prebuilt_index=$(curl --fail --silent --max-time 30 -H "Authorization: Bearer $prebuilt_token" \
    -H 'Accept: application/vnd.oci.image.index.v1+json' "https://$prebuilt_host/v2/$prebuilt_path/manifests/latest") || true
  prebuilt_verified=$(printf '%s\n' "$prebuilt_index" |
    sed -n 's/.*"org\.opencontainers\.image\.revision": *"\([0-9a-f]\{40\}\)".*/\1/p' | head -n 1)
  prebuilt_verified_os=$(printf '%s\n' "$prebuilt_index" | sed -n "s/.*\"$prebuilt_os_label\": *\"\([0-9.-]*\)\".*/\1/p" | head -n 1)
  [ -n "$prebuilt_verified" ]
}

# prebuilt_renewed <이미지 이름>: 이 폴더의 커밋으로 공개된 이미지가, 지금 쓰는 것과 다르게 새로 나왔는지.
# prebuilt_ask_verified 를 먼저 부른다.
prebuilt_renewed() {
  prebuilt_wanted && [ "$prebuilt_commit" = "$prebuilt_verified" ] && [ -n "$prebuilt_verified_os" ] &&
    [ "$(prebuilt_revision "$1") $(prebuilt_os "$1")" != "$prebuilt_verified $prebuilt_verified_os" ]
}

prebuilt_published() {
  docker manifest inspect "$prebuilt_ref" >/dev/null 2>&1
}

# prebuilt_use <이미지 이름>: 이 커밋의 이미지를 그 이름으로 준비한다. 1 로 끝나면 부른 쪽이 빌드한다.
prebuilt_use() {
  prebuilt_wanted || return 1
  if [ "$(prebuilt_revision "$1")" != "$prebuilt_commit" ]; then
    prebuilt_fetch "$1"
  elif [ "${ARTEX_PREBUILT:-1}" = new ] && ! prebuilt_fetch "$1"; then
    # 같은 커밋의 이미지가 이미 있다. 빌드할 까닭은 없으므로 그대로 쓴다.
    printf '%s 지금 있는 이미지를 그대로 씁니다.\n' "$prebuilt_why" >&2
  fi
}

prebuilt_fetch() {
  if ! prebuilt_published; then
    prebuilt_why='이 버전의 이미지가 공개 저장소에 없거나 닿지 않아'
    return 1
  fi
  printf '이 버전의 이미지를 받는 중: %s\n' "$prebuilt_ref"
  if ! docker pull "$prebuilt_ref"; then
    prebuilt_why='이미지를 받지 못해'
    return 1
  fi
  if [ "$(prebuilt_revision "$prebuilt_ref")" != "$prebuilt_commit" ]; then
    docker image rm "$prebuilt_ref" >/dev/null 2>&1 || true
    prebuilt_why='받은 이미지가 이 커밋으로 만든 것이 아니라'
    return 1
  fi
  docker tag "$prebuilt_ref" "$1"
  # 이름은 하나만 둔다. 새 버전을 받을 때마다 예전 이름이 쌓이지 않는다.
  docker image rm "$prebuilt_ref" >/dev/null 2>&1 || true
}
