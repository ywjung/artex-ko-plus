# 이 커밋으로 미리 만들어 둔 앱 이미지를 찾아 받는다. 스크립트가 불러 쓴다(실행하지 않는다).
#
# CI 는 main 의 검사가 끝나면 그 커밋의 이미지를 공개 저장소에 올린다(.github/workflows/publish-image.yml).
# 이 폴더의 소스가 그 커밋과 똑같을 때만 받아서 쓴다. 고친 파일이 있거나, 아직 올라오지 않았거나, 인터넷이
# 없으면 소스에서 빌드한다. 늘 직접 빌드하려면 .env.local 에 ARTEX_PREBUILT=0 을 적는다.
prebuilt_repository=ghcr.io/ywjung/artex-ko-plus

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
    prebuilt_ref=$prebuilt_repository:$prebuilt_commit
    return 0
  fi
  return 1
}

prebuilt_revision() {
  # $1 이미지를 만든 커밋. 여기서 빌드한 이미지에는 없다.
  docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$1" 2>/dev/null || true
}

# 검사를 모두 통과한 마지막 커밋을 prebuilt_verified 에 넣는다. latest 는 CI 와 새 기기 설치까지 통과한 커밋으로만
# 옮겨 가므로, 이미지는 받지 않고 거기 적힌 커밋만 읽는다. 알아내지 못하면 1 로 끝난다.
prebuilt_ask_verified() {
  prebuilt_host=${prebuilt_repository%%/*} prebuilt_path=${prebuilt_repository#*/}
  prebuilt_token=$(curl --fail --silent --max-time 30 "https://$prebuilt_host/token?scope=repository:$prebuilt_path:pull" |
    sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
  prebuilt_verified=$(curl --fail --silent --max-time 30 -H "Authorization: Bearer $prebuilt_token" \
    -H 'Accept: application/vnd.oci.image.index.v1+json' "https://$prebuilt_host/v2/$prebuilt_path/manifests/latest" |
    sed -n 's/.*"org\.opencontainers\.image\.revision": *"\([0-9a-f]\{40\}\)".*/\1/p' | head -n 1)
  [ -n "$prebuilt_verified" ]
}

prebuilt_published() {
  docker manifest inspect "$prebuilt_ref" >/dev/null 2>&1
}

# prebuilt_use <이미지 이름>: 이 커밋의 이미지를 그 이름으로 준비한다. 1 로 끝나면 부른 쪽이 빌드한다.
prebuilt_use() {
  prebuilt_wanted || return 1
  if [ "$(prebuilt_revision "$1")" = "$prebuilt_commit" ]; then
    return 0
  fi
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
