#!/bin/sh
# 이 기기에 설치할 준비가 됐는지 확인한다. 아무것도 바꾸지 않는다. install.sh 가 설치 전에 부르고, 손으로도 돌린다.
#
#   ./scripts/preflight.sh                 기본 구성(앱, DB, 실습 대상)을 띄울 수 있는지
#   ./scripts/preflight.sh --remote        다른 PC 에서 접속하게 할 때 필요한 것도
#   ./scripts/preflight.sh --opensearch    OpenSearch 를 켤 때 필요한 것도
#
# 「!!」는 고쳐야 설치할 수 있는 것이고 이때 1 로 끝난다. 「!」는 설치는 되지만 알아 두면 좋은 것이다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh
. scripts/prebuilt-image.sh
local_env_load

with_remote=''
with_opensearch=''
for arg in "$@"; do
  case "$arg" in
    --remote) with_remote=remote ;;
    --opensearch) with_opensearch=opensearch ;;
    *)
      printf '사용법: %s [--remote] [--opensearch]\n' "$0" >&2
      exit 2
      ;;
  esac
done
failed=0
ok() { printf '  OK  %s\n' "$1"; }
note() { printf '  !   %s\n' "$1"; }
bad() {
  printf '  !!  %s\n' "$1"
  failed=$((failed + 1))
}
finish() {
  if [ "$failed" -gt 0 ]; then
    printf '\n고칠 것이 %s가지 있습니다(위의 !! 표시).\n' "$failed" >&2
    exit 1
  fi
  exit 0
}

printf '[설치 전 확인]\n'
if ! command -v docker >/dev/null 2>&1; then
  bad 'Docker 가 없습니다. ./install.sh 를 실행하면 설치를 돕습니다(Linux).'
  finish
fi
if ! docker compose version >/dev/null 2>&1; then
  bad 'docker compose(v2)가 없습니다. Docker 를 최신으로 올리거나 compose 플러그인을 설치하세요.'
fi
if ! docker_ready; then
  bad "$docker_why"
  finish
fi
if ! info=$(docker info --format '{{.MemTotal}}|{{.NCPU}}|{{.Architecture}}|{{.DockerRootDir}}|{{.ServerVersion}}' 2>/dev/null) ||
  [ -z "${info%%|*}" ] || [ "${info%%|*}" = 0 ]; then
  bad 'Docker 에서 이 기기의 정보를 읽지 못했습니다. docker info 의 오류를 확인하세요.'
  finish
fi
IFS='|' read -r memory cpus arch docker_root server <<END
$info
END
ok "Docker $server (CPU $cpus개, $arch)"
case "$arch" in
  x86_64 | amd64 | aarch64 | arm64) ;;
  *) bad "이 CPU($arch)에서 도는 이미지가 없습니다. x86_64 나 arm64 기기가 필요합니다." ;;
esac

# 이 버전의 이미지를 받아 쓸 수 있으면 빌드에 드는 메모리와 디스크가 필요 없다.
ready=false
if [ -f offline/images.txt ]; then
  ready=true
elif prebuilt_wanted && { [ "$(prebuilt_revision "${ARTEX_LOCAL_IMAGE:-artex-ko-local:dev}")" = "$prebuilt_commit" ] || prebuilt_published; }; then
  ready=true
  ok '이 버전의 이미지를 받아서 씁니다(빌드하지 않습니다)'
fi

gib=$((memory / 1024 / 1024 / 1024))
need=6
[ -z "$with_opensearch" ] || need=8
# Docker 가 알려 주는 값은 늘 조금 모자란다(8 GB 기기는 7.x). 한 단계 낮춰 견준다.
if [ "$gib" -ge $((need - 1)) ]; then
  ok "Docker 가 쓸 수 있는 메모리 $gib GB"
elif [ "$gib" -ge 3 ] || [ "$ready" = true ]; then
  note "Docker 가 쓸 수 있는 메모리가 $gib GB 입니다. ${need} GB 이상을 권합니다. 모자라면 빌드나 작업이 중간에 끊길 수 있습니다."
else
  bad "Docker 가 쓸 수 있는 메모리가 $gib GB 뿐입니다. 화면을 빌드하는 데만 3 GB 가 필요합니다."
fi

# 이미지는 Docker 의 폴더에, 데이터와 백업은 이 폴더에 쌓인다. Docker Desktop 의 폴더는 이 기기에서 보이지 않는다.
free_gb() { df -Pk "$1" 2>/dev/null | awk 'NR == 2 { printf "%d", $4 / 1024 / 1024 }'; }
space_need=15
[ "$ready" = false ] || space_need=10
[ -z "$with_opensearch" ] || space_need=$((space_need + 7))
space=$(free_gb .)
root_space=$(free_gb "$docker_root")
if [ -n "$root_space" ] && [ "$root_space" -lt "${space:-0}" ]; then
  space=$root_space
fi
if [ "${space:-0}" -ge "$space_need" ]; then
  ok "디스크의 남은 공간 $space GB"
else
  note "디스크의 남은 공간이 ${space:-?} GB 입니다. 처음 설치하는 데 $space_need GB 쯤 필요합니다."
fi

if [ "$(uname -s)" = Linux ] && [ -n "$with_opensearch" ]; then
  maps=$(cat /proc/sys/vm/max_map_count 2>/dev/null || printf 0)
  if [ "$maps" -lt 262144 ]; then
    note "커널 값 vm.max_map_count 가 $maps 입니다. OpenSearch 는 262144 이상을 권합니다: sudo sysctl -w vm.max_map_count=262144"
  fi
fi
if [ -n "$with_remote$with_opensearch" ]; then
  for tool in openssl python3; do
    if command -v "$tool" >/dev/null 2>&1; then
      ok "$tool"
    else
      bad "$tool 이(가) 없습니다. 원격 접속의 인증서와 OpenSearch 준비에 씁니다. 배포판의 패키지로 설치하세요."
    fi
  done
fi

# 처음 설치할 때 겹치는 포트는 local-start.sh 가 빈 포트로 바꾼다. 여기서는 알리기만 한다.
# shellcheck disable=SC2086 # 빈 값은 인자로 넘기지 않는다.
if ports=$(local_env_check_ports check $with_opensearch $with_remote 2>&1); then
  ok '쓸 포트가 비어 있습니다'
elif [ -e .env.local ]; then
  bad "$(printf '%s' "$ports" | sed '2,$s/^/      /')"
else
  note "겹치는 포트가 있습니다. 처음 설치할 때는 빈 포트로 바꿔 띄웁니다."
  printf '%s\n' "$ports" | grep '^포트' | sed 's/^/        /'
fi

# 이미지와 의존성을 받는 곳. 오프라인 묶음(offline/)으로 설치하면 닿지 않아도 된다.
if [ ! -d offline ] && command -v curl >/dev/null 2>&1; then
  blocked=''
  set -- https://registry-1.docker.io/v2/
  [ "$ready" = true ] || set -- "$@" https://registry.npmjs.org/ https://proxy.golang.org/
  for url in "$@"; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 "$url" 2>/dev/null || true)
    case "$code" in
      '' | 000) blocked="$blocked ${url#https://}" ;;
    esac
  done
  if [ -z "$blocked" ]; then
    ok '이미지와 의존성을 받는 곳에 닿습니다'
  else
    note "이 기기에서 닿지 않는 곳이 있습니다:$blocked"
    printf '        프록시를 쓰는 곳이면 Docker 에도 프록시를 설정하세요. 인터넷이 없는 서버라면 다른 기기에서\n'
    printf '        ./scripts/make-offline-bundle.sh 로 묶음을 만들어 옮기면 인터넷 없이 설치됩니다.\n'
  fi
fi
finish
