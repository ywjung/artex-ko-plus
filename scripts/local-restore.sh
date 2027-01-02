#!/bin/sh
# local-backup.sh 로 만든 백업을 되돌린다. 지금의 DB 와 data/ 가 백업의 것으로 바뀐다.
#
#   ./scripts/local-restore.sh backups/aegisloop-20261220-103000          무엇을 할지만 보여 준다
#   ./scripts/local-restore.sh backups/aegisloop-20261220-103000 --yes    실제로 되돌린다
#
# 이미 설치된 곳에서:
#   - 먼저 지금 상태를 backups/before-restore/ 에 백업한다.
#   - 지금의 data/ 는 지우지 않고 data.before-restore-<시각>/ 으로 옮겨 둔다.
#   - 백업에 감사 로그(evidence.tar.gz)가 있으면 evidence-local/ 도 같은 식으로 옮겨 두고 되돌린다.
#   - 백업에 OpenSearch 데이터가 있으면(--with-opensearch 로 만든 백업) OpenSearch 의 데이터와 비밀번호도
#     백업의 것으로 바꾼다. 지금의 OpenSearch 데이터는 위의 backups/before-restore/ 에 담긴다.
#   - 비밀값은 그대로 둔다. 로그인 서명 키만 백업의 것과 다르면 백업의 것으로 바꾼다. 저장해 둔 로그
#     연결의 인증 정보를 그 키로 풀기 때문이다. 바꾸면 모든 기기의 로그인이 끊긴다.
#
# 새 서버로 옮길 때:
#   소스를 받은 뒤 local-start.sh 를 실행하기 전에 이 스크립트를 실행한다. 백업의 비밀값(DB 비밀번호,
#   로그인 서명 키, 원격 접속 인증서와 설정)을 먼저 풀고 스택을 만든 다음 DB 와 data/ 를 되돌린다.
#   이 기기의 Docker 에 같은 이름으로 쓰던 데이터가 있으면 건드리지 않고 멈춘다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
. scripts/local-env.sh
local_env_load
. scripts/practice-env.sh
project=${ARTEX_PROJECT_NAME:-artex-local}

src=
yes=false
for arg in "$@"; do
  case "$arg" in
    --yes) yes=true ;;
    -*) printf '알 수 없는 옵션입니다: %s\n' "$arg" >&2; exit 1 ;;
    *) src=$arg ;;
  esac
done
if [ -z "$src" ]; then
  printf '사용법: %s <백업 폴더> [--yes]\n' "$0" >&2
  exit 1
fi
src=${src%/}

checksum() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  else
    shasum -a 256 "$1" | cut -d ' ' -f 1
  fi
}
# 묶음 안의 경로가 정해진 곳 밖을 가리키면 풀지 않는다.
entries_inside() {
  # $1 = 묶음, 나머지 = 허용하는 맨 위 이름
  archive=$1
  shift
  tar -tzf "$archive" | while IFS= read -r entry; do
    entry=${entry#./}
    case "$entry" in
      /* | ../* | */../* | */..) exit 1 ;;
    esac
    top=${entry%%/*}
    ok=false
    for allowed in "$@"; do
      [ "$top" = "$allowed" ] && ok=true
    done
    [ "$ok" = true ] || exit 1
  done
}

for name in manifest.txt db.dump data.tar.gz secrets.tar.gz; do
  if [ ! -s "$src/$name" ]; then
    printf '백업이 온전하지 않습니다(%s 없음): %s\n' "$name" "$src" >&2
    exit 1
  fi
done
for name in db.dump data.tar.gz secrets.tar.gz; do
  want=$(sed -n "s/^sha256 \([0-9a-f]\{64\}\) $name\$/\1/p" "$src/manifest.txt")
  if [ -z "$want" ] || [ "$want" != "$(checksum "$src/$name")" ]; then
    printf '%s 가 만들 때와 다릅니다. 손상됐거나 바뀐 백업입니다.\n' "$name" >&2
    exit 1
  fi
done
if ! entries_inside "$src/data.tar.gz" data || ! entries_inside "$src/secrets.tar.gz" .env.local .local-runtime; then
  printf '백업 묶음에 예상하지 못한 경로가 들어 있습니다. 되돌리지 않습니다.\n' >&2
  exit 1
fi

# 있을 수도 없을 수도 있는 묶음. manifest.txt 에 적혀 있으면 파일이 있어야 하고 만들 때와 같아야 한다.
listed() { grep -q "^sha256 [0-9a-f]\{64\} $1\$" "$src/manifest.txt"; }
for name in evidence.tar.gz opensearch-data.tar.gz opensearch-shipper.tar.gz; do
  listed "$name" || continue
  want=$(sed -n "s/^sha256 \([0-9a-f]\{64\}\) $name\$/\1/p" "$src/manifest.txt")
  if [ ! -s "$src/$name" ] || [ "$want" != "$(checksum "$src/$name")" ]; then
    printf '%s 가 없거나 만들 때와 다릅니다. 손상됐거나 바뀐 백업입니다.\n' "$name" >&2
    exit 1
  fi
done
has_evidence=false
has_opensearch=false
listed evidence.tar.gz && has_evidence=true
listed opensearch-data.tar.gz && listed opensearch-shipper.tar.gz && has_opensearch=true
if [ "$has_evidence" = true ] && ! entries_inside "$src/evidence.tar.gz" evidence-local; then
  printf '감사 로그 묶음에 예상하지 못한 경로가 들어 있습니다. 되돌리지 않습니다.\n' >&2
  exit 1
fi
if [ "$has_opensearch" = true ]; then
  for name in opensearch-data.tar.gz opensearch-shipper.tar.gz; do
    if tar -tzf "$src/$name" | grep -q -E '^/|(^|/)\.\.(/|$)'; then
      printf '%s 에 예상하지 못한 경로가 들어 있습니다. 되돌리지 않습니다.\n' "$name" >&2
      exit 1
    fi
  done
  # OpenSearch 계정의 비밀번호는 데이터 안에 있다. 그 비밀번호를 아는 설정 파일이 백업에 함께 있어야 한다.
  if ! tar -tzf "$src/secrets.tar.gz" | grep -q -x "$practice_secrets/compose.env"; then
    printf '백업에 OpenSearch 데이터는 있는데 그 비밀번호(%s)가 없습니다. 되돌리지 않습니다.\n' "$practice_secrets/compose.env" >&2
    exit 1
  fi
fi

fresh=false
[ -e .env.local ] || fresh=true
opensearch_off=false
opensearch_new_cert=false
if [ "$fresh" = true ] && [ -e .local-runtime/jwt.key ]; then
  printf '.env.local 은 없는데 .local-runtime/jwt.key 가 있습니다. 설치 상태가 어중간해 되돌리지 않습니다.\n' >&2
  exit 1
fi

printf '되돌릴 백업: %s (%s)\n' "$src" "$(sed -n 's/^created=//p' "$src/manifest.txt")"
if [ "$fresh" = true ]; then
  printf '새 설치입니다. 백업의 비밀값을 풀고 스택을 만든 뒤 DB 와 data/ 를 되돌립니다.\n'
else
  printf '지금의 DB 와 data/ 가 백업의 것으로 바뀝니다.\n'
  printf '  - 먼저 지금 상태를 backups/before-restore/ 에 백업합니다.\n'
  printf '  - 지금의 data/ 는 data.before-restore-<시각>/ 으로 옮겨 둡니다.\n'
  printf '  - 로그인 서명 키가 백업과 다르면 백업의 것으로 바꿉니다(모든 기기의 로그인이 끊깁니다).\n'
  if [ "$has_evidence" = true ]; then
    printf '  - 지금의 evidence-local/ 은 evidence-local.before-restore-<시각>/ 으로 옮겨 두고 백업의 것으로 바꿉니다.\n'
  fi
  if [ "$has_opensearch" = true ]; then
    printf '  - OpenSearch 의 데이터와 비밀번호가 백업의 것으로 바뀝니다. 지금 것은 backups/before-restore/ 에 담깁니다.\n'
  fi
fi
printf '되돌리는 동안 앱이 멈춥니다.\n'
if [ "$yes" != true ]; then
  printf '실제로 되돌리려면 끝에 --yes 를 붙여 다시 실행하세요.\n'
  exit 2
fi
# 비밀값을 풀거나 폴더를 옮기기 전에 본다. 도중에 멈추면 어중간한 설치가 남는다.
need_docker

stamp=$(date +%Y%m%d-%H%M%S)
compose() { docker compose --env-file .env.local -f docker-compose.local.yml "$@"; }

restore_evidence() {
  [ "$has_evidence" = true ] || return 0
  printf '감사 로그를 되돌리는 중...\n'
  if [ -d evidence-local ]; then
    mv evidence-local "evidence-local.before-restore-$stamp"
  fi
  tar -xzf "$src/evidence.tar.gz"
}

restore_opensearch() {
  [ "$has_opensearch" = true ] || return 0
  printf 'OpenSearch 를 되돌리는 중...\n'
  if [ "$fresh" != true ]; then
    if [ -d "$practice_secrets" ]; then
      mv "$practice_secrets" "$practice_secrets.before-restore-$stamp"
    fi
    tar -xzf "$src/secrets.tar.gz" "$practice_secrets"
  fi
  os_compose() {
    docker compose --env-file .env.local --env-file "$practice_secrets/compose.env" -f docker-compose.local.yml \
      --profile opensearch "$@"
  }
  # 데모 인증서를 쓰던 때의 백업에는 이 기기에서 만든 인증서가 없다. 새로 만들어야 OpenSearch 가 뜬다.
  practice_opensearch_identity || { printf 'OpenSearch 인증서를 준비하지 못해 되돌리지 못했습니다.\n' >&2; exit 1; }
  practice_prepare
  if [ "$practice_tls_created" = true ]; then
    opensearch_new_cert=true
  fi
  os_compose rm -sf dashboards log-shipper opensearch >/dev/null 2>&1 || true
  for pair in practice-os-data:opensearch-data.tar.gz practice-os-shipper-state:opensearch-shipper.tar.gz; do
    docker volume rm -f "${project}_${pair%%:*}" >/dev/null
  done
  # 빈 볼륨을 compose 가 만들게 한 뒤(이름표가 맞아야 한다) 그 안에 푼다.
  practice_prepare
  os_compose create opensearch log-shipper >/dev/null 2>&1
  os_image=$(docker inspect --format '{{.Config.Image}}' "$(os_compose ps -aq opensearch)")
  for pair in practice-os-data:opensearch-data.tar.gz practice-os-shipper-state:opensearch-shipper.tar.gz; do
    docker run --rm -i --user 0 --network none --entrypoint tar -v "${project}_${pair%%:*}:/v" "$os_image" \
      -C /v -xzf - <"$src/${pair#*:}"
  done
}

if [ "$fresh" = true ]; then
  # 이름과 포트는 .env.local 에 있다. 멈출 까닭이 없는지 이것만 풀어 보고, 나머지 비밀값은 그 뒤에 푼다. 다 풀고
  # 멈추면 이 폴더에 새로 설치한 것이 백업의 원격 접속과 OpenSearch 설정을 물려받아 뜬다.
  tar -xzf "$src/secrets.tar.gz" .env.local
  case "$src" in
    *[!A-Za-z0-9._/@:%+=,-]*) local_env_again="'$(printf '%s' "$src" | sed "s/'/'\\\\''/g")'" ;;
    *) local_env_again=$src ;;
  esac
  local_env_again="./install.sh --restore $local_env_again"
  # 이제 .env.local 이 생겼다. 쓰던 곳에서 프로젝트 이름이나 포트를 바꿔 썼으면 그 값을 따른다. 셸에서 준 값은
  # 그보다 앞서므로 적어 둔다. 적지 않으면 다음에 실행하는 스크립트가 백업의 이름과 포트를 본다.
  local_env_note_given
  local_env_remember
  local_env_load
  project=${ARTEX_PROJECT_NAME:-artex-local}
  # 다른 폴더의 설치가 쓰던 데이터를 덮어쓰지 않는다. 멈출 때는 처음부터 다시 실행할 수 있게 방금 푼 것을 치운다.
  if ! local_env_name_free; then
    rm -f .env.local
    exit 1
  fi
  # 이 기기에서 이미 쓰는 포트와 겹치면 빈 포트로 바꾼다. 백업에 적힌 포트가 겹치면 멈춘다.
  ports=
  [ "$has_opensearch" = false ] || ports=opensearch
  # shellcheck disable=SC2086 # 빈 값은 인자로 넘기지 않는다.
  if ! local_env_check_ports fix $ports; then
    rm -f .env.local
    printf '겹치는 포트를 정리한 뒤 다시 실행하세요: %s%s\n' "$local_env_given" "$local_env_again" >&2
    exit 1
  fi
  tar -xzf "$src/secrets.tar.gz" --exclude .env.local
  # 스택을 처음 띄우기 전에 감사 로그와 OpenSearch 데이터를 먼저 넣는다. 그래야 OpenSearch 가 빈 상태로
  # 뜨지 않고 백업의 계정과 데이터로 뜬다.
  restore_evidence
  if [ "$has_opensearch" = true ]; then
    restore_opensearch
  elif [ -e "$practice_secrets/enabled" ]; then
    # 백업을 만든 곳은 OpenSearch 를 쓰고 있었지만 그 데이터는 백업에 없다. 빈 채로 뜨지 않게 꺼 둔다.
    rm -f "$practice_secrets/enabled"
    opensearch_off=true
  fi
  ARTEX_START_SUMMARY=0 ./scripts/local-start.sh
else
  if [ -z "$(compose ps -q postgres 2>/dev/null || true)" ]; then
    ARTEX_START_SUMMARY=0 ./scripts/local-start.sh
  fi
  if [ "$has_opensearch" = true ]; then
    ./scripts/local-backup.sh backups/before-restore --with-opensearch
  else
    ./scripts/local-backup.sh backups/before-restore
  fi
  # 로그 연결의 인증 정보는 로그인 서명 키로 푼다. 백업과 키가 다르면 백업의 키로 맞춘다.
  scratch=$(mktemp -d)
  tar -xzf "$src/secrets.tar.gz" -C "$scratch" .local-runtime/jwt.key 2>/dev/null || true
  if [ -s "$scratch/.local-runtime/jwt.key" ] && ! cmp -s "$scratch/.local-runtime/jwt.key" .local-runtime/jwt.key; then
    cp .local-runtime/jwt.key ".local-runtime/jwt.key.before-restore-$stamp"
    cat "$scratch/.local-runtime/jwt.key" >.local-runtime/jwt.key
    printf '로그인 서명 키를 백업의 것으로 바꿨습니다. 예전 키: .local-runtime/jwt.key.before-restore-%s\n' "$stamp"
  fi
  rm -f "$scratch/.local-runtime/jwt.key"
  rmdir "$scratch/.local-runtime" "$scratch" 2>/dev/null || true
fi

printf '앱을 멈추는 중...\n'
compose --profile remote-access stop artex remote-access >/dev/null 2>&1 || compose stop artex >/dev/null
# 감사 로그 폴더를 바꾸는 동안 그 폴더를 쓰는 컨테이너도 멈춘다. 없으면 넘어간다.
if [ "$has_evidence" = true ]; then
  compose --profile opensearch stop test-observer log-shipper >/dev/null 2>&1 || true
fi

printf 'DB 를 되돌리는 중...\n'
compose exec -T postgres dropdb -U artex --maintenance-db=postgres --force --if-exists artex
compose exec -T postgres createdb -U artex --maintenance-db=postgres artex
compose exec -T postgres pg_restore -U artex -d artex --no-owner --exit-on-error <"$src/db.dump"

printf 'data/ 를 되돌리는 중...\n'
if [ -d data ]; then
  mv data "data.before-restore-$stamp"
fi
tar -xzf "$src/data.tar.gz"

if [ "$fresh" != true ]; then
  restore_evidence
  restore_opensearch
fi

ARTEX_START_SUMMARY=0 ./scripts/local-start.sh
# OpenSearch 컨테이너는 응답하기 시작하면 정상으로 표시되지만, 그때는 아직 데이터를 읽어 들이는 중일 수 있다.
# 검색할 수 있게 될 때까지 기다린 뒤에 끝났다고 알린다.
if [ "$has_opensearch" = true ] && command -v python3 >/dev/null 2>&1; then
  printf 'OpenSearch 가 데이터를 읽어 들이기를 기다리는 중...\n'
  os_wait=0
  until python3 -I scripts/opensearch-setup.py --secrets "$practice_secrets" \
    --port "${ARTEX_PRACTICE_OS_PORT:-9201}" --step ready >/dev/null 2>&1; do
    os_wait=$((os_wait + 1))
    if [ "$os_wait" -gt 90 ]; then
      printf 'OpenSearch 가 아직 준비되지 않았습니다. 잠시 뒤 ./scripts/local-status.sh 로 확인하세요.\n' >&2
      break
    fi
    sleep 2
  done
fi
opensearch_cleaned=true
if [ "$opensearch_new_cert" = true ]; then
  # 데모 구성의 기본 계정을 지우고, 연결 정보(connection.txt)를 새 인증서로 다시 쓴다.
  printf 'OpenSearch 의 기본 계정을 정리하는 중...\n'
  ./scripts/opensearch-start.sh >/dev/null 2>&1 || opensearch_cleaned=false
fi
printf '되돌렸습니다. 주소: http://127.0.0.1:%s/ (비밀번호는 쓰던 것 그대로입니다)\n' "${ARTEX_LOCAL_PORT:-8787}"
if [ "$opensearch_off" = true ]; then
  printf '이 백업에는 OpenSearch 데이터가 없어 OpenSearch 는 꺼 두었습니다. 다시 쓰려면 ./scripts/opensearch-start.sh 를 실행하세요.\n'
fi
if [ "$opensearch_new_cert" = true ]; then
  printf '이 백업은 OpenSearch 가 데모 인증서를 쓰던 때의 것이라 인증서를 이 기기에서 새로 만들었습니다.\n'
  if [ "$opensearch_cleaned" = true ]; then
    printf '데모 구성의 기본 계정은 지웠습니다. Defensive → 로그 연결에서 「인증서 SHA-256」을 새 값으로 고치세요(%s/connection.txt).\n' "$practice_secrets"
  else
    printf './scripts/opensearch-start.sh 를 실행해 기본 계정을 지우고, 출력되는 새 인증서 지문으로 로그 연결을 고치세요.\n'
  fi
fi
if [ "$fresh" != true ]; then
  printf '문제가 없으면 data.before-restore-%s/ 와 backups/before-restore/ 는 지워도 됩니다.\n' "$stamp"
  if [ "$has_evidence" = true ]; then
    printf 'evidence-local.before-restore-%s/ 도 마찬가지입니다.\n' "$stamp"
  fi
  if [ "$has_opensearch" = true ]; then
    printf '예전 OpenSearch 비밀번호는 %s.before-restore-%s/ 에 있습니다.\n' "$practice_secrets" "$stamp"
  fi
fi
