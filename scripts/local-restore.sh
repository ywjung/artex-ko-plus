#!/bin/sh
# local-backup.sh 로 만든 백업을 되돌린다. 지금의 DB 와 data/ 가 백업의 것으로 바뀐다.
#
#   ./scripts/local-restore.sh backups/aegisloop-20261220-103000          무엇을 할지만 보여 준다
#   ./scripts/local-restore.sh backups/aegisloop-20261220-103000 --yes    실제로 되돌린다
#
# 이미 설치된 곳에서:
#   - 먼저 지금 상태를 backups/before-restore/ 에 백업한다.
#   - 지금의 data/ 는 지우지 않고 data.before-restore-<시각>/ 으로 옮겨 둔다.
#   - 비밀값은 그대로 둔다. 로그인 서명 키만 백업의 것과 다르면 백업의 것으로 바꾼다. 저장해 둔 로그
#     연결의 인증 정보를 그 키로 풀기 때문이다. 바꾸면 모든 기기의 로그인이 끊긴다.
#
# 새 서버로 옮길 때:
#   소스를 받은 뒤 local-start.sh 를 실행하기 전에 이 스크립트를 실행한다. 백업의 비밀값(DB 비밀번호,
#   로그인 서명 키, 원격 접속 인증서와 설정)을 먼저 풀고 스택을 만든 다음 DB 와 data/ 를 되돌린다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077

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

fresh=false
[ -e .env.local ] || fresh=true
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
fi
printf '되돌리는 동안 앱이 멈춥니다.\n'
if [ "$yes" != true ]; then
  printf '실제로 되돌리려면 끝에 --yes 를 붙여 다시 실행하세요.\n'
  exit 2
fi

stamp=$(date +%Y%m%d-%H%M%S)
compose() { docker compose --env-file .env.local -f docker-compose.local.yml "$@"; }

if [ "$fresh" = true ]; then
  tar -xzf "$src/secrets.tar.gz"
  ./scripts/local-start.sh
else
  if [ -z "$(compose ps -q postgres 2>/dev/null || true)" ]; then
    ./scripts/local-start.sh
  fi
  ./scripts/local-backup.sh backups/before-restore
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

printf 'DB 를 되돌리는 중...\n'
compose exec -T postgres dropdb -U artex --maintenance-db=postgres --force --if-exists artex
compose exec -T postgres createdb -U artex --maintenance-db=postgres artex
compose exec -T postgres pg_restore -U artex -d artex --no-owner --exit-on-error <"$src/db.dump"

printf 'data/ 를 되돌리는 중...\n'
if [ -d data ]; then
  mv data "data.before-restore-$stamp"
fi
tar -xzf "$src/data.tar.gz"

./scripts/local-start.sh
printf '되돌렸습니다.\n'
if [ "$fresh" != true ]; then
  printf '문제가 없으면 data.before-restore-%s/ 와 backups/before-restore/ 는 지워도 됩니다.\n' "$stamp"
fi
