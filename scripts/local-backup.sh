#!/bin/sh
# AegisLoop 의 데이터를 한 폴더에 백업한다. 앱을 띄운 채로 실행한다.
#
#   ./scripts/local-backup.sh            backups/aegisloop-<날짜-시각>/ 에 만든다
#   ./scripts/local-backup.sh /mnt/nas   다른 폴더 아래에 만든다
#
# 한 번의 백업에 들어가는 것:
#   db.dump          DB 전체 (작업·취약점·설정·허용 목록 등)
#   data.tar.gz      data/ 폴더 (작업 파일, 대화 기록, 트래픽 기록)
#   secrets.tar.gz   .env.local 과 .local-runtime/ (DB 비밀번호, 로그인 서명 키, 원격 접속 인증서)
#   manifest.txt     만든 시각, 버전, 파일별 SHA-256. 이 파일이 없으면 끝까지 만들어지지 않은 백업이다.
#
# 로그인 서명 키(.local-runtime/jwt.key)는 로그 연결의 인증 정보를 푸는 데도 쓴다. 이 키 없이 DB 만
# 복원하면 저장해 둔 로그 연결을 쓸 수 없다. 그래서 비밀값도 함께 담는다.
# 백업 폴더에는 비밀값이 들어 있다. 접근 권한을 제한하고, 서버 밖으로 옮길 때는 암호화한다.
#
# 진행 중인 작업이 있으면 그 작업의 파일과 DB 가 조금 어긋날 수 있다. 조용한 시간에 받는다.
# 오래된 백업은 지우지 않는다. 복원은 ./scripts/local-restore.sh 로 한다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077

if [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음). 백업할 것이 없습니다.\n' >&2
  exit 1
fi
compose() { docker compose --env-file .env.local -f docker-compose.local.yml "$@"; }
running() { [ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null || true)" = true ]; }
checksum() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  else
    shasum -a 256 "$1" | cut -d ' ' -f 1
  fi
}

postgres=$(compose ps -q postgres 2>/dev/null || true)
if [ -z "$postgres" ] || ! running "$postgres"; then
  printf 'DB 컨테이너가 떠 있지 않습니다. 먼저 ./scripts/local-start.sh 를 실행하세요.\n' >&2
  exit 1
fi

root=${1:-backups}
out="$root/aegisloop-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
fail() {
  printf '%s\n끝까지 만들지 못한 백업입니다(manifest.txt 없음): %s\n' "$1" "$out" >&2
  exit 1
}

printf 'DB 를 받는 중...\n'
compose exec -T postgres pg_dump -U artex -d artex -Fc >"$out/db.dump" || fail 'DB 를 받지 못했습니다.'
[ -s "$out/db.dump" ] || fail 'DB 덤프가 비어 있습니다.'

printf 'data/ 를 묶는 중...\n'
app=$(compose ps -q artex 2>/dev/null || true)
if [ -n "$app" ] && running "$app"; then
  # 컨테이너가 만든 파일은 호스트 사용자가 읽지 못할 수 있으므로 컨테이너 안에서 묶는다.
  # 쓰는 중인 파일이 있으면 tar 가 1 로 끝난다. 그 밖의 값은 실패로 본다.
  status=0
  compose exec -T artex tar -C /app -czf - data >"$out/data.tar.gz" || status=$?
  [ "$status" -le 1 ] || fail 'data/ 를 묶지 못했습니다.'
  [ "$status" -eq 0 ] || printf '묶는 동안 바뀐 파일이 있습니다. 진행 중인 작업의 파일은 어긋날 수 있습니다.\n'
else
  tar -czf "$out/data.tar.gz" data || fail 'data/ 를 묶지 못했습니다. 앱을 띄운 뒤 다시 실행해 보세요.'
fi

printf '비밀값을 묶는 중...\n'
set -- .env.local
[ -d .local-runtime ] && set -- "$@" .local-runtime
tar -czf "$out/secrets.tar.gz" --exclude '*.pid' --exclude '*.log' "$@" || fail '비밀값을 묶지 못했습니다.'

{
  printf 'created=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'version=%s\n' "$(git describe --always --dirty 2>/dev/null || printf unknown)"
  for name in db.dump data.tar.gz secrets.tar.gz; do
    printf 'sha256 %s %s\n' "$(checksum "$out/$name")" "$name"
  done
} >"$out/manifest.txt"

printf '백업을 만들었습니다: %s\n' "$out"
du -h "$out"/db.dump "$out"/data.tar.gz "$out"/secrets.tar.gz | awk '{ n = split($2, p, "/"); printf "  %-16s %s\n", p[n], $1 }'
printf '이 폴더에는 비밀값이 들어 있습니다. 접근 권한을 제한하고, 서버 밖으로 옮길 때는 암호화하세요.\n'
printf '복원: ./scripts/local-restore.sh %s --yes\n' "$out"
