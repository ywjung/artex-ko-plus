#!/bin/sh
# AegisLoop 의 데이터를 한 폴더에 백업한다. 앱을 띄운 채로 실행한다.
#
#   ./scripts/local-backup.sh               backups/aegisloop-<날짜-시각>/ 에 만든다
#   ./scripts/local-backup.sh /mnt/nas      다른 폴더 아래에 만든다
#   ./scripts/local-backup.sh --keep 14     만든 뒤, 최근 14개만 남기고 오래된 백업을 지운다
#   ./scripts/local-backup.sh --with-opensearch   OpenSearch 데이터도 담는다(그동안 OpenSearch 가 1분쯤 멈춘다)
#
# 날마다 받으려면 cron 에 건다(새벽 3시, 최근 14개 보관):
#   0 3 * * * cd /opt/artex-ko-plus && ./scripts/local-backup.sh --keep 14 >>backups/backup.log 2>&1
#
# 한 번의 백업에 들어가는 것:
#   db.dump          DB 전체 (작업·취약점·설정·허용 목록 등)
#   data.tar.gz      data/ 폴더 (작업 파일, 대화 기록, 트래픽 기록)
#   secrets.tar.gz   .env.local 과 .local-runtime/ (DB 비밀번호, 로그인 서명 키, 원격 접속 인증서)
#   evidence.tar.gz  evidence-local/ 폴더 (감사 프록시의 요청 기록 등 방어 검증의 로그 근거). 폴더가 있을 때만.
#   manifest.txt     만든 시각, 버전, 파일별 SHA-256. 이 파일이 없으면 끝까지 만들어지지 않은 백업이다.
#
# --with-opensearch(또는 환경 변수 ARTEX_BACKUP_OPENSEARCH=1)를 주면 OpenSearch 를 쓰고 있을 때 두 개가 더 들어간다:
#   opensearch-data.tar.gz      OpenSearch 데이터 (쌓인 로그, 탐지 규칙과 결과, 계정, 대시보드)
#   opensearch-shipper.tar.gz   로그 수집기가 어디까지 보냈는지
# 돌고 있는 OpenSearch 의 파일을 그대로 복사하면 깨진 사본이 되므로, OpenSearch·로그 수집기·Dashboards 를
# 잠깐 멈추고 담은 뒤 다시 띄운다. 그동안 들어온 요청 기록은 수집기가 다시 뜬 뒤 이어서 보낸다.
#
# 로그인 서명 키(.local-runtime/jwt.key)는 로그 연결의 인증 정보를 푸는 데도 쓴다. 이 키 없이 DB 만
# 복원하면 저장해 둔 로그 연결을 쓸 수 없다. 그래서 비밀값도 함께 담는다.
# 백업 폴더에는 비밀값이 들어 있다. 접근 권한을 제한하고, 서버 밖으로 옮길 때는 암호화한다.
#
# 진행 중인 작업이 있으면 그 작업의 파일과 DB 가 조금 어긋날 수 있다. 조용한 시간에 받는다.
# --keep(또는 환경 변수 ARTEX_BACKUP_KEEP)을 주지 않으면 오래된 백업을 지우지 않는다. 지울 때도 이
# 스크립트가 끝까지 만든 백업(aegisloop-<날짜-시각>/ 에 manifest.txt 가 있는 것)만 세고 지운다.
# 복원은 ./scripts/local-restore.sh 로 한다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
. scripts/practice-env.sh
project=${ARTEX_PROJECT_NAME:-artex-local}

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

root=backups
keep=${ARTEX_BACKUP_KEEP:-0}
with_opensearch=${ARTEX_BACKUP_OPENSEARCH:-0}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --keep)
      [ "$#" -ge 2 ] || { printf '%s\n' '--keep 뒤에 남길 개수를 적어 주세요.' >&2; exit 2; }
      keep=$2
      shift 2
      ;;
    --with-opensearch)
      with_opensearch=1
      shift
      ;;
    -*)
      printf '알 수 없는 옵션입니다: %s\n' "$1" >&2
      exit 2
      ;;
    *)
      root=$1
      shift
      ;;
  esac
done
case "$keep" in
  '' | *[!0-9]*)
    printf '남길 개수는 0 이상의 숫자여야 합니다: %s\n' "$keep" >&2
    exit 2
    ;;
esac
out="$root/aegisloop-$(date +%Y%m%d-%H%M%S)"
# 같은 초에 두 번 실행하면 이름이 겹친다. 앞의 백업을 덮어쓰지 않게 다음 초의 이름을 쓴다.
while [ -e "$out" ]; do
  sleep 1
  out="$root/aegisloop-$(date +%Y%m%d-%H%M%S)"
done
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
files='db.dump data.tar.gz secrets.tar.gz'

if [ -d evidence-local ]; then
  printf '감사 로그(evidence-local/)를 묶는 중...\n'
  # 감사 프록시가 쓰는 중이면 tar 가 1 로 끝난다. 그 밖의 값은 실패로 본다.
  status=0
  tar -czf "$out/evidence.tar.gz" evidence-local || status=$?
  [ "$status" -le 1 ] || fail 'evidence-local/ 을 묶지 못했습니다.'
  files="$files evidence.tar.gz"
fi

if [ "$with_opensearch" = 1 ]; then
  os_env=$practice_secrets/compose.env
  os_compose() {
    docker compose --env-file .env.local --env-file "$os_env" -f docker-compose.local.yml --profile opensearch "$@"
  }
  os_container=
  [ -s "$os_env" ] && os_container=$(os_compose ps -aq opensearch 2>/dev/null || true)
  if [ -z "$os_container" ]; then
    printf 'OpenSearch 를 쓰고 있지 않아 OpenSearch 데이터는 건너뜁니다.\n'
  else
    os_image=$(docker inspect --format '{{.Config.Image}}' "$os_container")
    os_was_running=false
    running "$os_container" && os_was_running=true
    os_resume() {
      [ "$os_was_running" = true ] || return 0
      # 멈췄던 컨테이너를 그대로 다시 켠다. 새로 만들지 않으므로 예전 구성(데모 인증서)의 설치에서도 된다.
      os_compose start opensearch log-shipper dashboards >/dev/null 2>&1 || return 1
      os_wait=0
      until [ "$(docker inspect --format '{{.State.Health.Status}}' "$os_container" 2>/dev/null)" = healthy ]; do
        os_wait=$((os_wait + 1))
        [ "$os_wait" -le 150 ] || return 1
        sleep 2
      done
    }
    printf 'OpenSearch 를 잠깐 멈추고 데이터를 묶는 중...\n'
    # 중간에 실패해도 OpenSearch 는 다시 띄운다.
    trap 'os_resume || true' EXIT
    os_compose stop dashboards log-shipper opensearch >/dev/null 2>&1 || fail 'OpenSearch 를 멈추지 못했습니다.'
    for pair in practice-os-data:opensearch-data.tar.gz practice-os-shipper-state:opensearch-shipper.tar.gz; do
      volume=${project}_${pair%%:*}
      name=${pair#*:}
      # 볼륨의 파일은 컨테이너 사용자의 것이라 호스트에서 읽지 못한다. 네트워크 없는 임시 컨테이너에서 묶는다.
      docker run --rm --user 0 --network none --entrypoint tar -v "$volume:/v:ro" "$os_image" -C /v -czf - . \
        >"$out/$name" || fail "OpenSearch 볼륨($volume)을 묶지 못했습니다."
      [ -s "$out/$name" ] || fail "OpenSearch 볼륨($volume)의 묶음이 비어 있습니다."
      files="$files $name"
    done
    trap - EXIT
    os_resume || fail 'OpenSearch 를 다시 띄우지 못했습니다. ./scripts/local-start.sh 를 실행해 보세요.'
  fi
fi

{
  printf 'created=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'version=%s\n' "$(git describe --always --dirty 2>/dev/null || printf unknown)"
  for name in $files; do
    printf 'sha256 %s %s\n' "$(checksum "$out/$name")" "$name"
  done
} >"$out/manifest.txt"

printf '백업을 만들었습니다: %s\n' "$out"
# shellcheck disable=SC2086 # 파일 이름 목록을 낱말로 나눠 넘긴다.
(cd "$out" && du -h $files) | awk '{ printf "  %-26s %s\n", $2, $1 }'
printf '이 폴더에는 비밀값이 들어 있습니다. 접근 권한을 제한하고, 서버 밖으로 옮길 때는 암호화하세요.\n'
printf '복원: ./scripts/local-restore.sh %s --yes\n' "$out"

# 오래된 백업 정리. 이름이 같은 꼴이어도 manifest.txt 가 없는 폴더(만들다 만 것)는 세지도 지우지도 않는다.
if [ "$keep" -gt 0 ]; then
  count=0
  for old in $(ls -1d "$root"/aegisloop-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9] 2>/dev/null | sort -r); do
    [ -f "$old/manifest.txt" ] || continue
    count=$((count + 1))
    [ "$count" -gt "$keep" ] || continue
    rm -rf -- "$old"
    printf '오래된 백업을 지웠습니다: %s\n' "$old"
  done
fi
