#!/bin/sh
# 접속 허용 목록을 서버의 셸에서 고친다. 화면을 열 수 없을 때(화면 없는 서버에 첫 주소를 넣을 때) 쓴다.
#
#   ./scripts/remote-access-allow.sh 10.20.30.15                       주소 하나를 허용
#   ./scripts/remote-access-allow.sh 10.20.30.0/28 --note '보안팀'      대역을 메모와 함께 허용
#   ./scripts/remote-access-allow.sh 10.20.30.99 --hours 8             8시간 동안만 허용
#   ./scripts/remote-access-allow.sh --remove 10.20.30.15              허용을 지운다
#   ./scripts/remote-access-allow.sh --list                            목록을 본다
#
# 화면(시스템 → 접속 허용 IP)에서 하는 것과 같은 일이다. 바꾸면 바로 적용되고 접속 기록에 「서버 명령줄」로
# 남는다. 앱이 떠 있어야 한다. 앱 컨테이너 안의 명령줄 도구가 서버에 요청한다(cmd/artex/cli.go).
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh

usage() {
  sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}
if [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음).\n' >&2
  exit 1
fi
[ "$#" -ge 1 ] || usage

action=add
target=
note=
hours=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --list) action=list ;;
    --remove)
      action=remove
      [ "$#" -ge 2 ] || usage
      target=$2
      shift
      ;;
    --note)
      [ "$#" -ge 2 ] || usage
      note=$2
      shift
      ;;
    --hours)
      [ "$#" -ge 2 ] || usage
      hours=$2
      shift
      ;;
    -h | --help) usage ;;
    -*) usage ;;
    *)
      [ -z "$target" ] || usage
      target=$1
      ;;
  esac
  shift
done

need_docker
compose() { docker compose --env-file .env.local -f docker-compose.local.yml "$@"; }
app=$(compose ps -q artex 2>/dev/null || true)
if [ -z "$app" ] || [ "$(docker inspect --format '{{.State.Running}}' "$app" 2>/dev/null || true)" != true ]; then
  printf '앱 컨테이너가 떠 있지 않습니다. 먼저 ./scripts/local-start.sh 를 실행하세요.\n' >&2
  exit 1
fi

case "$action" in
  list) compose exec -T artex /app/artex remote-access list ;;
  remove) compose exec -T artex /app/artex remote-access remove "$target" ;;
  add)
    [ -n "$target" ] || usage
    set -- remote-access add "$target"
    [ -z "$note" ] || set -- "$@" -note "$note"
    [ -z "$hours" ] || set -- "$@" -hours "$hours"
    compose exec -T artex /app/artex "$@"
    ;;
esac
