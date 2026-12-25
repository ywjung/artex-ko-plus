#!/bin/sh
# 관리자(ARTEX) 비밀번호를 다시 정한다. 비밀번호를 잊어 화면으로 바꿀 수 없을 때 서버에서 실행한다.
#
#   ./scripts/local-reset-password.sh
#
# 새 비밀번호를 두 번 물어본다(화면에 보이지 않는다). 다시 정하면 모든 기기의 로그인이 끊기고, 로그인
# 실패로 걸린 잠금도 풀린다. 앱이 떠 있어야 한다. 비밀번호 규칙(8자 이상)은 화면과 같다.
#
# 앱 컨테이너 안의 명령줄 도구가 서버에 요청한다(cmd/artex/cli.go). 비밀번호는 표준 입력으로 넘겨
# 명령줄 인자나 프로세스 목록에 남지 않는다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh

if [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음).\n' >&2
  exit 1
fi
need_docker
compose() { docker compose --env-file .env.local -f docker-compose.local.yml "$@"; }
app=$(compose ps -q artex 2>/dev/null || true)
if [ -z "$app" ] || [ "$(docker inspect --format '{{.State.Running}}' "$app" 2>/dev/null || true)" != true ]; then
  printf '앱 컨테이너가 떠 있지 않습니다. 먼저 ./scripts/local-start.sh 를 실행하세요.\n' >&2
  exit 1
fi

ask() {
  printf '%s' "$1" >&2
  if [ -t 0 ]; then
    stty -echo
    trap 'stty echo' EXIT INT TERM
    IFS= read -r answer || answer=
    stty echo
    trap - EXIT INT TERM
    printf '\n' >&2
  else
    IFS= read -r answer || answer=
  fi
}
ask '새 비밀번호(8자 이상): '
first=$answer
ask '한 번 더: '
if [ "$first" != "$answer" ]; then
  printf '두 번 입력한 값이 다릅니다. 아무것도 바꾸지 않았습니다.\n' >&2
  exit 1
fi
printf '%s' "$first" | compose exec -T artex /app/artex auth reset-password
