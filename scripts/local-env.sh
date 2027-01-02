# 이 설치가 쓰는 이름과 포트를 셸로 읽는다. 스크립트가 불러 쓴다(실행하지 않는다).
#
# docker compose 는 .env.local 을 직접 읽지만 셸 스크립트는 읽지 않는다. 그래서 .env.local 에 포트나
# 프로젝트 이름을 바꿔 적은 설치에서는, 셸에 같은 값을 다시 주지 않으면 스크립트가 기본값을 보고 다른
# 포트를 확인하거나 다른 볼륨을 백업한다. 스크립트마다 처음에 local_env_load 를 부르면 둘이 같아진다.
# 셸에서 준 값이 있으면 그것이 이긴다(compose 와 같다).
local_env_keys='ARTEX_PROJECT_NAME ARTEX_LOCAL_IMAGE ARTEX_REMOTE_IMAGE ARTEX_PREBUILT
  ARTEX_LOCAL_PORT ARTEX_LOCAL_PROXY_PORT ARTEX_LOCAL_REMOTE_PORT
  ARTEX_PRACTICE ARTEX_PRACTICE_PORT ARTEX_PRACTICE_AUDIT_PORT
  ARTEX_PRACTICE_OS_PORT ARTEX_PRACTICE_DASHBOARDS_PORT
  ARTEX_REMOTE_PORT ARTEX_REMOTE_BIND ARTEX_REMOTE_MODE ARTEX_REMOTE_TLS ARTEX_REMOTE_HOSTNAMES
  ARTEX_BACKUP_KEEP ARTEX_BACKUP_OPENSEARCH ARTEX_WEB_LOGS_DIR'

local_env_value() {
  # $1 = 변수 이름. 여러 번 적었으면 마지막 것. compose 처럼 「 # 설명」과 앞뒤 따옴표는 값에서 뺀다.
  [ -f .env.local ] || return 0
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" .env.local | tail -n 1 |
    sed -e 's/^#.*$//' -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

local_env_load() {
  for local_env_key in $local_env_keys; do
    eval "[ -z \"\${$local_env_key+x}\" ]" || continue
    local_env_found=$(local_env_value "$local_env_key")
    # 이름·주소·숫자에 쓰는 글자만 받는다. 파일이 바뀌었더라도 명령으로 실행되지 않게 한다.
    case "$local_env_found" in
      '' | *[!A-Za-z0-9._:,/@-]*) continue ;;
    esac
    export "$local_env_key=$local_env_found"
  done
  unset local_env_key local_env_found
}

local_env_append() {
  # 손으로 고친 파일은 줄바꿈 없이 끝날 수 있다. 앞줄에 이어 붙지 않게 한다.
  [ -z "$(tail -c 1 .env.local)" ] || printf '\n' >>.env.local
  printf '%s=%s\n' "$1" "$2" >>.env.local
}

# 처음 설치하거나 백업에서 옮겨 올 때 셸에서 준 이름과 포트를 .env.local 에 적어 둔다. 그래야 다음부터 다시 주지
# 않아도 된다. 백업에 다른 값이 있으면 뒤에 덧붙인다. 여러 번 적힌 값은 마지막 것을 쓴다.
local_env_remember() {
  for local_env_key in $local_env_keys; do
    eval "local_env_found=\${$local_env_key:-}"
    case "$local_env_found" in
      '' | *[!A-Za-z0-9._:,/@-]*) continue ;;
    esac
    [ "$(local_env_value "$local_env_key")" != "$local_env_found" ] || continue
    local_env_append "$local_env_key" "$local_env_found"
  done
  unset local_env_key local_env_found
}

# 백업을 되돌리다 멈추면 처음부터 다시 실행해야 한다. 이름과 포트가 모두 겹치면 두 번 멈추므로, 다시 실행할 명령 앞에는
# 셸에서 준 값(local_env_note_given)과 이번에 권하는 값(local_env_give)을 함께 적는다. 하나라도 빠지면 그대로 따라 한
# 사람이 앞의 오류로 돌아간다. 같은 이름은 마지막에 정한 것 하나만 남긴다.
local_env_given=
local_env_note_given() {
  for local_env_key in $local_env_keys; do
    eval "local_env_found=\${$local_env_key:-}"
    case "$local_env_found" in
      '' | *[!A-Za-z0-9._:,/@-]*) continue ;;
    esac
    local_env_given="$local_env_given$local_env_key=$local_env_found "
  done
  unset local_env_key local_env_found
}
local_env_give() {
  local_env_rest=
  for local_env_pair in $local_env_given; do
    case "$local_env_pair" in
      "$1="*) ;;
      *) local_env_rest="$local_env_rest$local_env_pair " ;;
    esac
  done
  local_env_given="$1=$2 $local_env_rest"
  unset local_env_pair local_env_rest
}

# 화면 상단에 보이는 버전: 커밋 날짜와 커밋 ID. 커밋하지 않은 변경이 있으면 -dirty 가 붙는다.
# git 저장소가 아니면(압축 파일로 받은 소스) local-dev 로 둔다.
local_env_version() {
  version_now=local-dev
  if version_commit=$(git describe --always --dirty --abbrev=7 2>/dev/null); then
    version_now=$(git log -1 --format=%cd --date=format:%Y%m%d 2>/dev/null)-$version_commit
  fi
  case "$version_now" in
    '' | *[!A-Za-z0-9._-]*) version_now=local-dev ;;
  esac
  printf '%s' "$version_now"
  unset version_now version_commit
}

# 이미지에 든 OS 패키지(에이전트가 쓰는 Chromium 등)를 받은 주. 이 값이 그대로면 Docker 가 지난번에 받은 것을 다시 쓰고,
# 바뀌면 새로 받는다(Dockerfile.local).
local_env_os_week() { printf '%s' "${ARTEX_OS_WEEK-$(date -u +%G-%V)}"; }

# ── Docker ────────────────────────────────────────────────────────────────────────────────
# Docker 에 닿는지 본다. 닿지 않으면 까닭과 할 일을 docker_why 에 적고 1 로 끝난다. 꺼져 있으면 docker_off 가 true 다.
# 컨테이너를 찾기 전에 본다. 꺼진 Docker 는 "컨테이너가 없다"와 똑같이 보여서, 보지 않으면 소용없는 local-start.sh 를
# 권하거나 내리지 못한 것을 내렸다고 말하게 된다.
docker_ready() {
  docker_off=false
  if ! command -v docker >/dev/null 2>&1; then
    docker_why='docker 를 찾을 수 없습니다. 먼저 Docker 를 설치하세요(설치 도우미: ./install.sh).'
    return 1
  fi
  docker_why=$(docker version 2>&1 >/dev/null) && return 0
  case "$docker_why" in
    *'permission denied'*)
      docker_why="이 사용자에게 Docker 를 쓸 권한이 없습니다. Linux 에서는 docker 그룹에 넣고(sudo usermod -aG docker $(id -un)) 다시 로그인하세요."
      ;;
    *'annot connect to the Docker daemon'* | *'failed to connect to the docker API'*)
      docker_off=true
      case "$(uname -sr) $(docker context show 2>/dev/null)" in
        Darwin* | *icrosoft* | *desktop*)
          docker_why='Docker 가 꺼져 있습니다. Docker Desktop(또는 쓰고 있는 Docker 프로그램)을 켠 뒤 다시 실행하세요.
    로그인할 때 저절로 켜지게 하려면: Docker Desktop 의 Settings → General → Start Docker Desktop when you sign in to your computer'
          ;;
        *) docker_why='Docker 가 꺼져 있습니다. sudo systemctl enable --now docker 로 켠 뒤 다시 실행하세요.' ;;
      esac
      ;;
    *)
      docker_says=$(printf '%s\n' "$docker_why" | tail -n 1)
      docker_why="Docker 가 답하지 않습니다. 방금 켰으면 잠시 뒤에 다시 실행하세요.${docker_says:+ Docker 의 답: $docker_says}"
      ;;
  esac
  return 1
}
need_docker() {
  docker_ready || {
    printf '%s\n' "$docker_why" >&2
    exit 1
  }
}

# ── 같은 이름의 데이터 ────────────────────────────────────────────────────────────────────
# 새로 설치하는데 이 기기의 Docker 에 같은 이름으로 쓰던 데이터가 있으면 알리고 1 로 끝난다. 다른 폴더의 설치가 쓰던
# 것이라 새 비밀번호로는 그 DB 에 들어갈 수 없고, 백업을 되돌리면 그 데이터가 백업 없이 지워진다.
# local_env_again 은 다시 실행할 명령이다. 부르는 쪽이 정하지 않으면 새로 설치하는 명령을 알려 준다.
local_env_name_free() {
  name_now=${ARTEX_PROJECT_NAME:-artex-local}
  name_kept=
  for name_volume in pgdata practice-os-data practice-os-shipper-state; do
    ! docker volume inspect "${name_now}_$name_volume" >/dev/null 2>&1 || name_kept="$name_kept ${name_now}_$name_volume"
  done
  [ -n "$name_kept" ] || return 0
  printf '이 기기의 Docker 에 같은 이름(%s)으로 쓰던 데이터가 있어 멈췄습니다. 그 데이터는 그대로입니다.\n' "$name_now" >&2
  printf '  남은 데이터:%s\n' "$name_kept" >&2
  printf '  그대로 두고 계속하려면 이 폴더에서 다른 이름을 붙여 다시 실행하세요(뒤의 옵션은 처음과 같게): %s\n' "$(pwd)" >&2
  local_env_give ARTEX_PROJECT_NAME "$name_now-2"
  printf '    %s%s\n' "$local_env_given" "${local_env_again:-./install.sh}" >&2
  printf '  그 데이터를 쓰거나 지우려면 docs/INSTALL_GUIDE_KO.md 의 「같은 이름의 데이터가 남아 있으면」을 보세요.\n' >&2
  return 1
}

# ── 포트 ──────────────────────────────────────────────────────────────────────────────────
# 이 스택이 이 기기에 여는 포트: 변수 이름, 기본값, 쓰는 곳, 뜨는 조건.
local_env_ports='ARTEX_LOCAL_PORT|8787|앱 화면과 API|always
ARTEX_LOCAL_PROXY_PORT|8788|요청 기록 프록시|always
ARTEX_LOCAL_REMOTE_PORT|8789|원격 접속을 넘겨받는 곳|always
ARTEX_PRACTICE_PORT|3000|실습 대상 Juice Shop|practice
ARTEX_PRACTICE_AUDIT_PORT|8791|실습 감사 프록시|practice
ARTEX_PRACTICE_OS_PORT|9201|OpenSearch|opensearch
ARTEX_PRACTICE_DASHBOARDS_PORT|5602|OpenSearch Dashboards|opensearch
ARTEX_REMOTE_PORT|8790|원격 접속(HTTPS)|remote'

port_busy() {
  # 이 기기의 $1 번 포트에서 받고 있는 프로그램이 있는지.
  command -v bash >/dev/null 2>&1 || return 1
  bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' port_busy "$1" 2>/dev/null
}
port_ours() {
  # $1 번 포트를 이 스택의 컨테이너가 열어 두었는지.
  [ -n "$(docker ps -q --filter "label=com.docker.compose.project=${ARTEX_PROJECT_NAME:-artex-local}" \
    --filter "publish=$1" 2>/dev/null)" ]
}
port_user() {
  # $1 번 포트를 쓰는 것의 이름. 알 수 없으면 비운다.
  port_name=$(docker ps --filter "publish=$1" --format '{{.Names}}' 2>/dev/null | head -n 1)
  if [ -n "$port_name" ]; then
    printf '컨테이너 %s' "$port_name"
  elif command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$1" -sTCP:LISTEN 2>/dev/null | awk 'NR == 2 { printf "%s (pid %s)", $1, $2 }'
  elif command -v ss >/dev/null 2>&1; then
    ss -ltnpH "sport = :$1" 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)",pid=\([0-9]*\).*/\1 (pid \2)/p' | head -n 1 | tr -d '\n'
  fi
  unset port_name
}
port_next_free() {
  # $1 다음의 빈 포트. 이 스택이 쓸 다른 포트($2, 공백으로 구분)는 건너뛴다.
  port_try=$(($1 + 1))
  while [ "$port_try" -le 65535 ]; do
    case " $2 " in
      *" $port_try "*) ;;
      *)
        if ! port_busy "$port_try"; then
          printf '%s' "$port_try"
          return 0
        fi
        ;;
    esac
    port_try=$((port_try + 1))
  done
  return 1
}

# local_env_check_ports <fix|check> [opensearch] [remote]
# 앱과 실습 대상이 쓸 포트를 다른 프로그램이 쓰고 있는지 본다. opensearch·remote 를 주면 그 포트도 본다.
# fix 면 셸에서 정해 주지 않은 포트를 빈 포트로 바꿔 .env.local 에 적는다. 처음 설치할 때만 쓴다. 쓰던 설치의
# 포트를 말없이 바꾸면 즐겨찾기와 저장해 둔 주소가 틀어지기 때문이다. 막힌 포트가 남으면 1 로 끝난다.
local_env_check_ports() {
  port_mode=$1
  shift
  port_with=" always $* "
  [ "${ARTEX_PRACTICE:-1}" = 0 ] || port_with="$port_with practice "
  port_blocked=0
  port_all=$(printf '%s\n' "$local_env_ports" | while IFS='|' read -r port_key port_default _ _; do
    eval "printf '%s ' \"\${$port_key:-$port_default}\""
  done)
  port_ifs=$IFS
  IFS='
'
  for port_line in $local_env_ports; do
    IFS=$port_ifs
    port_key=${port_line%%|*}
    port_rest=${port_line#*|}
    port_default=${port_rest%%|*}
    port_rest=${port_rest#*|}
    port_label=${port_rest%%|*}
    port_when=${port_rest#*|}
    case "$port_with" in
      *" $port_when "*) ;;
      *) continue ;;
    esac
    eval "port_set=\${$port_key+x}; port_now=\${$port_key:-$port_default}"
    port_busy "$port_now" || continue
    ! port_ours "$port_now" || continue
    port_who=$(port_user "$port_now")
    port_new=$(port_next_free "$port_now" "$port_all") || port_new=
    port_all="$port_all $port_new"
    if [ "$port_mode" = fix ] && [ -z "$port_set" ] && [ -n "$port_new" ]; then
      local_env_append "$port_key" "$port_new"
      export "$port_key=$port_new"
      printf '포트 %s: 이미 쓰고 있는 곳(%s)이 있어 %s 포트를 %s 로 바꿨습니다(.env.local 의 %s).\n' \
        "$port_now" "${port_who:-알 수 없음}" "$port_label" "$port_new" "$port_key"
      continue
    fi
    port_blocked=$((port_blocked + 1))
    printf '포트 %s(%s): 이미 쓰고 있는 곳이 있습니다%s.\n' "$port_now" "$port_label" "${port_who:+ — $port_who}" >&2
    if [ -n "${local_env_again:-}" ]; then
      [ -z "$port_new" ] || local_env_give "$port_key" "$port_new"
      printf '  아래 명령은 %s=%s 로 바꿔 실행합니다. 그쪽을 껐으면 명령에서 이 값을 빼세요.\n' "$port_key" "${port_new:-<빈 포트>}" >&2
    else
      printf '  그쪽을 끄거나, .env.local 에 다음 줄을 적고 다시 실행하세요: %s=%s\n' "$port_key" "${port_new:-<빈 포트>}" >&2
    fi
  done
  IFS=$port_ifs
  [ "$port_blocked" -eq 0 ]
}

# 다른 기기에서 이 기기로 올 때 쓸 수 있는 주소들. 한 줄에 하나.
local_env_addresses() {
  if command -v ifconfig >/dev/null 2>&1; then
    ifconfig | awk '$1 == "inet" && $2 != "127.0.0.1" { sub(/^addr:/, "", $2); print $2 }'
  else
    hostname -I 2>/dev/null | tr ' ' '\n' | grep . || true
  fi
}
