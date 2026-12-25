#!/usr/bin/env bash
# AegisLoop 설치. 저장소를 받은 폴더에서 실행하거나, 아직 받지 않은 서버에서 한 줄로 받아 실행한다.
#
#   ./install.sh                                     물어보며 설치한다
#   ./install.sh --server --allow 10.20.30.15        서버에 설치하고 그 PC 의 접속을 허용한다
#   ./install.sh --restore ~/aegisloop-20261225-1030 쓰던 설치를 백업에서 이 기기로 옮긴다
#
#   curl -fsSL https://raw.githubusercontent.com/ywjung/artex-ko-plus/main/install.sh | bash -s -- --server
#
# 설치 방식(하나만. 주지 않으면 물어본다)
#   --local               이 컴퓨터에서 혼자 쓴다
#   --server              서버에 설치해 다른 PC 에서 HTTPS 로 접속한다. 날마다 자동 백업도 건다
#   --restore <폴더>      local-backup.sh 로 만든 백업을 되돌려 쓰던 설치를 그대로 옮긴다
#   --native              Docker 없이 Go 로 컴파일해 실행한다(PostgreSQL 이 따로 있어야 한다)
# 더 고를 수 있는 것
#   --allow <주소|ssh>    접속을 허용할 PC 의 주소나 대역. 여러 번 준다. ssh 는 지금 SSH 로 들어온 PC 의 주소
#   --name <이름,주소>    인증서에 넣을 서버 이름이나 고정 주소
#   --port <번호>         다른 PC 가 접속할 포트(기본 8790)
#   --opensearch          OpenSearch, 로그 수집기, Dashboards 도 켠다(이미지 4.6 GB 를 더 받는다)
#   --backup / --no-backup  날마다 03:30 자동 백업을 건다 / 걸지 않는다
#   --dir <폴더>          한 줄로 설치할 때 소스를 받을 폴더(기본 ./artex-ko-plus)
#   --yes                 묻지 않고 기본값으로 진행한다. Docker 가 없으면 설치하는 것까지 포함한다
#
# 이미 설치된 폴더에서 다시 실행해도 데이터와 비밀번호는 그대로다. 새 버전으로 올릴 때는 ./update.sh 를 쓴다.
set -euo pipefail

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

repo_url=${ARTEX_REPO_URL:-https://github.com/ywjung/artex-ko-plus.git}
mode='' restore='' name='' port='' opensearch=false backup='' dir=artex-ko-plus yes=false allow=()

# ask <질문> <기본값>. --yes 이거나 물어볼 곳이 없으면 기본값을 쓴다.
ask(){
  local p="$1" d="${2:-}" a=''
  if [ "$yes" = true ]; then printf '%s' "$d"; return; fi
  read -rp "$p${d:+ [$d]}: " a || true
  printf '%s' "${a:-$d}"
}
confirm(){ case "$(ask "$1 (y/n)" "${2:-y}")" in y|Y|yes|예|네) return 0 ;; *) return 1 ;; esac; }
rand(){ od -An -N18 -tx1 /dev/urandom | tr -d ' \n'; }
as_root(){ if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }
usage(){ sed -n '2,/^set -euo/p' "$self" | sed -e '$d' -e 's/^# \{0,1\}//'; }
# 지금까지 정해진 것을 옵션으로 되돌린다. docker 그룹으로 다시 실행할 때 넘긴다. 한 줄에 하나.
chosen(){
  local entry
  if [ "$mode" = restore ]; then printf '%s\n' --restore "$restore"; else printf '%s\n' "--$mode"; fi
  for entry in ${allow[@]+"${allow[@]}"}; do printf '%s\n' --allow "$entry"; done
  [ -z "$name" ] || printf '%s\n' --name "$name"
  [ -z "$port" ] || printf '%s\n' --port "$port"
  [ "$opensearch" != true ] || printf '%s\n' --opensearch
  case "$backup" in true) printf '%s\n' --backup ;; false) printf '%s\n' --no-backup ;; esac
  [ "$yes" != true ] || printf '%s\n' --yes
}
need(){ [ "$2" -ge 2 ] || die "$1 뒤에 값을 적어 주세요 (./install.sh --help)"; }
set_mode(){ [ -z "$mode" ] || [ "$mode" = "$1" ] || die "설치 방식은 하나만 고를 수 있습니다 (--$mode, --$1)"; mode=$1; }

parse(){
  while [ $# -gt 0 ]; do
    case "$1" in
      --local|--server|--native) set_mode "${1#--}" ;;
      --restore) need "$1" $#; set_mode restore; restore=$2; shift ;;
      --allow)   need "$1" $#; allow+=("$2"); shift ;;
      --name)    need "$1" $#; name=$2; shift ;;
      --port)    need "$1" $#; port=$2; shift ;;
      --dir)     need "$1" $#; dir=$2; shift ;;
      --opensearch) opensearch=true ;;
      --backup)     backup=true ;;
      --no-backup)  backup=false ;;
      --yes|-y)     yes=true ;;
      --help|-h)    usage; exit 0 ;;
      *) die "알 수 없는 옵션입니다: $1 (./install.sh --help)" ;;
    esac
    shift
  done
  case "$port" in *[!0-9]*) die "--port 는 숫자여야 합니다: $port" ;; esac
  if [ ${#allow[@]} -gt 0 ] || [ -n "$name$port" ]; then
    case "$mode" in local|native) die '--allow, --name, --port 는 --server 나 --restore 와 함께 씁니다' ;; esac
  fi
}

# ── 소스를 받지 않은 곳에서 실행했을 때: 받은 뒤 그 폴더의 install.sh 로 넘긴다 ─────────────
# 방금 받은 소스를 자동 검사를 통과한 마지막 버전에 맞춘다. 그보다 새 커밋은 미리 만들어 둔 이미지가 없어 이 기기에서
# 빌드해야 하고, 검사에서 떨어질 수도 있다. 어느 것이 통과했는지 알 수 없으면 받은 그대로 쓴다.
use_verified(){
  (
    cd "$1" && . scripts/prebuilt-image.sh && prebuilt_ask_verified &&
      [ "$prebuilt_verified" != "$(git rev-parse HEAD)" ] &&
      git merge-base --is-ancestor "$prebuilt_verified" HEAD && git reset --quiet --hard "$prebuilt_verified" &&
      info "자동 검사를 통과한 마지막 버전(${prebuilt_verified:0:7})으로 맞췄습니다"
  ) 2>/dev/null || true
}
bootstrap(){
  command -v git >/dev/null 2>&1 || die 'git 이 없습니다. 먼저 설치하세요(예: sudo apt-get install -y git, sudo dnf install -y git)'
  if [ -f "$dir/scripts/local-start.sh" ]; then
    info "이미 받아 둔 폴더를 씁니다: $dir"
  else
    [ ! -e "$dir" ] || die "$dir 가 이미 있는데 AegisLoop 소스가 아닙니다. --dir 로 다른 폴더를 주세요"
    info "소스를 받습니다: $repo_url → $dir"
    git clone --quiet "$repo_url" "$dir"
    use_verified "$dir"
  fi
  # 파이프로 받아 실행하면 표준 입력이 이 스크립트다. 질문은 터미널에서 받는다. 터미널이 없으면 대신 답할
  # 사람이 없으므로, 기본값으로 가겠다고 --yes 로 밝혔을 때만 이어 간다.
  if [ -t 0 ]; then
    exec bash "$dir/install.sh" "$@"
  elif [ "$yes" = true ]; then
    exec bash "$dir/install.sh" "$@" </dev/null
  elif { : </dev/tty; } 2>/dev/null; then
    exec bash "$dir/install.sh" "$@" </dev/tty
  fi
  die "질문에 답할 터미널이 없습니다. 기본값으로 설치하려면 설치 방식과 함께 --yes 를 주세요. 소스는 받아 두었습니다: $dir"
}

# ── Docker ────────────────────────────────────────────────────────────────────
ensure_docker(){
  local me; me=$(id -un)
  if ! command -v docker >/dev/null 2>&1; then
    warn 'Docker 가 없습니다'
    case "$(uname -s)" in
      Linux)
        confirm 'Docker 를 설치할까요? get.docker.com 의 공식 스크립트를 관리자 권한으로 실행합니다' y ||
          die 'Docker 를 직접 설치한 뒤 다시 실행해 주세요'
        curl -fsSL https://get.docker.com | as_root sh
        as_root systemctl enable --now docker >/dev/null 2>&1 || true
        ok 'Docker 를 설치했습니다' ;;
      Darwin) die 'macOS 에서는 Docker Desktop 을 설치해 주세요: https://www.docker.com/products/docker-desktop/' ;;
      *)      die 'Docker 를 직접 설치한 뒤 다시 실행해 주세요' ;;
    esac
  fi
  docker compose version >/dev/null 2>&1 ||
    die 'docker compose(v2)가 없습니다. 배포판의 docker-compose-plugin 패키지를 설치한 뒤 다시 실행해 주세요'
  docker info >/dev/null 2>&1 && return 0

  [ "$(uname -s)" = Linux ] || die 'Docker 가 돌고 있지 않습니다. Docker Desktop 을 켠 뒤 다시 실행해 주세요'
  if ! as_root docker info >/dev/null 2>&1; then
    as_root systemctl enable --now docker >/dev/null 2>&1 || true
    as_root docker info >/dev/null 2>&1 || die 'Docker 를 켜지 못했습니다. systemctl status docker 로 확인해 주세요'
    docker info >/dev/null 2>&1 && return 0
  fi
  # Docker 는 도는데 이 사용자에게 권한이 없다. docker 그룹에 넣고, 다시 로그인하지 않아도 되게 그 그룹으로 이어 간다.
  [ "${ARTEX_INSTALL_REGROUPED:-}" != 1 ] ||
    die "docker 그룹 권한이 아직 적용되지 않았습니다. 로그아웃했다가 다시 로그인한 뒤 다시 실행해 주세요"
  if ! id -nG "$me" | tr ' ' '\n' | grep -qx docker; then
    confirm "$me 사용자를 docker 그룹에 넣을까요? 이 그룹은 관리자(root)와 같은 권한을 갖습니다" y ||
      die 'docker 를 쓸 수 있는 사용자로 다시 실행해 주세요'
    as_root usermod -aG docker "$me"
  fi
  command -v sg >/dev/null 2>&1 ||
    die '로그아웃했다가 다시 로그인한 뒤 ./install.sh 를 다시 실행해 주세요(docker 그룹이 그때 적용됩니다)'
  info 'docker 그룹 권한으로 이어서 설치합니다(새로 여는 터미널에서는 다시 로그인하면 적용됩니다)'
  ARTEX_INSTALL_REGROUPED=1 ARTEX_INSTALL_ARGS=$(chosen)
  export ARTEX_INSTALL_REGROUPED ARTEX_INSTALL_ARGS
  exec sg docker -c 'exec bash ./install.sh'
}

# ── Docker 로 띄우기 ───────────────────────────────────────────────────
ssh_client(){ local a=${SSH_CLIENT:-${SSH_CONNECTION:-}}; printf '%s' "${a%% *}"; }

install_docker(){
  local checks=() app_port address client target entry status
  ensure_docker

  if [ "$mode" = server ] && [ ${#allow[@]} -eq 0 ]; then
    client=$(ssh_client)
    if [ "$yes" != true ]; then
      printf '접속할 PC 의 주소를 등록해야 다른 PC 에서 열립니다. 여러 개는 공백으로 나눕니다. 나중에 해도 됩니다.\n'
      # shellcheck disable=SC2207 # 주소를 공백으로 나눈다.
      allow=($(ask "허용할 PC 의 주소${client:+(지금 SSH 로 들어온 PC 는 $client)}" "$client"))
    fi
  fi
  for entry in ${allow[@]+"${allow[@]}"}; do
    [ "$entry" != ssh ] || [ -n "$(ssh_client)" ] || die '--allow ssh 는 SSH 로 접속해 실행할 때만 쓸 수 있습니다'
  done
  if [ -z "$backup" ]; then
    backup=false
    if [ "$mode" = server ] || [ "$mode" = restore ]; then
      if confirm '날마다 03:30 에 자동으로 백업할까요? 최근 14개만 남깁니다' y; then backup=true; fi
    fi
  fi

  [ "$mode" != server ] || checks+=(--remote)
  [ "$opensearch" != true ] || checks+=(--opensearch)
  ./scripts/preflight.sh ${checks[@]+"${checks[@]}"} || die '위의 !! 항목을 고친 뒤 다시 실행해 주세요. 아직 아무것도 설치하지 않았습니다'
  if [ "$opensearch" = true ] && [ "$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 262144)" -lt 262144 ] &&
    confirm 'OpenSearch 가 권하는 커널 값(vm.max_map_count=262144)을 넣을까요? 다시 켜도 남습니다' y; then
    printf 'vm.max_map_count=262144\n' | as_root tee /etc/sysctl.d/99-aegisloop-opensearch.conf >/dev/null
    as_root sysctl -q -w vm.max_map_count=262144
  fi

  if [ -f offline/images.txt ]; then
    info '함께 온 이미지로 띄웁니다(인터넷을 쓰지 않습니다)…'
  else
    info '이미지를 준비해 띄웁니다. 처음에는 받는 것이 있어 몇 분 걸립니다…'
  fi
  if [ "$mode" = restore ]; then
    ./scripts/local-restore.sh "$restore" --yes
  else
    ARTEX_START_SUMMARY=0 ./scripts/local-start.sh
  fi
  ok '앱이 떴습니다'
  [ "$opensearch" != true ] || { info 'OpenSearch 를 켭니다…'; ./scripts/opensearch-start.sh; }

  # shellcheck disable=SC1091
  . scripts/local-env.sh
  local_env_load
  app_port=${ARTEX_LOCAL_PORT:-8787}
  status=$(curl --noproxy '*' --silent --max-time 5 "http://127.0.0.1:$app_port/api/auth/status" || true)
  if [[ $status == *'"initialized":false'* ]] && [ "$yes" != true ] && [ -t 0 ]; then
    printf '\n관리자(ARTEX) 비밀번호를 정합니다. 엔터만 누르면 건너뛰고 나중에 화면에서 정할 수 있습니다.\n'
    if ./scripts/local-reset-password.sh; then status='"initialized":true'; else warn '비밀번호를 정하지 않았습니다'; fi
  fi

  if [ "$mode" = server ] || { [ "$mode" = restore ] && { [ -f .local-runtime/remote-access.conf ] || [ -n "$name$port" ] || [ ${#allow[@]} -gt 0 ]; }; }; then
    printf '\n'
    info '다른 PC 에서 접속할 수 있게 엽니다…'
    # 다른 기기에서 옮겨 온 인증서에는 이 기기의 주소가 없다. 직접 만든 인증서일 때만 새로 만든다.
    if [ "$mode" = restore ]; then export ARTEX_REMOTE_RENEW_CERT=1; fi
    [ -z "$name" ] || export ARTEX_REMOTE_HOSTNAMES=$name ARTEX_REMOTE_RENEW_CERT=1
    [ -z "$port" ] || export ARTEX_REMOTE_PORT=$port
    ./scripts/remote-access-start.sh
    for entry in ${allow[@]+"${allow[@]}"}; do
      [ "$entry" != ssh ] || entry=$(ssh_client)
      ./scripts/remote-access-allow.sh "$entry" --note '설치할 때 등록' || warn "허용하지 못했습니다: $entry"
    done
  fi
  if [ "$backup" = true ]; then
    printf '\n'
    if [ "$opensearch" = true ]; then set -- --with-opensearch; else set --; fi
    ./scripts/local-backup-schedule.sh "$@" || warn '자동 백업을 걸지 못했습니다. 나중에 ./scripts/local-backup-schedule.sh 로 겁니다'
  fi

  address=$(local_env_addresses | head -n 1 || true)
  target="$(id -un)@${address:-<서버 주소>}"
  printf '\n'
  ok '설치를 마쳤습니다'
  printf '  이 기기에서 열기   http://127.0.0.1:%s/\n' "$app_port"
  if [ "$mode" != local ]; then
    printf '  화면이 없는 서버   내 PC 에서  ssh -L %s:127.0.0.1:%s %s  를 실행해 둔 채 위 주소를 엽니다\n' "$app_port" "$app_port" "$target"
  fi
  printf '\n남은 일\n'
  if [[ $status == *'"initialized":false'* ]]; then
    printf '  · 관리자 비밀번호 정하기   http://127.0.0.1:%s/setup/ 또는 ./scripts/local-reset-password.sh\n' "$app_port"
  fi
  if [ "$mode" = server ] && [ ${#allow[@]} -eq 0 ]; then
    printf '  · 접속할 PC 허용하기       ./scripts/remote-access-allow.sh <PC 주소>\n'
  fi
  [ "$mode" = restore ] || printf '  · 모델 연결하기            화면의 시스템 → LLM\n'
  printf '  · 따라 하기                화면의 도움말 → 「처음 시작하기」\n'
  printf '\n상태 확인 ./scripts/local-status.sh   새 버전 ./update.sh   멈추기 ./scripts/local-stop.sh\n'
}

# ── Docker 없이 컴파일해 실행 ─────────────────────────────────────────────────
install_native(){
  local pw
  command -v go >/dev/null 2>&1 || die 'Go 를 찾을 수 없습니다. 먼저 Go(1.26 이상)를 설치해 주세요: https://go.dev/dl/'
  ok "Go: $(go version)"
  if [ -f config.json ]; then
    ok 'config.json 이 있어 그 데이터베이스 설정을 씁니다'
  else
    echo '데이터베이스:'
    echo '  1) 있는 PostgreSQL 에 연결'
    echo '  2) Docker 로 PostgreSQL 하나 띄우기'
    case "$(ask '선택' 1)" in
      2)
        ensure_docker
        pw="$(ask 'Postgres 비밀번호 (엔터를 누르면 무작위)' "$(rand)")"
        docker run -d --name artex-pg --restart unless-stopped -p 127.0.0.1:5432:5432 \
          -e POSTGRES_USER=artex -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=artex \
          -v artex-pg:/var/lib/postgresql/data postgres:16-alpine
        DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=artex DB_PASS="$pw" DB_NAME=artex DB_SSL=disable ;;
      *)
        DB_HOST="$(ask '데이터베이스 주소' 127.0.0.1)"
        DB_PORT="$(ask '포트' 5432)"
        DB_USER="$(ask '계정' artex)"
        DB_PASS="$(ask '비밀번호' '')"
        DB_NAME="$(ask '데이터베이스 이름' artex)"
        DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
    esac
    ( umask 077; cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
    )
    ok 'config.json 을 만들었습니다'
  fi

  # 화면을 바이너리에 넣으려면 node 로 정적 파일을 만들어야 한다.
  if command -v npm >/dev/null 2>&1; then
    info '화면을 빌드합니다…'
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
    info '화면을 넣은 바이너리 하나로 컴파일합니다…'
    CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
  else
    warn 'npm 이 없어 화면 없이 API 서버만 컴파일합니다(화면은 npm run dev 로 따로 띄웁니다)'
    CGO_ENABLED=0 go build -o artex ./cmd/artex
  fi
  ok '컴파일을 마쳤습니다 → ./artex'
  info '실행합니다… (Ctrl-C 로 끝냅니다)'
  exec ./artex
}

backup_folder(){ # 백업 폴더의 절대 경로. 없으면 멈춘다.
  local given=${1/#\~/$HOME}
  [ -f "$given/manifest.txt" ] || die "백업 폴더가 아닙니다(manifest.txt 없음): ${1:-비어 있음}"
  ( cd "$given" && pwd )
}

main(){
  local line given=()
  self=${BASH_SOURCE[0]:-}
  if [ -n "${ARTEX_INSTALL_ARGS:-}" ]; then
    while IFS= read -r line; do given+=("$line"); done <<<"$ARTEX_INSTALL_ARGS"
    unset ARTEX_INSTALL_ARGS
    set -- "${given[@]}"
  fi
  parse "$@"
  if [ -z "$self" ] || [ ! -f "$(dirname "$self")/scripts/local-start.sh" ]; then bootstrap "$@"; fi
  if [ "$mode" = restore ]; then restore=$(backup_folder "$restore"); fi
  cd "$(dirname "$self")"

  if [ -z "$mode" ]; then
    echo '=============================='
    echo '  AegisLoop 설치'
    echo '  1) 이 컴퓨터에서 혼자 쓰기'
    echo '  2) 서버에 설치해 다른 PC 에서 함께 쓰기'
    echo '  3) 쓰던 설치를 백업에서 이 기기로 옮기기'
    echo '  4) Docker 없이 실행하기 (Go 로 컴파일)'
    echo '=============================='
    case "$(ask '선택' 1)" in
      1) mode=local ;;
      2) mode=server ;;
      3) mode=restore
         restore=$(backup_folder "$(ask '백업 폴더(aegisloop-날짜-시각)' '')") ;;
      4) mode=native ;;
      *) die '잘못된 선택입니다' ;;
    esac
  fi
  if [ "$mode" = native ]; then install_native; else install_docker; fi
}

# 끝까지 받은 뒤에만 실행되도록 맨 마지막에 부른다.
main "$@"
