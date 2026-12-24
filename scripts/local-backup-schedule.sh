#!/bin/sh
# 백업을 날마다 자동으로 받도록 이 기기에 예약을 건다. 받는 일은 scripts/local-backup.sh 가 한다.
#
#   ./scripts/local-backup-schedule.sh                    날마다 03:30 에 받고 최근 14개만 남긴다
#   ./scripts/local-backup-schedule.sh --time 01:00 --keep 30
#   ./scripts/local-backup-schedule.sh --with-opensearch  OpenSearch 데이터도 담는다(그동안 OpenSearch 가 1분쯤 멈춘다)
#   ./scripts/local-backup-schedule.sh --status           걸려 있는지, 마지막으로 어떻게 끝났는지 본다
#   ./scripts/local-backup-schedule.sh --remove           예약을 지운다(받아 둔 백업은 그대로 둔다)
#
# macOS 는 launchd(~/Library/LaunchAgents), Linux 는 crontab 을 쓴다. 다시 실행하면 예약을 새 값으로 바꾼다.
# 기록은 backups/backup.log 에 쌓인다. 예약된 시각에 기기가 꺼져 있거나 Docker 가 떠 있지 않으면 그날은 건너뛴다
# (macOS 는 잠들어 있었다면 깨어난 뒤에 한 번 실행한다). ./scripts/local-status.sh 가 마지막 백업이 7일보다
# 오래되면 알린다.
#
# 백업 폴더에는 비밀값이 들어 있다. 다른 곳으로 옮기는 일(외장 디스크, 다른 서버)은 이 스크립트가 하지 않는다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh
local_env_load
root=$(pwd)
project=${ARTEX_PROJECT_NAME:-artex-local}

action=install
time=03:30
keep=14
with_opensearch=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --time)
      [ "$#" -ge 2 ] || { printf '%s\n' '--time 뒤에 시각을 HH:MM 으로 적어 주세요.' >&2; exit 2; }
      time=$2
      shift
      ;;
    --keep)
      [ "$#" -ge 2 ] || { printf '%s\n' '--keep 뒤에 남길 개수를 적어 주세요.' >&2; exit 2; }
      keep=$2
      shift
      ;;
    --with-opensearch) with_opensearch=true ;;
    --status) action=status ;;
    --remove) action=remove ;;
    *)
      printf '사용법: %s [--time HH:MM] [--keep 개수] [--with-opensearch] | --status | --remove\n' "$0" >&2
      exit 2
      ;;
  esac
  shift
done

case "$time" in
  [0-1][0-9]:[0-5][0-9] | 2[0-3]:[0-5][0-9]) ;;
  *)
    printf '시각은 HH:MM 으로 적어 주세요(00:00 ~ 23:59): %s\n' "$time" >&2
    exit 2
    ;;
esac
case "$keep" in
  '' | *[!0-9]* | 0)
    printf '남길 개수는 1 이상의 숫자여야 합니다: %s\n' "$keep" >&2
    exit 2
    ;;
esac
hour=${time%%:*}
minute=${time##*:}
hour=${hour#0}
minute=${minute#0}

# 예약 파일에 경로를 그대로 적는다. 따옴표나 줄바꿈이 든 경로는 안전하게 적을 수 없어 받지 않는다.
case "$root" in
  *"'"* | *'"'* | *'%'* | *'<'* | *'>'* | *'&'* | *'
'*)
    printf '이 폴더의 경로에 예약 파일에 적을 수 없는 글자가 있습니다: %s\n' "$root" >&2
    exit 1
    ;;
esac
case "$project" in
  *[!A-Za-z0-9._-]*)
    printf '프로젝트 이름에 쓸 수 없는 글자가 있습니다: %s\n' "$project" >&2
    exit 1
    ;;
esac

label=local.aegisloop.backup.$project
log=backups/backup.log
set -- --keep "$keep"
if [ "$with_opensearch" = true ]; then
  set -- "$@" --with-opensearch
fi

if [ "$(uname -s)" = Darwin ]; then
  plist=$HOME/Library/LaunchAgents/$label.plist
  domain=gui/$(id -u)
  case "$action" in
    status)
      if [ ! -f "$plist" ]; then
        printf '백업 예약이 걸려 있지 않습니다.\n'
        exit 0
      fi
      printf '백업 예약: 날마다 %02d:%02d (%s)\n' \
        "$(sed -n '/<key>Hour<\/key>/{n;s/[^0-9]//gp;}' "$plist")" \
        "$(sed -n '/<key>Minute<\/key>/{n;s/[^0-9]//gp;}' "$plist")" "$plist"
      printf '실행할 것: local-backup.sh%s\n' "$(sed -n -E 's/.*<string>(--[a-z-]+|[0-9]+)<\/string>.*/ \1/p' "$plist" | tr -d '\n')"
      if state=$(launchctl print "$domain/$label" 2>/dev/null); then
        last=$(printf '%s\n' "$state" | sed -n 's/^[[:space:]]*last exit code = //p' | head -n 1)
        case "$last" in
          0) printf '마지막 실행: 성공\n' ;;
          '' | *never*) printf '마지막 실행: 아직 실행된 적 없음\n' ;;
          *) printf '마지막 실행: 실패(종료 코드 %s). %s 를 확인하세요.\n' "$last" "$log" ;;
        esac
      else
        printf '예약 파일은 있지만 launchd 에 올라가 있지 않습니다. 이 스크립트를 다시 실행하세요.\n'
      fi
      [ -f "$log" ] && { printf '기록의 마지막 줄(%s):\n' "$log"; tail -n 3 "$log" | sed 's/^/  /'; }
      exit 0
      ;;
    remove)
      launchctl bootout "$domain/$label" >/dev/null 2>&1 || true
      rm -f "$plist"
      printf '백업 예약을 지웠습니다. 받아 둔 백업은 그대로입니다.\n'
      exit 0
      ;;
  esac
  docker_dir=$(dirname "$(command -v docker 2>/dev/null || printf /usr/local/bin/docker)")
  mkdir -p "$HOME/Library/LaunchAgents" backups
  chmod 700 backups
  {
    printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>'
    printf '%s\n' '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
    printf '%s\n' '<plist version="1.0"><dict>'
    printf '  <key>Label</key><string>%s</string>\n' "$label"
    printf '  <key>WorkingDirectory</key><string>%s</string>\n' "$root"
    printf '  <key>ProgramArguments</key><array>\n'
    printf '    <string>/bin/sh</string>\n    <string>%s/scripts/local-backup.sh</string>\n' "$root"
    for arg in "$@"; do
      printf '    <string>%s</string>\n' "$arg"
    done
    printf '  </array>\n'
    printf '  <key>EnvironmentVariables</key><dict>\n'
    # launchd 는 /usr/bin:/bin 만 준다. docker 와 그 도우미 프로그램이 있는 곳을 더한다.
    printf '    <key>PATH</key><string>%s:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>\n' "$docker_dir"
    printf '    <key>ARTEX_PROJECT_NAME</key><string>%s</string>\n' "$project"
    printf '  </dict>\n'
    printf '  <key>StartCalendarInterval</key><dict>\n'
    printf '    <key>Hour</key>\n    <integer>%s</integer>\n' "${hour:-0}"
    printf '    <key>Minute</key>\n    <integer>%s</integer>\n' "${minute:-0}"
    printf '  </dict>\n'
    printf '  <key>StandardOutPath</key><string>%s/%s</string>\n' "$root" "$log"
    printf '  <key>StandardErrorPath</key><string>%s/%s</string>\n' "$root" "$log"
    printf '%s\n' '</dict></plist>'
  } > "$plist"
  chmod 600 "$plist"
  launchctl bootout "$domain/$label" >/dev/null 2>&1 || true
  launchctl bootstrap "$domain" "$plist"
  printf '백업 예약을 걸었습니다: 날마다 %s, 최근 %s개만 남김%s.\n' "$time" "$keep" \
    "$([ "$with_opensearch" = true ] && printf ', OpenSearch 데이터 포함' || true)"
  printf '  예약 파일  %s\n  기록       %s/%s\n' "$plist" "$root" "$log"
  printf '  지금 한 번 돌려 보려면: launchctl kickstart %s/%s\n' "$domain" "$label"
  printf '  지우려면: %s --remove\n' "$0"
  exit 0
fi

# Linux: crontab. 이 설치의 줄에는 끝에 표시를 달아 두고, 그 줄만 바꾸거나 지운다.
command -v crontab >/dev/null 2>&1 || {
  printf 'crontab 명령이 없어 예약을 걸 수 없습니다. cron 을 설치하거나 다른 예약 도구에 local-backup.sh 를 등록하세요.\n' >&2
  exit 1
}
marker="# aegisloop-backup:$project"
current=$(crontab -l 2>/dev/null || true)
others=$(printf '%s\n' "$current" | grep -v -F "$marker" || true)
mine=$(printf '%s\n' "$current" | grep -F "$marker" || true)
case "$action" in
  status)
    if [ -z "$mine" ]; then
      printf '백업 예약이 걸려 있지 않습니다.\n'
    else
      printf '백업 예약(crontab):\n  %s\n' "$mine"
      [ -f "$log" ] && { printf '기록의 마지막 줄(%s):\n' "$log"; tail -n 3 "$log" | sed 's/^/  /'; }
    fi
    exit 0
    ;;
  remove)
    printf '%s\n' "$others" | sed '/^$/d' | crontab -
    printf '백업 예약을 지웠습니다. 받아 둔 백업은 그대로입니다.\n'
    exit 0
    ;;
esac
mkdir -p backups
chmod 700 backups
line="${minute:-0} ${hour:-0} * * * cd '$root' && ARTEX_PROJECT_NAME=$project ./scripts/local-backup.sh $* >>$log 2>&1 $marker"
{
  printf '%s\n' "$others" | sed '/^$/d'
  printf '%s\n' "$line"
} | crontab -
printf '백업 예약을 걸었습니다: 날마다 %s, 최근 %s개만 남김%s.\n' "$time" "$keep" \
  "$([ "$with_opensearch" = true ] && printf ', OpenSearch 데이터 포함' || true)"
printf '  기록  %s/%s\n  지우려면: %s --remove\n' "$root" "$log" "$0"
