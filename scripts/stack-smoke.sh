#!/bin/sh
# 스택을 처음부터 띄워 보고 주요 동작을 확인하는 통합 시험. CI(.github/workflows/stack.yml)가 돌리고,
# 스크립트를 고친 뒤 손으로도 돌릴 수 있다.
#
#   scripts/stack-smoke.sh all                 전부 차례로
#   scripts/stack-smoke.sh start target ...    단계를 골라서 (아래 순서를 지킨다)
#
# 단계: start → target → remote → opensearch → backup-restore → status → down
#
# 쓰던 설치를 건드리지 않도록, 기본 프로젝트(artex-local)로는 CI 밖에서 돌지 않는다. 손으로 돌릴 때는
# 깨끗한 사본에서 프로젝트 이름과 포트를 따로 준다. 예:
#   git worktree add /tmp/smoke && cd /tmp/smoke
#   export ARTEX_PROJECT_NAME=artex-smoke ARTEX_LOCAL_IMAGE=artex-smoke:dev \
#     ARTEX_REMOTE_IMAGE=artex-smoke-remote:dev ARTEX_LOCAL_PORT=18787 \
#     ARTEX_LOCAL_PROXY_PORT=18788 ARTEX_LOCAL_REMOTE_PORT=18789 ARTEX_PRACTICE_PORT=13000 \
#     ARTEX_PRACTICE_AUDIT_PORT=18791 ARTEX_PRACTICE_OS_PORT=19201 ARTEX_PRACTICE_DASHBOARDS_PORT=15602 \
#     ARTEX_REMOTE_PORT=18790 ARTEX_REMOTE_BIND=127.0.0.1
#   scripts/stack-smoke.sh all
# 이미지 이름도 따로 준다. 같은 이름을 쓰면 쓰던 설치의 이미지 태그가 시험에서 빌드한 것으로 바뀐다.
# down 단계는 그 프로젝트의 컨테이너와 볼륨을 지운다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

project=${ARTEX_PROJECT_NAME:-artex-local}
if [ "$project" = artex-local ] && [ "${CI:-}" != true ]; then
  printf '기본 프로젝트(artex-local)로는 돌리지 않습니다. 쓰던 설치가 지워질 수 있습니다. 파일 머리의 예처럼 이름과 포트를 따로 주세요.\n' >&2
  exit 2
fi
if [ "${CI:-}" != true ] && [ -e .env.local ] && [ ! -e .smoke ]; then
  printf '이 폴더에는 이미 설치가 있습니다(.env.local). 깨끗한 사본에서 돌리세요.\n' >&2
  exit 2
fi
: > .smoke

app_port=${ARTEX_LOCAL_PORT:-8787}
target_port=${ARTEX_PRACTICE_PORT:-3000}
audit_port=${ARTEX_PRACTICE_AUDIT_PORT:-8791}
os_port=${ARTEX_PRACTICE_OS_PORT:-9201}
dash_port=${ARTEX_PRACTICE_DASHBOARDS_PORT:-5602}
remote_port=${ARTEX_REMOTE_PORT:-8790}
secrets=.local-runtime/practice-opensearch
logs=evidence-local/juice-shop-defense/logs

compose() { docker compose --env-file .env.local -f docker-compose.local.yml --profile remote-access --profile opensearch "$@"; }
say() { printf '\n== %s\n' "$1"; }
pass() { printf '  ok    %s\n' "$1"; }
fail() {
  printf '  FAIL  %s\n' "$1" >&2
  # GitHub 의 실행 기록은 로그인해야 읽을 수 있다. 실패한 까닭을 누구나 볼 수 있는 주석으로도 남긴다.
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    printf '::error title=통합 시험::%s\n' "$1"
  fi
  exit 1
}
# quiet <설명> <명령...>: 출력은 감추고, 실패하면 마지막 줄들을 보여 준다.
quiet() {
  what=$1
  shift
  if ! "$@" >.smoke 2>&1; then
    tail -n 40 .smoke >&2
    fail "$what 실패: $(tail -n 6 .smoke | tr '\n' ' ' | cut -c1-700)"
  fi
}
expect() { # expect <설명> <기대값> <실제값>
  [ "$2" = "$3" ] && pass "$1 ($3)" || fail "$1: 기대 $2, 실제 $3"
}
http() { curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time "${2:-10}" "$1" || true; }
# OpenSearch 에 관리자 계정으로 묻는다. 비밀번호는 파일에서 읽어 프로세스 안에서만 쓴다.
os_query() {
  python3 -I - "$secrets" "$os_port" "$@" <<'PY'
import base64, json, ssl, sys, urllib.error, urllib.request
from pathlib import Path
sec, port, what = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
password = [l.split("=", 1)[1].strip() for l in (sec / "compose.env").read_text().splitlines()
            if l.startswith("PRACTICE_OS_ADMIN_PASSWORD=")][0]
ctx = ssl.create_default_context(cafile=str(sec / "tls" / "root-ca.pem"))
def call(path, user="admin", pw=password):
    req = urllib.request.Request(f"https://127.0.0.1:{port}{path}", headers={
        "Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as res:
            return res.status, json.load(res)
    except urllib.error.HTTPError as err:
        return err.code, {}
if what == "accounts":
    print(",".join(sorted(call("/_plugins/_security/api/internalusers")[1])))
elif what == "defaults":
    names = ("admin", "kibanaserver", "kibanaro", "logstash", "readall", "snapshotrestore", "anomalyadmin")
    print(",".join(sorted({str(call("/_plugins/_security/authinfo", n, n)[0]) for n in names})))
elif what == "count":
    print(call(f"/{sys.argv[4]}/_count")[1].get("count", "?"))
elif what == "health":
    print(call("/_cluster/health")[1].get("status", "?"))
elif what == "findings":
    print(call("/_plugins/_security_analytics/findings/_search?detectorType=artex_web&size=1")[1].get("total_findings", "?"))
elif what == "write-index":
    found = call("/_alias/practice-juice-shop")[1]
    print(",".join(name for name, info in found.items() if info["aliases"]["practice-juice-shop"].get("is_write_index")) or "없음")
elif what in ("rules", "quiet-rules"):
    # 대시보드가 쓰는 규칙 쿼리(SA 가 컴파일한 것)를 setup 의 코드로 그대로 받아 샘플 인덱스에 묻는다.
    import importlib.util
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("opensearch_setup", "scripts/opensearch-setup.py")
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    node = setup.Node("127.0.0.1", int(port), sec / "tls", "admin", password)
    rules = setup.detection_queries(node)
    if what == "rules":
        print(len(rules))
    else:
        quiet = [title for title, _, query in rules if node.call(
            "POST", "/practice-sample-*/_count", {"query": {"query_string": {"query": query}}})[1]["count"] == 0]
        print(", ".join(quiet) or "없음")
PY
}

phase_start() {
  say '스택 시작'
  ./scripts/local-start.sh
  case "$(curl --noproxy '*' -s --max-time 10 "http://127.0.0.1:$app_port/api/health")" in
    *'"ok":true'*) pass '앱 상태 응답' ;;
    *) fail '앱이 정상 상태를 알리지 않습니다' ;;
  esac
  expect '처음 설정 화면' 200 "$(http "http://127.0.0.1:$app_port/setup/")"
}

phase_target() {
  say '시험 대상과 감사 프록시'
  expect '호스트 → 시험 대상' 200 "$(http "http://127.0.0.1:$target_port/rest/admin/application-version")"
  expect '호스트 → 감사 프록시' 200 "$(http "http://127.0.0.1:$audit_port/ftp/legal.md")"
  expect '앱 → 시험 대상' 200 "$(compose exec -T artex curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 10 http://juice-shop:3000/rest/admin/application-version)"
  # 응답 길이를 틀리게 알리는 /ftp 목록: 기다리지 않고 바로 끝나야 하고, 그 사유가 기록에 남아야 한다.
  started=$(date +%s)
  curl --noproxy '*' -s -o /dev/null --max-time 20 "http://127.0.0.1:$audit_port/ftp" || true
  [ $(($(date +%s) - started)) -le 3 ] && pass '/ftp 목록이 바로 끝남' || fail '/ftp 목록이 3초 넘게 걸렸습니다'
  sleep 1
  grep -q '"path":"/ftp/legal.md".*"action":"allowed"' "$logs/audit.jsonl" && pass '요청이 감사 기록에 남음' ||
    fail '감사 기록에 방금 보낸 요청이 없습니다'
  grep -q '"transport_error":"upstream_short_body"' "$logs/audit.jsonl" && pass '잘린 응답의 사유가 기록됨' ||
    fail '잘린 응답의 사유(upstream_short_body)가 기록되지 않았습니다'
  # 시험 대상은 일부러 취약하게 만든 앱이다. 뚫려도 DB 와 앱에 닿지 못해야 한다.
  target=$(compose ps -q test-juice-shop)
  for peer in postgres:5432 artex:8787; do
    reach=$(docker exec -e "PEER=$peer" "$target" /nodejs/bin/node -e '
      const [host, port] = process.env.PEER.split(":");
      const s = require("net").connect({ host, port: Number(port) });
      const done = (r) => { console.log(r); process.exit(0); };
      s.setTimeout(3000, () => done("blocked"));
      s.on("connect", () => done("open"));
      s.on("error", () => done("blocked"));' 2>/dev/null || printf 'probe-failed')
    expect "시험 대상 → $peer" blocked "$reach"
  done
}

phase_remote() {
  say '원격 접속 포워더'
  ARTEX_REMOTE_BIND=${ARTEX_REMOTE_BIND:-127.0.0.1} ./scripts/remote-access-start.sh >/dev/null
  # 허용 목록이 비어 있으므로 화면을 내주지 않아야 한다.
  code=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 10 \
    --cacert .local-runtime/remote-access-tls/cert.pem "https://127.0.0.1:$remote_port/" || true)
  expect '목록에 없는 주소는 거부' 403 "$code"
}

phase_opensearch() {
  say 'OpenSearch'
  ./scripts/opensearch-start.sh >/dev/null
  expect '계정은 네 개뿐' admin,artex_reader,kibanaserver,practice_writer "$(os_query accounts)"
  expect '기본 비밀번호 로그인은 모두 거부' 401 "$(os_query defaults)"
  expect '클러스터 상태' green "$(os_query health)"
  expect 'Dashboards' 401 "$(http "http://127.0.0.1:$dash_port/api/status")"
  # 기대값은 샘플을 만드는 코드에서 받는다. 숫자를 박아 두면 샘플을 고칠 때마다 어긋난다.
  expect '샘플 로그' "$(python3 -I scripts/opensearch-setup.py --sample-count)" "$(os_query count 'practice-sample-*')"
  # 규칙 파일이 모두 Security Analytics 에 올라갔고, 대시보드가 쓰는 규칙 쿼리가 샘플에서 한 건 이상 걸리는지.
  # 규칙 자체는 lab/practice-opensearch/tests 가 검사하고, 여기서는 SA 의 해석까지 확인한다.
  expect '탐지 규칙 등록' "$(find lab/practice-opensearch/siem-rules -maxdepth 1 -name '*.yml' ! -name '.*' | wc -l | tr -d ' ')" "$(os_query rules)"
  expect '샘플에서 안 걸리는 규칙' 없음 "$(os_query quiet-rules)"
  # 탐지기는 별칭의 쓰기 인덱스만 따라간다. 쓰기 인덱스가 없으면 새 요청을 하나도 검사하지 않는다.
  case "$(os_query write-index)" in
    practice-juice-shop-20??.??.??-0?????) pass "요청 로그 별칭에 쓰기 인덱스가 있음" ;;
    *) fail "요청 로그 별칭 practice-juice-shop 에 쓰기 인덱스가 없습니다($(os_query write-index))" ;;
  esac
  # 프록시를 지난 요청이 로그 수집기를 거쳐 OpenSearch 에 쌓이고, 탐지기가 그 요청을 탐지하는지.
  before=$(os_query count 'practice-juice-shop-*')
  findings=$(os_query findings)
  http "http://127.0.0.1:$audit_port/ftp/legal.md" >/dev/null
  tries=0
  until [ "$(os_query count 'practice-juice-shop-*')" -gt "$before" ]; do
    tries=$((tries + 1))
    [ "$tries" -le 30 ] || fail '보낸 요청이 60초 안에 OpenSearch 에 쌓이지 않았습니다'
    sleep 2
  done
  pass '요청이 OpenSearch 에 쌓임'
  # 탐지기는 1분마다 돈다. /ftp 요청은 규칙 "FTP directory access" 에 걸린다.
  tries=0
  until [ "$(os_query findings)" -gt "$findings" ]; do
    tries=$((tries + 1))
    [ "$tries" -le 36 ] || fail '보낸 /ftp 요청이 3분 안에 탐지 결과가 되지 않았습니다'
    sleep 5
  done
  pass '요청이 탐지 결과가 됨'
}

# 데이터를 다시 읽어 들이는 동안 클러스터는 green 이 아니다. green 이 될 때까지 기다린다.
wait_green() {
  tries=0
  until [ "$(os_query health 2>/dev/null)" = green ]; do
    tries=$((tries + 1))
    [ "$tries" -le 60 ] || fail "$1: 2분 안에 클러스터가 green 이 되지 않았습니다(지금: $(os_query health 2>/dev/null || true))"
    sleep 2
  done
}

phase_backup_restore() {
  say '백업과 복원'
  samples=$(os_query count 'practice-sample-*')
  live=$(os_query count 'practice-juice-shop-*')
  quiet '백업' ./scripts/local-backup.sh --with-opensearch
  backup=$(ls -d backups/aegisloop-* | tail -n 1)
  [ -s "$backup/manifest.txt" ] && pass "백업을 만듦 ($backup)" || fail '백업에 manifest.txt 가 없습니다'
  # 백업 뒤에 생긴 로그는 복원하면 사라져야 한다.
  http "http://127.0.0.1:$audit_port/ftp/legal.md" >/dev/null
  sleep 8
  quiet '복원' ./scripts/local-restore.sh "$backup" --yes
  case "$(curl --noproxy '*' -s --max-time 10 "http://127.0.0.1:$app_port/api/health")" in
    *'"ok":true'*) pass '복원 뒤 앱 상태 응답' ;;
    *) fail '복원 뒤 앱이 정상 상태를 알리지 않습니다' ;;
  esac
  # 컨테이너(uid 1000)가 읽는 파일은 복원 뒤에도 누구나 읽을 수 있어야 한다. Linux 에서는 이게 어긋나면
  # OpenSearch 가 뜨지 못하지만 macOS 에서는 드러나지 않으므로 권한을 직접 본다.
  for file in "$secrets/tls/root-ca.pem" "$secrets/tls/node.pem" "$secrets/tls/node-key.pem" "$secrets/internal_users.yml"; do
    mode=$(ls -l "$file" | cut -c1-10)
    case "$mode" in
      -??????r??) ;;
      *) fail "복원 뒤 $file 을 컨테이너가 읽을 수 없습니다(권한 $mode)" ;;
    esac
  done
  pass '복원 뒤 인증서 파일을 컨테이너가 읽을 수 있음'
  wait_green '복원 뒤'
  expect '복원 뒤 샘플 로그' "$samples" "$(os_query count 'practice-sample-*')"
  expect '복원 뒤 실제 로그' "$live" "$(os_query count 'practice-juice-shop-*')"
  expect '복원 뒤 클러스터 상태' green "$(os_query health)"
}

phase_status() {
  say '상태 점검'
  ./scripts/local-status.sh || fail '상태 점검이 문제를 알렸습니다'
  pass '상태 점검에 문제 없음'
}

phase_down() {
  say '정리'
  env_args="--env-file .env.local"
  [ -s "$secrets/compose.env" ] && env_args="$env_args --env-file $secrets/compose.env"
  # shellcheck disable=SC2086 # 옵션 여러 개를 낱말로 나눠 넘긴다.
  PRACTICE_UID=$(id -u) PRACTICE_GID=$(id -g) docker compose $env_args -f docker-compose.local.yml \
    --profile remote-access --profile opensearch down -v >/dev/null 2>&1 || true
  pass "프로젝트 $project 의 컨테이너와 볼륨을 지움"
}

[ "$#" -gt 0 ] || set -- all
for phase in "$@"; do
  case "$phase" in
    all)
      phase_start
      phase_target
      phase_remote
      phase_opensearch
      phase_backup_restore
      phase_status
      phase_down
      ;;
    start) phase_start ;;
    target) phase_target ;;
    remote) phase_remote ;;
    opensearch) phase_opensearch ;;
    backup-restore) phase_backup_restore ;;
    status) phase_status ;;
    down) phase_down ;;
    *)
      printf '모르는 단계: %s\n' "$phase" >&2
      exit 2
      ;;
  esac
done
printf '\n통합 시험을 마쳤습니다.\n'
