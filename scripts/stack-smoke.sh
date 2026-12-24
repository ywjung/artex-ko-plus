#!/bin/sh
# 스택을 처음부터 띄워 보고 주요 동작을 확인하는 통합 시험. CI(.github/workflows/stack.yml)가 돌리고,
# 스크립트를 고친 뒤 손으로도 돌릴 수 있다.
#
#   scripts/stack-smoke.sh all                 전부 차례로
#   scripts/stack-smoke.sh start target ...    단계를 골라서 (아래 순서를 지킨다)
#
# 단계: start → target → remote → opensearch → notify → siem → block → backup-restore → status → down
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
elif what == "write-index":
    found = call("/_alias/practice-juice-shop")[1]
    print(",".join(name for name, info in found.items() if info["aliases"]["practice-juice-shop"].get("is_write_index")) or "없음")
elif what in ("rules", "quiet-rules", "detectors"):
    # 대시보드가 쓰는 규칙 쿼리(SA 가 컴파일한 것)를 setup 의 코드로 그대로 받아 샘플 인덱스에 묻는다.
    import importlib.util
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("opensearch_setup", "scripts/opensearch-setup.py")
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    node = setup.Node("127.0.0.1", int(port), sec / "tls", "admin", password)
    rules = setup.detection_queries(node)
    if what == "detectors":  # 규칙이 많으면 setup 이 탐지기를 나눈다
        print(len(setup.practice_detectors(node)[0]))
    elif what == "rules":
        print(len(rules))
    else:
        quiet = [title for title, _, query in rules if node.call(
            "POST", "/practice-sample-*/_count", {"query": {"query_string": {"query": query}}})[1]["count"] == 0]
        print(", ".join(quiet) or "없음")
PY
}

# 앱 API 를 부른다. 토큰은 이 설치의 서명 키(.local-runtime/jwt.key)로 5분짜리를 만들어 프로세스 안에서만 쓴다
# (lab/purple/control.py 와 같은 방식). 비밀번호 파일도 프로세스 안에서만 읽는다.
app_api() {
  python3 -I - "$app_port" "$secrets" "$@" <<'PY'
import base64, hashlib, hmac, json, ssl, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta
from pathlib import Path
port, sec, what = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
key = Path(".local-runtime/jwt.key").read_bytes().strip()
enc = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
now = int(time.time())
msg = enc(b'{"alg":"HS256","typ":"JWT"}') + "." + enc(json.dumps({"sub": "ARTEX", "iat": now, "exp": now + 300}).encode())
token = msg + "." + enc(hmac.new(key, msg.encode(), hashlib.sha256).digest())
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def call(method, path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=60) as res:
            raw = res.read()
            return res.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        return err.code, {"error": err.read().decode(errors="replace")[:300]}
def practice_source():
    # notify 단계가 연결한 실습 OpenSearch.
    status, out = call("GET", "/api/purple/sources")
    source = next((s["id"] for s in out.get("sources", []) if s.get("name") == "실습 OpenSearch"), None)
    if source is None:
        sys.exit(f"실습 OpenSearch 연결이 없습니다(notify 단계) {status}")
    return source
if what == "source":
    # 실습 OpenSearch 를 조회 전용 계정으로 연결한다. connection.txt 가 알려 주는 값과 같다.
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((sec / "tls" / "node.pem").read_text())).hexdigest()
    status, out = call("POST", "/api/purple/sources", {
        "name": "실습 OpenSearch", "enabled": True,
        "username": "artex_reader", "password": (sec / "reader.password").read_text().strip(),
        "config": {"type": "opensearch", "base_url": "https://practice-opensearch:9200", "tls_fingerprint": pin,
                   "timestamp_field": "@timestamp", "sourcetype_field": "event.dataset",
                   "correlation_field": "artex_verification_id", "action_field": "action",
                   "streams": [{"index": "practice-juice-shop-*", "kind": "audit", "sourcetype": "juice_shop.audit"},
                               {"index": "practice-juice-shop-*", "kind": "alert", "findings": "artex_web"}]}})
    if status not in (200, 201) or not out.get("id"):
        sys.exit(f"연결 등록 실패 {status}: {out}")
    status, test = call("POST", f"/api/purple/sources/{out['id']}/test", {})
    if status != 200 or test.get("ok") is not True:
        sys.exit(f"연결 확인 실패 {status}: {test}")
    print(out["id"])
elif what == "channel":
    status, out = call("POST", "/api/notify/channels", {"name": "통합 시험 수신기", "kind": "webhook", "enabled": True,
        "config": {"url": sys.argv[4]}, "filter": {"on_siem_detection": True, "on_siem_incident": True}})
    if status != 200 or not out.get("id"):
        sys.exit(f"알림 채널 등록 실패 {status}: {out}")
    print(out["id"])
elif what == "delete-channel":
    print(call("DELETE", f"/api/notify/channels/{sys.argv[4]}")[0])
elif what == "block":
    # 한 주소를 1시간 막도록 승인한다. 앱은 프록시가 적용했다고 알릴 때까지 몇 초 기다려 답한다.
    status, out = call("POST", "/api/purple/practice-blocks", {"ip": sys.argv[4], "hours": 1, "reason": "통합 시험"})
    block = out.get("block") or {}
    if status != 201 or not block.get("id"):
        sys.exit(f"차단 승인 실패 {status}: {out}")
    if not block.get("applied"):
        sys.exit(f"감사 프록시가 차단을 적용했다고 알리지 않았습니다: {out.get('proxy')}")
    print(block["id"])
elif what == "block-effect":
    # notify 단계가 연결한 실습 OpenSearch 로그로, 차단이 적용된 뒤 그 주소의 요청이 막혔는지 본다.
    status, out = call("GET", f"/api/purple/practice-blocks?source={practice_source()}")
    block = next((b for b in out.get("blocks", []) if b.get("id") == int(sys.argv[4])), None)
    if status != 200 or block is None:
        sys.exit(f"차단 목록 읽기 실패 {status}: {out}")
    if block.get("effect_error"):
        sys.exit(block["effect_error"])
    effect = block.get("effect") or {}
    print(effect.get("blocked", 0), effect.get("passed", 0))
elif what == "agent-command":
    # 사용자 정의 도구의 테스트 실행. 에이전트가 시킨 명령과 같은 길로 실행된다.
    print(call("POST", "/api/tools/custom/test", {"kind": "command", "exec": {"command": sys.argv[4]}})[1].get("output", "").strip())
elif what == "unblock":
    print(call("DELETE", f"/api/purple/practice-blocks/{sys.argv[4]}")[0])
elif what == "siem":
    # SIEM 화면이 부르는 조회와 분류를 실제 OpenSearch 로 확인한다. 통과한 것마다 한 줄씩 알리고, 어긋나면 그 까닭으로 끝낸다.
    want_rules, base = int(sys.argv[4]), f"/api/purple/sources/{practice_source()}"
    def get(path, **query):
        query = {k: v for k, v in query.items() if v is not None}
        status, out = call("GET", f"{base}{path}?{urllib.parse.urlencode(query)}")
        if status != 200:
            sys.exit(f"{path} {query} 응답 {status}: {out}")
        if out.get("warnings"):
            sys.exit(f"{path} {query} 경고: {out['warnings']}")
        return out
    def need(ok, message):
        if not ok:
            sys.exit(message)
    after = lambda at: (datetime.fromisoformat(at.replace("Z", "+00:00")) + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")

    for period in ("1h", "24h", "7d", "30d"):
        view = get("/overview", range=period, tz=540)
        found = view.get("detections") or {}
        need(view["logs"]["total"] > 0 and len(found.get("rules", [])) == want_rules and view["ingest"],
             f"개요({period}): 요청 {view['logs']['total']}건, 걸린 규칙 {len(found.get('rules', []))}개(기대 {want_rules}개), 수집 스트림 {len(view['ingest'])}개")
        need(sum(b["total"] for b in found["timeline"]) == found["total"], f"개요({period}): 추이의 합이 탐지 {found['total']}건과 다릅니다")
        # 조회 전용 계정은 규칙을 읽을 권한이 없다. 준비 스크립트가 남긴 규칙 파일로 지난 로그를 다시 검사해야 한다.
        retro = found.get("retro") or {}
        need(retro.get("rules") == want_rules and not retro.get("note") and found["coverage"]["read"],
             f"개요({period}): 지난 로그를 다시 검사한 규칙 {retro.get('rules')}개(기대 {want_rules}개), {retro.get('note') or found['coverage'].get('note')}")
        if period == "24h":
            day = found
    print(f"개요 1시간·24시간·7일·30일: 걸린 규칙 {want_rules}개, 모두로 지난 로그를 다시 검사, 경고 없음")
    risky = [a["source_ip"] for a in day["attackers"] if a["risk"]["score"] >= 60]
    incident = next((i for i in day["incidents"] if i.get("chain")), None)
    need(incident and incident["source_ip"] in risky and incident["state"] == "new",
         f"공격 연쇄가 있는 새 사건이나 위험 높음 출발지가 없습니다: 사건 {len(day['incidents'])}건, 위험 높음 {risky}")
    print(f"사건: {incident['source_ip']} 의 공격 연쇄(탐지 {incident['count']}건, 위험도 {incident['risk']['score']})")
    about = day.get("about") or {}
    silent = [r["rule"] for r in incident["rules"] if not (about.get(r["rule"], {}).get("description") and about[r["rule"]].get("false_positives"))]
    need(not silent, f"작성자의 설명과 오탐 예가 오지 않은 규칙: {silent}")
    print(f"대응 안내: 사건의 규칙 {len(incident['rules'])}개마다 작성자의 설명과 오탐 예가 옴")

    window = {"range": "24h", "source_ip": incident["source_ip"], "from": incident["start"], "to": after(incident["end"])}
    trace = get("/trace", **window)
    need(trace["total"] >= len(incident["rules"]) and trace["events"] and {e["source_ip"] for e in trace["events"]} == {incident["source_ip"]},
         f"사건 추적: 요청 {trace['total']}건, 목록 {len(trace['events'])}건")
    if trace.get("next"):
        more = get("/trace/events", **{**window, "before": trace["next"]})
        need(more["events"], "사건 추적의 다음 쪽이 비었습니다")
    export = get("/trace/export", format="json", **window)
    need(export["exported"] == trace["total"] == len(export["events"]), f"추적 내보내기 {export['exported']}건, 추적 {trace['total']}건")
    for rule in incident["rules"]:
        one = get("/trace", rule=rule["rule"], **window)
        need(one["total"] > 0, f"규칙 추적이 비었습니다: {rule['rule']}")
    print(f"추적: 사건의 요청 {trace['total']}건, 규칙 {len(incident['rules'])}개마다 걸린 요청, 내보내기 {export['exported']}건")

    # 사건을 오탐으로 종료하면 사건과 그 묶음이 닫히고, 규칙마다 규칙 검사에 넣을 예시가 나와야 한다. 그전에 조사 중으로
    # 바꾼 것도 처리 기록에 남아야 한다.
    for state, verdict in (("in_progress", ""), ("closed", "false_positive")):
        status, out = call("PUT", f"{base}/incidents", {"source_ip": incident["source_ip"], "start": incident["start"], "end": incident["end"],
            "rules": [{"rule": r["rule"], "last": r["last"]} for r in incident["rules"]],
            "status": state, "verdict": verdict, "note": "통합 시험"})
        need(status == 200, f"사건 분류 저장 실패 {status}: {out}")
    found = get("/overview", range="24h", tz=540)["detections"]
    closed = next((i for i in found["incidents"] if i["source_ip"] == incident["source_ip"] and i["start"] == incident["start"]), {})
    groups = {g["rule"]: g["state"] for g in found["groups"] if g["source_ip"] == incident["source_ip"]}
    need(closed.get("state") == "closed" and closed["review"]["verdict"] == "false_positive" and set(groups.values()) == {"closed"},
         f"종료한 사건의 상태 {closed.get('state')}, 탐지 분류 {groups}")
    print(f"사건 분류: 종료하면 사건과 묶음 {len(groups)}개가 닫힘")
    history, handling = [h["status"] for h in closed.get("history", [])], closed.get("handling", {})
    need(history == ["in_progress", "closed"] and handling.get("detected") == incident["start"]
         and handling.get("started") == closed["history"][0]["at"] and handling.get("closed") == closed["history"][1]["at"],
         f"처리 기록 {history}, 대응 시간 {handling}")
    print("처리 기록: 조사 중과 종료가 차례로 남고, 처리 시작과 종료 시각이 맞음")
    for rule in incident["rules"]:
        examples = get("/rule-examples", rule=rule["rule"], range="24h")
        need(examples["examples"] and examples["requests"] > 0, f"오탐 예시가 없습니다: {rule['rule']}")
    print(f"오탐 예시: 규칙 {len(incident['rules'])}개마다 있음")

    for kind, mark in (("md", "# "), ("html", "<!doctype html>")):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{base}/report?format={kind}&range=24h&tz=540",
            headers={"Authorization": "Bearer " + token})
        with opener.open(req, timeout=100) as res:
            text = res.read().decode()
        missing = [r["rule"] for r in incident["rules"] if r["rule"] not in text]
        need(text.lower().startswith(mark) and "실습 OpenSearch" in text and incident["source_ip"] in text
             and "첫 탐지 → 종료" in text and not missing,
             f"보고서({kind})에 없는 것: 규칙 {missing}, 앞부분 {text[:80]!r}")
    print("기간 보고서: Markdown 과 인쇄용 HTML")

    # 자동 보고서를 켜면 지난주와 지난달의 보고서가 바로 만들어져 남아야 한다. 새 스택이라 그 기간의 로그는 없다.
    def schedule(on):
        status, out = call("PUT", f"{base}/reports/schedule", {"weekly": on, "monthly": on, "tz": 540})
        need(status == 200, f"자동 보고서 설정 실패 {status}: {out}")
    need(get("/reports")["reports"] == [], "켜지 않은 자동 보고서가 있습니다")
    schedule(True)
    until = time.monotonic() + 120
    while len(kept := get("/reports")["reports"]) < 2:
        need(time.monotonic() < until, f"자동 보고서가 2분 안에 만들어지지 않음: {get('/reports')}")
        time.sleep(2)
    need([r["kind"] for r in kept] == ["weekly", "monthly"], f"자동 보고서 {kept}")
    for report, title in zip(kept, ("# SIEM 주간 보고서", "# SIEM 월간 보고서")):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{base}/reports/{report['id']}?format=md", headers={"Authorization": "Bearer " + token})
        with opener.open(req, timeout=30) as res:
            text = res.read().decode()
        need(text.startswith(title + "\n") and "실습 OpenSearch" in text, f"자동 보고서의 앞부분 {text[:80]!r}")
        status, out = call("DELETE", f"{base}/reports/{report['id']}")
        need(status == 204, f"자동 보고서 삭제 {status}: {out}")
    schedule(False)
    print("자동 보고서: 켜면 지난주와 지난달 보고서가 만들어져 남음")

    # 한 출발지가 여러 계정에 틀린 비밀번호를 넣다가 하나로 들어가면, 프록시가 남긴 계정으로 그 공격과 성공한 계정이
    # 보여야 한다. Juice Shop 에 처음부터 있는 연습용 관리자 계정을 쓴다.
    known = "admin@juice-sh.op"
    def login(email, password):
        req = urllib.request.Request(f"http://127.0.0.1:{sys.argv[5]}/rest/user/login", method="POST",
            data=json.dumps({"email": email, "password": password}).encode(), headers={"Content-Type": "application/json"})
        try:
            with opener.open(req, timeout=30) as res:
                return res.status
        except urllib.error.HTTPError as err:
            return err.code
    codes = [login(email, "smoke-wrong") for email in [f"smoke{n}@example.com" for n in range(11)] + [known]] + [login(known, "admin123")]
    need(codes == [401] * 12 + [200], f"로그인 응답 {codes}")
    until = time.monotonic() + 90
    while (one := get("/trace", range="1h", user=known))["total"] < 2:
        need(time.monotonic() < until, f"로그인 두 건이 90초 안에 계정으로 추적되지 않음: {one['total']}건")
        time.sleep(3)
    need({t["key"] for t in one["status"]} == {"200", "401"} and [t["key"] for t in one["users"]] == [known], f"계정 추적 {one['status']} {one['users']}")
    spray = next((a for a in get("/overview", range="1h", tz=540)["logs"]["anomalies"] if a["kind"] == "password_spray"), {})
    need(spray.get("accounts", 0) >= 12 and spray["severity"] == "high" and [t["key"] for t in spray.get("succeeded_by", [])] == [known],
         f"한 출발지가 여러 계정 이상 징후 {spray}")
    print(f"로그인 공격: {spray['subject']} 가 계정 {spray['accounts']}개에 실패하고 {known} 로 들어간 것을 찾고, 그 계정으로 추적")
    # 실패는 탐지 결과(탐지기가 1분마다, 또는 지난 로그 다시 검사)로 사건이 되고, 성공은 로그에서 찾아 그 사건에 붙는다.
    until = time.monotonic() + 240
    while True:
        taken = [i for i in get("/overview", range="1h", tz=540)["detections"]["incidents"]
                 if any(s["account"] == known and s.get("accounts", 0) >= 10 for s in i.get("sign_ins", []))]
        if taken:
            break
        need(time.monotonic() < until, "비밀번호를 대입한 뒤 로그인한 것이 240초 안에 사건에 붙지 않음")
        time.sleep(10)
    need(taken[0]["source_ip"] == spray["subject"] and taken[0]["stage"] == "success" and taken[0]["risk"]["level"] == "high"
         and taken[0]["state"] != "closed", f"로그인에 성공한 사건 {taken[0]}")
    watch = get("/overview", range="1h", tz=540)["detections"].get("watch") or {}
    need(watch.get("detectors") == int(sys.argv[6]) and watch.get("since"), f"켜진 탐지기를 읽지 못함(기대 {sys.argv[6]}개) {watch}")
    need(not watch.get("missed"), f"탐지기가 켜져 있는데도 놓친 요청 {watch}")
    print(f"로그인에 성공한 사건: {taken[0]['source_ip']} 의 사건이 성공 단계, 위험도 {taken[0]['risk']['score']}, 상태 {taken[0]['state']}")
PY
}

# 시험용 Webhook 수신기가 받은 본문(한 줄에 하나)을 읽어, 탐지 결과·위험 출발지·공격 연쇄 알림의 수와 잘못된 항목을 알린다.
# 항목마다 detail_path 가 그 연결의 상세 추적을 열어야 한다. siem_detection 은 규칙이나 출발지로, siem_incident 는
# 출발지와 사건의 시작 시각으로 연다.
notify_report() {
  python3 -I -c '
import json, sys
from urllib.parse import parse_qs, urlsplit
source, rules, risks, chains, bad = sys.argv[1], set(), set(), [], []
for line in sys.stdin:
    try:
        body = json.loads(line)
    except ValueError:
        bad.append("JSON 이 아닌 본문")
        continue
    for item in body.get("items", []):
        if item.get("kind") not in ("siem_detection", "siem_incident"):
            bad.append(f"종류 {item.get("kind")!r}")
            continue
        link = urlsplit(item.get("detail_path") or "")
        query = parse_qs(link.query)
        if link.path != "/defensive/siem/" or query.get("source") != [source] or query.get("trace") != ["1"]:
            bad.append(f"링크 {item.get("detail_path")!r}")
        elif item["kind"] == "siem_incident":
            if query.get("source_ip") and query.get("from") and item.get("name", "").startswith("공격 연쇄"):
                chains.append((query["source_ip"][0], item["name"] + " (" + item.get("summary", "") + ")"))
            else:
                bad.append(f"사건 알림 {item.get("name")!r} {item.get("detail_path")!r}")
        elif query.get("rule"):
            rules.add(query["rule"][0])  # 규칙마다 오는 탐지 결과 알림
        elif query.get("source_ip"):
            risks.add(query["source_ip"][0])  # 위험 출발지 알림
        else:
            bad.append(f"링크 {item.get("detail_path")!r}")
addresses = [ip for ip, _ in chains]
if len(set(addresses)) < len(addresses):  # 한 출발지의 사건은 하나뿐이라, 두 번 오면 안 된다
    bad.append("공격 연쇄 알림이 두 번 옴: " + " / ".join(text for _, text in chains))
print(len(rules), len(risks), len(chains), "; ".join(sorted(set(bad))) or "-")
' "$1"
}

phase_start() {
  say '스택 시작'
  ./scripts/local-start.sh
  case "$(curl --noproxy '*' -s --max-time 10 "http://127.0.0.1:$app_port/api/health")" in
    *'"ok":true'*) pass '앱 상태 응답' ;;
    *) fail '앱이 정상 상태를 알리지 않습니다' ;;
  esac
  expect '처음 설정 화면' 200 "$(http "http://127.0.0.1:$app_port/setup/")"
  # 시험 대상의 내용에 속은 에이전트가 어떤 명령을 돌려도 앱의 비밀값과 앱 자신에는 닿지 못해야 한다.
  expect '에이전트 명령의 사용자' agent "$(app_api agent-command 'id -un')"
  expect '에이전트 명령 → 로그인 서명 키' blocked "$(app_api agent-command 'cat /app/private/jwt.key >/dev/null 2>&1 && echo open || echo blocked')"
  expect '에이전트 명령 → 앱의 환경 변수' blocked "$(app_api agent-command 'for p in /proc/[0-9]*; do grep -qs ARTEX_PG_DSN= $p/environ && echo open && exit; done; echo blocked')"
  expect '에이전트 명령 → 앱 실행 파일' blocked "$(app_api agent-command '[ -w /app/artex ] || [ -w /app ] && echo open || echo blocked')"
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

# 클러스터가 green 이 될 때까지 기다린다. 복원 뒤 데이터를 다시 읽는 동안뿐 아니라, 플러그인이 제 인덱스를 만드는
# 순간(예: 경보 플러그인의 .opensearch-alerting-config-lock)에도 잠깐 yellow 라서 한 번만 물으면 어긋날 수 있다.
wait_green() {
  tries=0
  until [ "$(os_query health 2>/dev/null)" = green ]; do
    tries=$((tries + 1))
    [ "$tries" -le 60 ] || fail "$1: 2분 안에 green 이 되지 않았습니다(지금: $(os_query health 2>/dev/null || true))"
    sleep 2
  done
  pass "$1 (green)"
}

phase_opensearch() {
  say 'OpenSearch'
  ./scripts/opensearch-start.sh >/dev/null
  expect '계정은 네 개뿐' admin,artex_reader,kibanaserver,practice_writer "$(os_query accounts)"
  expect '기본 비밀번호 로그인은 모두 거부' 401 "$(os_query defaults)"
  wait_green '클러스터 상태'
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
  # 프록시를 지난 요청이 로그 수집기를 거쳐 OpenSearch 에 쌓이는지.
  before=$(os_query count 'practice-juice-shop-*')
  http "http://127.0.0.1:$audit_port/ftp/legal.md" >/dev/null
  tries=0
  until [ "$(os_query count 'practice-juice-shop-*')" -gt "$before" ]; do
    tries=$((tries + 1))
    [ "$tries" -le 30 ] || fail '보낸 요청이 60초 안에 OpenSearch 에 쌓이지 않았습니다'
    sleep 2
  done
  pass '요청이 OpenSearch 에 쌓임'
  # 규칙마다 걸려야 할 요청(rule-events/<규칙>.json 의 live)을 프록시로 보내, 요청마다 그 요청의 로그에 그 규칙의
  # 탐지 결과가 남는지 본다(탐지기는 1분마다 돈다). 보내기 전에 수집 파이프라인의 정규화(query_norm 등)가 규칙
  # 검사와 같은지도 본다. pySigma 로 판정하는 규칙 검사는 SA 가 규칙을 다르게 해석해 실제로는 걸리지 않는
  # 경우(예: 공백이 든 패턴)를 잡지 못한다.
  quiet '규칙마다 실제 탐지' python3 -I lab/practice-opensearch/tests/live_rules.py \
    --audit-port "$audit_port" --os-port "$os_port" --secrets "$secrets" --timeout 240
  pass "요청마다 그 규칙의 탐지 결과가 됨 (규칙 $(os_query rules)개, 정규화 사본 포함)"
}

# SIEM 탐지 결과 알림이 실제로 오는지. 앱에 실습 OpenSearch 를 연결하고, 스택 네트워크에 Webhook 수신기를 띄워
# 탐지 결과와 사건만 받는 채널로 둔 뒤, 앱을 다시 시작해 감시가 30초 뒤에 바로 돌게 한다. opensearch 단계가 규칙마다
# 탐지 결과를 남겼으므로 규칙마다 알림이 하나씩 와야 한다. 그 요청을 모두 한 출발지(스택 네트워크 게이트웨이)가
# 보냈으므로 그 출발지의 위험도는 60점을 넘고, 위험 출발지 알림도 하나 와야 한다. 요청 사이가 짧아 모두 사건 하나이고
# 정찰·공격 시도·성공 응답이 이어지므로 공격 연쇄 알림도 하나 와야 한다. 수신기는 앱 이미지의 node 로 띄워 받을
# 이미지가 없다.
phase_notify() {
  say 'SIEM 탐지 알림'
  source_id=$(app_api source) || fail "앱에 실습 OpenSearch 를 연결하지 못했습니다: $source_id"
  pass "앱에 실습 OpenSearch 연결 (연결 $source_id)"
  app=$(compose ps -q artex)
  network=$(docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' "$app" | tr ' ' '\n' | grep '_default$' | head -n 1)
  image=$(docker inspect --format '{{.Config.Image}}' "$app")
  probe="$project-notify-probe"
  docker rm -f "$probe" >/dev/null 2>&1 || true
  docker run -d --rm --name "$probe" --network "$network" --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --user 65534:65534 --entrypoint node "$image" -e '
      require("http").createServer((req, res) => {
        let body = "";
        req.on("data", (chunk) => (body += chunk));
        req.on("end", () => {
          try { console.log(JSON.stringify(JSON.parse(body))); } catch { console.log("not json"); }
          res.writeHead(200, { "content-type": "application/json" });
          res.end("{}");
        });
      }).listen(8080);' >/dev/null || fail 'Webhook 수신기를 띄우지 못했습니다'
  channel=$(app_api channel "http://$probe:8080/hook") || fail "알림 채널을 만들지 못했습니다: $channel"
  pass "탐지 결과와 사건을 받는 Webhook 채널 (수신기 $probe)"
  docker restart "$app" >/dev/null
  tries=0
  until curl --noproxy '*' -s --max-time 5 "http://127.0.0.1:$app_port/api/health" | grep -q '"ok":true'; do
    tries=$((tries + 1))
    [ "$tries" -le 30 ] || fail '다시 시작한 앱이 60초 안에 정상 상태를 알리지 않았습니다'
    sleep 2
  done
  want=$(os_query rules)
  tries=0
  while :; do
    report=$(docker logs "$probe" 2>/dev/null | notify_report "$source_id")
    got=${report%% *}
    rest=${report#* }
    risks=${rest%% *}
    rest=${rest#* }
    chains=${rest%% *}
    [ "${rest#* }" = - ] || fail "SIEM 알림이 잘못됐습니다: ${rest#* }"
    [ "$got" -ge "$want" ] && [ "$risks" -ge 1 ] && [ "$chains" -ge 1 ] && break
    tries=$((tries + 1))
    [ "$tries" -le 60 ] || fail "탐지 결과 알림이 3분 안에 규칙 $want개 중 $got개, 위험 출발지 $risks곳, 공격 연쇄 $chains건만 왔습니다"
    sleep 3
  done
  pass "규칙마다 탐지 결과 알림이 옴 ($got개, 종류 siem_detection, 규칙 추적 링크)"
  pass "위험 출발지 알림이 옴 ($risks곳, 출발지 추적 링크)"
  pass "공격 연쇄 알림이 사건마다 한 번 옴 ($chains건, 종류 siem_incident, 사건 추적 링크)"
  app_api delete-channel "$channel" >/dev/null || true
  docker rm -f "$probe" >/dev/null 2>&1 || true
}

# SIEM 화면이 부르는 앱 API(개요·추적·사건 분류·오탐 예시·보고서)가 실제 OpenSearch 에서 맞는 답을 하는지. Go 시험은
# 가짜 응답으로 돌므로, OpenSearch 가 질의를 다르게 읽거나 필드 매핑이 달라 생기는 어긋남은 여기서 잡는다.
# notify 단계가 연결한 실습 OpenSearch 와, opensearch 단계가 규칙마다 남긴 탐지 결과를 쓴다. 이 단계가 사건을
# 오탐으로 종료하므로 공격 연쇄 알림을 보는 notify 뒤에 둔다.
phase_siem() {
  say 'SIEM 화면의 조회와 분류'
  if ! app_api siem "$(os_query rules)" "$audit_port" "$(os_query detectors)" >.smoke 2>&1; then
    cat .smoke >&2
    fail "SIEM 조회: $(tail -n 1 .smoke | cut -c1-700)"
  fi
  sed 's/^/  ok    /' .smoke
}

# 승인한 출발지 차단이 감사 프록시에서 실제로 걸리는지. 호스트에서 게시 포트로 보낸 요청은 프록시가 보기에 도커
# 게이트웨이에서 오므로 그 주소를 막도록 승인하고, 프록시가 적용했다고 알리는지, 그 뒤 요청이 403 으로 막히는지,
# 막힌 요청이 OpenSearch 에 blocked 로 쌓여 앱이 그 주소의 요청이 모두 막혔다고 보는지 확인한 뒤 해제해 다시
# 통하는지 본다. 프록시의 상태 응답은 막힌 출발지에도 답한다. notify 단계가 연결한 실습 OpenSearch 를 쓴다.
phase_block() {
  say '승인한 출발지 차단'
  gateway=$(curl --noproxy '*' -s --max-time 5 "http://127.0.0.1:$audit_port/__artex_health" |
    python3 -I -c 'import json, sys; print(json.load(sys.stdin).get("gateway", ""))') || gateway=
  [ -n "$gateway" ] || fail '감사 프록시가 차단 목록을 읽지 않거나 게이트웨이를 알리지 않습니다'
  logged=$(os_query count 'practice-juice-shop-*')
  block=$(app_api block "$gateway") || fail "출발지 차단: $block"
  pass "게이트웨이 $gateway 를 막도록 승인했고 감사 프록시가 적용함 (차단 $block)"
  # /ftp 요청은 프록시 경보(juice_shop.alert)도 한 건 더 남기므로, 이 단계는 요청마다 로그가 한 건인 경로만 쓴다.
  expect '막힌 출발지 → 감사 프록시' 403 "$(http "http://127.0.0.1:$audit_port/rest/admin/application-version")"
  expect '막힌 출발지 → 시험 대상 포트' 403 "$(http "http://127.0.0.1:$target_port/rest/admin/application-version")"
  # 막힌 요청이 OpenSearch 에 쌓이기까지 몇십 초 걸린다. 그동안의 실패는 다시 묻고, 끝내 안 되면 마지막 까닭을 알린다.
  tries=0
  while :; do
    if effect=$(app_api block-effect "$block" 2>&1); then
      [ "${effect%% *}" -ge 2 ] && break
      why="막힘 ${effect%% *}건"
    else
      why=$effect
    fi
    tries=$((tries + 1))
    [ "$tries" -le 30 ] || fail "막힌 요청이 90초 안에 로그로 확인되지 않았습니다: $why"
    sleep 3
  done
  expect '차단 뒤 통과한 요청' 0 "${effect#* }"
  pass "로그로 차단 확인 (막힘 ${effect%% *}건)"
  expect '차단 해제' 200 "$(app_api unblock "$block")"
  sent=2 # 위에서 막힌 요청 둘. 프록시가 답한 요청은 막혔든 통했든 감사 로그에 한 건씩 남는다.
  tries=0
  while :; do
    code=$(http "http://127.0.0.1:$audit_port/rest/admin/application-version")
    [ "$code" = 000 ] || sent=$((sent + 1))
    [ "$code" = 200 ] && break
    tries=$((tries + 1))
    [ "$tries" -le 10 ] || fail "해제한 출발지가 10초 안에 다시 통하지 않습니다(마지막 응답 $code)"
    sleep 1
  done
  pass '해제한 출발지가 다시 통함'
  # 다음 단계(백업과 복원)는 시작할 때 센 로그 수를 복원 뒤와 견준다. 이 단계가 보낸 요청이 아직 수집 중이면
  # 그 사이에 늘어나므로, 모두 OpenSearch 에 쌓일 때까지 기다린다.
  tries=0
  until [ "$(os_query count 'practice-juice-shop-*')" -ge $((logged + sent)) ]; do
    tries=$((tries + 1))
    [ "$tries" -le 30 ] || fail "이 단계가 보낸 요청 ${sent}건이 60초 안에 모두 OpenSearch 에 쌓이지 않았습니다"
    sleep 2
  done
  pass "이 단계가 보낸 요청 ${sent}건이 모두 로그에 쌓임"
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
  wait_green '복원 뒤 클러스터 상태'
  expect '복원 뒤 샘플 로그' "$samples" "$(os_query count 'practice-sample-*')"
  expect '복원 뒤 실제 로그' "$live" "$(os_query count 'practice-juice-shop-*')"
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
      phase_notify
      phase_siem
      phase_block
      phase_backup_restore
      phase_status
      phase_down
      ;;
    start) phase_start ;;
    target) phase_target ;;
    remote) phase_remote ;;
    opensearch) phase_opensearch ;;
    notify) phase_notify ;;
    siem) phase_siem ;;
    block) phase_block ;;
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
