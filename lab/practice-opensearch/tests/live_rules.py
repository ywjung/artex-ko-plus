"""실습 탐지 규칙마다 실제 탐지기에서 걸리는지 보는 요청(rule-events/<규칙>.json 의 live).

규칙 검사(test_siem_rules.py)는 pySigma 로 판정하므로, Security Analytics(SA)가 규칙을 다르게 해석해
실제 탐지기에서 걸리지 않는 경우를 잡지 못한다(공백이 든 패턴이 그랬다). 그래서 규칙마다 걸려야 할
요청을 하나씩 정해 두고 두 곳에서 쓴다.

  test_siem_rules.py      요청을 감사 프록시가 남길 이벤트로 바꿔, 그 규칙에 걸리는지 확인한다.
  scripts/stack-smoke.sh  이 파일을 실행해 요청을 감사 프록시로 실제로 보내고, 요청마다 그 요청이 남긴
                          로그에 탐지기가 그 규칙의 탐지 결과를 남기는지 확인한다. 그래서 정규화 사본
                          (query_norm 등)에만 걸리는 요청을 live 에 넣으면 그 경로가 따로 확인된다.

--web-logs 로 다른 웹 서버의 로그 폴더를 주면, 같은 요청을 nginx 접속 로그 한 줄로도 적어 넣고 웹 로그의 탐지기가
같은 규칙의 탐지 결과를 남기는지 본다(본문은 접속 로그에 없으므로 본문으로 보내는 요청은 뺀다).

보내기 전에, 규칙 검사가 이벤트에 붙이는 정규화 필드(setup 의 with_normalized)가 실제 수집 파이프라인이
만드는 값과 같은지 예시 이벤트(rule-events 의 값 전부)로 확인하고, 웹 로그의 수집 파이프라인이 서버마다 다른
모양을 규칙이 읽는 필드로 맞추는지 web-logs.json 으로 확인한다.

live 의 모양(요청 하나, 또는 그 목록):
  method      GET(기본), POST, PUT 등. 대상의 상태를 바꾸지 않는 요청만 적는다(없는 코드를 넣은 PUT처럼).
  path        요청 경로. params 처럼 디코딩된 그대로 적는다
  params      쿼리 매개변수 {이름: 값}. 값은 디코딩된 그대로 적는다(프록시가 그렇게 기록한다).
  json        POST 본문(JSON). 프록시는 RECORDED_FIELDS 의 필드와, 값이 공격처럼 보이는(SUSPICIOUS)
              다른 문자열 필드를 body_fields 로 남긴다(이름=값 을 & 로 잇는다). 비밀값 필드는 남기지 않는다.
  user_agent  User-Agent(기본 USER_AGENT)
  status      시험 대상이 돌려줄 상태 코드. 적으면 실제 응답과 비교하고, 이벤트에도 쓴다(기본 200).
quiet 은 거꾸로 그 규칙에 걸리면 안 되는 요청의 목록이다(모양은 live 와 같다). 규칙에 "아닌 경우"(not)가
있으면 적는다. SA 가 그 조건을 무시하면 요청은 걸리는데, 이것은 pySigma 로는 알 수 없다.
규칙이 공백 자리에 ? 를 쓰면 live 는 공백이 든 값을 보낸다(UNION SELECT, ffuf 의 User-Agent). 그래야
SA 가 그 패턴을 실제로 맞추는지 확인된다.

실행(스택 통합 시험이 부른다. 표준 라이브러리와 scripts/opensearch-setup.py 만 쓴다):
  python3 -I lab/practice-opensearch/tests/live_rules.py --audit-port 8791 --os-port 9201 \\
      --secrets .local-runtime/practice-opensearch
"""

import argparse
import importlib.util
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RULES_DIR = HERE.parent / "siem-rules"
EVENTS_DIR = HERE / "rule-events"
WEB_LOGS = HERE / "web-logs.json"
LOG_TYPE = "artex_web"
USER_AGENT = "artex-rule-check/1.0 (practice)"
PROXY = ROOT / "scripts" / "practice-audit-proxy.mjs"


def recorded_fields():
    """{"메서드 경로": [필드 이름, ...]}. 감사 프록시가 본문에서 항상 남기는 필드로, 프록시 소스의 RECORDED_FIELDS 를 읽는다."""
    source = PROXY.read_text(encoding="utf-8")
    block = re.search(r"const RECORDED_FIELDS = new Map\(\[(.*?)\]\);", source, re.S)
    entries = re.findall(r"\[\s*'([A-Z]+ /[^']*)'\s*,\s*\[([^\]]*)\]\s*\]", block.group(1) if block else "")
    if not entries:
        raise RuntimeError(f"{PROXY} 에서 RECORDED_FIELDS 를 읽지 못했습니다")
    return {route: re.findall(r"'([^']+)'", names) for route, names in entries}


def proxy_pattern(name):
    """프록시 소스의 정규식 상수. 여기서 쓰는 문법은 자바스크립트와 파이썬에서 뜻이 같다."""
    found = re.search(rf"^(?:export )?const {name} = /(.+)/i;$", PROXY.read_text(encoding="utf-8"), re.M)
    if not found:
        raise RuntimeError(f"{PROXY} 에서 {name} 을 읽지 못했습니다")
    return re.compile(found.group(1), re.I | re.ASCII)


def body_fields(method, path, body):
    """감사 프록시가 이 JSON 본문에서 남기는 값(프록시의 bodyFields). 남길 것이 없으면 None."""
    always = recorded_fields().get(f"{method} {path.rstrip('/')}", [])
    sensitive, secret, suspicious = map(proxy_pattern, ("SENSITIVE_PARAM", "SECRET_FIELD", "SUSPICIOUS"))
    names = [name for name in always if isinstance(body.get(name), (str, int, float))]
    names += [name for name, value in body.items()
              if name not in always and isinstance(value, str)
              and not sensitive.search(name) and not secret.search(name) and suspicious.search(value)]
    return "&".join(f"{name}={body[name]}" for name in names) or None


def rule_files():
    return [path for path in sorted(RULES_DIR.glob("*.yml")) if not path.name.startswith(".")]


def rule_title(path):
    """setup 과 같은 방식으로 제목을 읽는다. 탐지 결과에는 이 제목이 규칙 이름으로 나온다."""
    text = path.read_text(encoding="utf-8")
    return next(line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("title:"))


def live_requests(kind="live"):
    """{규칙 파일 이름(확장자 제외): [live, ...]}. live 가 없는 규칙은 빠진다(검사가 실패로 알린다).
    kind 가 quiet 이면 걸리면 안 되는 요청이다. 없는 규칙이 많다."""
    found = {}
    for path in rule_files():
        events = EVENTS_DIR / f"{path.stem}.json"
        if events.exists():
            live = json.loads(events.read_text(encoding="utf-8")).get(kind)
            if live:
                found[path.stem] = live if isinstance(live, list) else [live]
    return found


def audit_event(live):
    """감사 프록시가 이 요청에 남길 이벤트. 프록시는 쿼리 값을 디코딩해 이름=값 을 & 로 잇는다."""
    event = {"event_kind": "audit", "method": live.get("method", "GET"), "path": live["path"],
             "status": live.get("status", 200), "user_agent": live.get("user_agent", USER_AGENT)}
    if live.get("params"):
        event["query"] = "&".join(f"{name}={value}" for name, value in live["params"].items())
    fields = body_fields(event["method"], live["path"], live.get("json", {}))
    if fields:
        event["body_fields"] = fields
    return event


def request_target(live):
    """요청 줄에 적히는 주소. 공백·<·{ 처럼 그대로 쓸 수 없는 글자는 인코딩한다."""
    target = urllib.parse.quote(live["path"], safe="/:@!$&'()*+,;=~")
    return target + ("?" + urllib.parse.urlencode(live["params"]) if live.get("params") else "")


def web_line(live):
    """이 요청을 nginx 가 접속 로그(combined)에 적는 한 줄."""
    at = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (f'203.0.113.9 - - [{at}] "{live.get("method", "GET")} {request_target(live)} HTTP/1.1" '
            f'{live.get("status", 200)} 10 "-" "{live.get("user_agent", USER_AGENT)}"')


def send(audit_port, live):
    url = f"http://127.0.0.1:{audit_port}" + request_target(live)
    body = json.dumps(live["json"]).encode() if "json" in live else None
    headers = {"User-Agent": live.get("user_agent", USER_AGENT)}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, method=live.get("method", "GET"), headers=headers)
    # 프록시를 거치지 않고 감사 프록시에 바로 보낸다(환경의 HTTP 프록시 설정을 쓰지 않는다).
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=20) as response:
            return response.status
    except urllib.error.HTTPError as err:
        return err.code


def load_setup():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("opensearch_setup", ROOT / "scripts" / "opensearch-setup.py")
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    return setup


def opensearch_node(setup, os_port, secrets):
    """setup 의 OpenSearch 클라이언트(이 기기에서 만든 CA 와 노드 인증서 고정)를 관리자 계정으로 쓴다.
    비밀번호는 파일에서 읽어 이 프로세스 안에서만 쓴다."""
    password = setup.env_file(secrets / "compose.env")["PRACTICE_OS_ADMIN_PASSWORD"]
    return setup.Node("127.0.0.1", os_port, secrets / "tls", "admin", password)


def example_events():
    """rule-events 의 예시 이벤트 전부와 live 요청이 남길 이벤트."""
    events = []
    for path in sorted(EVENTS_DIR.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        events += data.get("positive", []) + data.get("negative", [])
    return events + [audit_event(live) for kind in ("live", "quiet") for lives in live_requests(kind).values() for live in lives]


def check_pipeline(setup, node):
    """실제 수집 파이프라인이 만드는 정규화 필드가 setup.with_normalized() 와 같은지. 다르면 그 목록."""
    events = [event for event in example_events() if any(source in event for source in setup.NORMALIZED)]
    fields = [*setup.NORMALIZED.values(), *setup.UNCOMMENTED.values()]
    _, out = node.call("POST", f"/_ingest/pipeline/{setup.PIPELINE}/_simulate",
                       {"docs": [{"_source": event} for event in events]})
    wrong = []
    for event, result in zip(events, out["docs"]):
        stored, expected = result.get("doc", {}).get("_source", {}), setup.with_normalized(event)
        wrong += [f"{field}: 파이프라인 {stored.get(field)!r}, 규칙 검사 {expected.get(field)!r}"
                  for field in fields if stored.get(field) != expected.get(field)]
    return wrong


def check_web_pipeline(setup, node):
    """웹 로그의 수집 파이프라인이 web-logs.json 의 기대값을 만드는지. expect 의 null 은 그 필드가 없어야 한다는 뜻이다.
    source 에서 비밀값 자리에 넣은 S3CRET 은 저장되는 문서 어디에도 남으면 안 된다."""
    cases = json.loads(WEB_LOGS.read_text(encoding="utf-8"))
    _, out = node.call("POST", f"/_ingest/pipeline/{setup.WEB_PIPELINE}/_simulate", {"docs": [{"_source": c["source"]} for c in cases]})
    wrong = []
    for case, result in zip(cases, out["docs"]):
        stored = result.get("doc", {}).get("_source", {})
        wrong += [f"{case['name']}: {field} = {stored.get(field)!r}, 기대값 {value!r}"
                  for field, value in case["expect"].items() if stored.get(field) != value]
        if "s3cret" in json.dumps(stored).lower():
            wrong.append(f"{case['name']}: 비밀값이 남았습니다: {json.dumps(stored, ensure_ascii=False)}")
    return wrong


def check_long_lines(setup, node):
    """같은 글을 늘어놓은 긴 줄 하나가 수집을 붙잡지 못하는지. 줄 길이의 제곱만큼 시간을 쓰면 한 줄에 몇 초씩 걸린다."""
    size, limit, slow = 64_000, 2.0, []

    def simulate(pipeline, docs):
        began = time.monotonic()
        node.call("POST", f"/_ingest/pipeline/{pipeline}/_simulate", {"docs": [{"_source": doc} for doc in docs]})
        return time.monotonic() - began

    simulate(setup.WEB_PIPELINE, [{"log": web_line({"path": "/"})}])  # 처음 한 번은 스크립트를 번역하는 시간이 든다
    for part, tail in (("token=", "'"), ("key=", ":"), ("pin=", "("), ('{"token":[', ""), ("%22pw%22:%22(", ""), ("x://a:(@", "")):
        address = "/a?q=" + part * (size // len(part)) + tail
        for doc in ({"log": web_line({"path": "/"}).replace("GET / ", f"GET {address} ".replace('"', '\\"'))},
                    {"log": json.dumps({"request_uri": address, "status": 200})}, {"request_uri": address, "status": 200}):
            if (took := simulate(setup.WEB_PIPELINE, [doc])) > limit:
                slow.append(f"{part} 를 늘어놓은 줄({'log' if 'log' in doc else '나뉜 필드'})에 {took:.1f}초")
    # 주소 밖(참조 주소, User-Agent)에서는 이름 뒤의 따옴표를 주소에서와 다르게 읽는다.
    for part in ('key="', 'pin=",'):
        text = part * (4 * size // len(part)) + "("
        logged = text.replace('"', "\\x22")
        for doc in ({"log": web_line({"path": "/"}).replace('"-"', f'"{logged}"')}, {"log": web_line({"path": "/", "user_agent": logged})},
                    {"request_uri": "/", "status": 200, "http_referer": text}):
            if (took := simulate(setup.WEB_PIPELINE, [doc])) > limit:
                slow.append(f"{part} 를 늘어놓은 참조 주소나 User-Agent({'log' if 'log' in doc else '나뉜 필드'})에 {took:.1f}초")
    for part in ("/*", "#", "--"):
        if (took := simulate(setup.PIPELINE, [{"event_kind": "audit", "body_fields": part * (size // len(part))}])) > limit:
            slow.append(f"{part} 를 늘어놓은 본문에 {took:.1f}초")
    return slow


def web_ids(node, setup, line):
    _, out = node.call("POST", f"/{setup.WEB_ALIAS}/_search", {
        "size": 20, "_source": ["message"], "query": {"match_phrase": {"message": line}}})
    return {hit["_id"] for hit in out["hits"]["hits"] if hit["_source"].get("message") == line}


def logged_ids(node, setup, event, start_ms):
    """이 요청이 남긴 로그 문서의 _id 들(start_ms 뒤, 같은 메서드·경로·User-Agent·쿼리·본문 필드)."""
    terms = [{"term": {field: event[field]}} for field in ("event_kind", "method", "path", "user_agent", "query", "body_fields")
             if field in event]
    _, out = node.call("POST", f"/{setup.LIVE_ALIAS}/_search", {
        "size": 20, "_source": False, "query": {"bool": {"filter": terms + [
            {"range": {"@timestamp": {"gte": start_ms, "format": "epoch_millis"}}}]}}})
    return {hit["_id"] for hit in out["hits"]["hits"]}


def findings_since(node, start_ms):
    """start_ms 뒤에 나온 탐지 결과마다 (규칙 이름들, 관련 문서 _id 들)."""
    end_ms = int(time.time() * 1000) + 60_000
    _, payload = node.call("GET", f"/_plugins/_security_analytics/findings/_search?detectorType={LOG_TYPE}"
                                  f"&sortOrder=asc&size=1000&startTime={start_ms}&endTime={end_ms}")
    return [({query["name"] for query in finding.get("queries", [])},
             set(finding.get("related_doc_ids", [])) | {doc.get("id") for doc in finding.get("document_list", [])})
            for finding in payload.get("findings", [])]


def describe(live):
    text = f"{live.get('method', 'GET')} {live['path']}"
    if live.get("params"):
        text += "?" + "&".join(f"{name}={value}" for name, value in live["params"].items())
    if live.get("json"):
        text += " (본문)"
    return text


def check_quiet(node, setup, quiet, titles, found, start_ms):
    """걸리면 안 되는 요청의 로그가 있고, 그 로그에 그 규칙의 탐지 결과가 없는지."""
    for name, live in quiet:
        docs = logged_ids(node, setup, audit_event(live), start_ms)
        if not docs:
            sys.exit(f"{name}: 걸리면 안 되는 요청의 로그가 없어 확인하지 못했습니다: {describe(live)}")
        if any(titles[name] in rules and docs & related for rules, related in found):
            sys.exit(f"{name}: 걸리면 안 되는 요청이 걸렸습니다: {describe(live)}")
    if quiet:
        print(f"걸리면 안 되는 요청 {len(quiet)}개에는 그 규칙의 탐지 결과가 없습니다")


def main():
    parser = argparse.ArgumentParser(description="규칙마다 요청을 보내 실제 탐지기가 탐지 결과를 남기는지 확인한다")
    parser.add_argument("--audit-port", type=int, default=8791, help="감사 프록시 포트 (기본 8791)")
    parser.add_argument("--os-port", type=int, default=9201, help="실습 OpenSearch 포트 (기본 9201)")
    parser.add_argument("--secrets", required=True, type=Path, help="실습 OpenSearch 비밀 정보 폴더")
    parser.add_argument("--web-logs", type=Path, help="다른 웹 서버의 로그 폴더. 주면 접속 로그로도 확인한다")
    parser.add_argument("--timeout", type=int, default=240, help="탐지 결과를 기다릴 최대 초 (기본 240)")
    args = parser.parse_args()

    setup = load_setup()
    node = opensearch_node(setup, args.os_port, args.secrets)
    titles = {path.stem: rule_title(path) for path in rule_files()}
    requests = live_requests()
    if missing := sorted(set(titles) - set(requests)):
        sys.exit(f"live 요청이 없는 규칙: {', '.join(missing)}")
    if wrong := check_pipeline(setup, node):
        sys.exit("수집 파이프라인의 정규화가 규칙 검사(opensearch-setup.py with_normalized)와 다릅니다:\n  " + "\n  ".join(wrong))
    if wrong := check_web_pipeline(setup, node):
        sys.exit("웹 로그의 수집 파이프라인이 기대와 다릅니다:\n  " + "\n  ".join(wrong))
    if slow := check_long_lines(setup, node):
        sys.exit("수집 파이프라인이 긴 줄에서 너무 느립니다:\n  " + "\n  ".join(slow))
    print("수집 파이프라인의 정규화가 규칙 검사와 같고, 웹 로그의 모양을 모두 읽습니다")
    # 탐지 결과의 시각은 탐지기가 돈 시각이다. 보내기 조금 전부터 본다.
    start_ms = int(time.time() * 1000) - 5_000
    # 걸리면 안 되는 요청을 먼저 보낸다. 뒤에 보낸 요청이 모두 걸렸으면 탐지기는 앞의 것도 이미 검사했다.
    quiet = [(name, live) for name, lives in live_requests("quiet").items() for live in lives]
    for name, live in quiet + [(name, live) for name, lives in requests.items() for live in lives]:
        status = send(args.audit_port, live)
        if "status" in live and status != live["status"]:
            sys.exit(f"{name}: {live['path']} 에 시험 대상이 {live['status']} 대신 {status} 를 돌려줬습니다. "
                     "규칙에 걸리지 않을 수 있습니다")
    # 탐지기는 1분마다 돈다. 요청마다 그 요청의 로그에 그 규칙의 탐지 결과가 있어야 한다.
    pending = [(name, live, None) for name, lives in requests.items() for live in lives]
    if args.web_logs:
        lines = [(name, live, web_line(live)) for name, live, _ in pending if "json" not in live]
        (args.web_logs / f"rule-check-{start_ms}.log").write_text("".join(line + "\n" for *_, line in lines), encoding="utf-8")
        pending += lines
    total = len(pending)
    deadline = time.monotonic() + args.timeout
    while True:
        found = findings_since(node, start_ms)
        still = []
        for name, live, line in pending:
            ids = web_ids(node, setup, line) if line else logged_ids(node, setup, audit_event(live), start_ms)
            if not any(titles[name] in rules and docs & ids for rules, docs in found):
                still.append((name, live, line))
        pending = still
        if not pending:
            print(f"규칙 {len(titles)}개, 로그 {total}건 모두 그 규칙의 탐지 결과를 남겼습니다")
            check_quiet(node, setup, quiet, titles, found, start_ms)
            return
        if time.monotonic() >= deadline:
            print(f"{args.timeout}초 안에 탐지 결과가 없는 요청:", file=sys.stderr)
            for name, live, line in pending:
                print(f"  {name}: {line or describe(live)}", file=sys.stderr)
            sys.exit(1)
        time.sleep(10)


if __name__ == "__main__":
    main()
