"""실습 탐지 규칙마다 실제 탐지기에서 걸리는지 보는 요청(rule-events/<규칙>.json 의 live).

규칙 검사(test_siem_rules.py)는 pySigma 로 판정하므로, Security Analytics(SA)가 규칙을 다르게 해석해
실제 탐지기에서 걸리지 않는 경우를 잡지 못한다(공백이 든 패턴이 그랬다). 그래서 규칙마다 걸려야 할
요청을 하나씩 정해 두고 두 곳에서 쓴다.

  test_siem_rules.py      요청을 감사 프록시가 남길 이벤트로 바꿔, 그 규칙에 걸리는지 확인한다.
  scripts/stack-smoke.sh  이 파일을 실행해 요청을 감사 프록시로 실제로 보내고, 탐지기가 규칙마다
                          탐지 결과를 남기는지 확인한다.

live 의 모양(요청 하나, 또는 그 목록):
  method      GET(기본) 또는 POST
  path        요청 경로
  params      쿼리 매개변수 {이름: 값}. 값은 디코딩된 그대로 적는다(프록시가 그렇게 기록한다).
  json        POST 본문(JSON). 프록시는 BODY_FIELDS 에 있는 요청의 이름 붙은 필드만
              body_fields 로 남긴다(이름=값 을 & 로 잇는다).
  user_agent  User-Agent(기본 USER_AGENT)
  status      시험 대상이 돌려줄 상태 코드. 적으면 실제 응답과 비교하고, 이벤트에도 쓴다(기본 200).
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
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RULES_DIR = HERE.parent / "siem-rules"
EVENTS_DIR = HERE / "rule-events"
LOG_TYPE = "artex_web"
USER_AGENT = "artex-rule-check/1.0 (practice)"
PROXY = ROOT / "scripts" / "practice-audit-proxy.mjs"


def body_fields():
    """{"메서드 경로": [필드 이름, ...]}. 감사 프록시가 본문에서 남기는 필드로, 프록시 소스의 BODY_FIELDS 를 읽는다."""
    source = PROXY.read_text(encoding="utf-8")
    block = re.search(r"export const BODY_FIELDS = new Map\(\[(.*?)\]\);", source, re.S)
    entries = re.findall(r"\[\s*'([A-Z]+ /[^']*)'\s*,\s*\[([^\]]*)\]\s*\]", block.group(1) if block else "")
    if not entries:
        raise RuntimeError(f"{PROXY} 에서 BODY_FIELDS 를 읽지 못했습니다")
    return {route: re.findall(r"'([^']+)'", names) for route, names in entries}


def rule_files():
    return [path for path in sorted(RULES_DIR.glob("*.yml")) if not path.name.startswith(".")]


def rule_title(path):
    """setup 과 같은 방식으로 제목을 읽는다. 탐지 결과에는 이 제목이 규칙 이름으로 나온다."""
    text = path.read_text(encoding="utf-8")
    return next(line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("title:"))


def live_requests():
    """{규칙 파일 이름(확장자 제외): [live, ...]}. live 가 없는 규칙은 빠진다(검사가 실패로 알린다)."""
    found = {}
    for path in rule_files():
        events = EVENTS_DIR / f"{path.stem}.json"
        if events.exists():
            live = json.loads(events.read_text(encoding="utf-8")).get("live")
            if live:
                found[path.stem] = live if isinstance(live, list) else [live]
    return found


def audit_event(live):
    """감사 프록시가 이 요청에 남길 이벤트. 프록시는 쿼리 값을 디코딩해 이름=값 을 & 로 잇는다."""
    event = {"event_kind": "audit", "method": live.get("method", "GET"), "path": live["path"],
             "status": live.get("status", 200), "user_agent": live.get("user_agent", USER_AGENT)}
    if live.get("params"):
        event["query"] = "&".join(f"{name}={value}" for name, value in live["params"].items())
    names = body_fields().get(f"{event['method']} {live['path'].rstrip('/')}", [])
    fields = [f"{name}={live['json'][name]}" for name in names
              if isinstance(live.get("json", {}).get(name), (str, int, float))]
    if fields:
        event["body_fields"] = "&".join(fields)
    return event


def send(audit_port, live):
    url = f"http://127.0.0.1:{audit_port}" + live["path"]
    if live.get("params"):
        url += "?" + urllib.parse.urlencode(live["params"])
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


def opensearch_node(os_port, secrets):
    """setup 의 OpenSearch 클라이언트(이 기기에서 만든 CA 와 노드 인증서 고정)를 관리자 계정으로 쓴다.
    비밀번호는 파일에서 읽어 이 프로세스 안에서만 쓴다."""
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("opensearch_setup", ROOT / "scripts" / "opensearch-setup.py")
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    password = setup.env_file(secrets / "compose.env")["PRACTICE_OS_ADMIN_PASSWORD"]
    return setup.Node("127.0.0.1", os_port, secrets / "tls", "admin", password)


def findings_since(node, start_ms):
    """start_ms 뒤에 나온 탐지 결과의 규칙 이름들."""
    end_ms = int(time.time() * 1000) + 60_000
    _, payload = node.call("GET", f"/_plugins/_security_analytics/findings/_search?detectorType={LOG_TYPE}"
                                  f"&sortOrder=asc&size=200&startTime={start_ms}&endTime={end_ms}")
    return {query["name"] for finding in payload.get("findings", []) for query in finding.get("queries", [])}


def main():
    parser = argparse.ArgumentParser(description="규칙마다 요청을 보내 실제 탐지기가 탐지 결과를 남기는지 확인한다")
    parser.add_argument("--audit-port", type=int, default=8791, help="감사 프록시 포트 (기본 8791)")
    parser.add_argument("--os-port", type=int, default=9201, help="실습 OpenSearch 포트 (기본 9201)")
    parser.add_argument("--secrets", required=True, type=Path, help="실습 OpenSearch 비밀 정보 폴더")
    parser.add_argument("--timeout", type=int, default=240, help="탐지 결과를 기다릴 최대 초 (기본 240)")
    args = parser.parse_args()

    node = opensearch_node(args.os_port, args.secrets)
    titles = {path.stem: rule_title(path) for path in rule_files()}
    requests = live_requests()
    if missing := sorted(set(titles) - set(requests)):
        sys.exit(f"live 요청이 없는 규칙: {', '.join(missing)}")
    # 탐지 결과의 시각은 탐지기가 돈 시각이다. 보내기 조금 전부터 본다.
    start_ms = int(time.time() * 1000) - 5_000
    for name, lives in requests.items():
        for live in lives:
            status = send(args.audit_port, live)
            if "status" in live and status != live["status"]:
                sys.exit(f"{name}: {live['path']} 에 시험 대상이 {live['status']} 대신 {status} 를 돌려줬습니다. "
                         "규칙에 걸리지 않을 수 있습니다")
    # 탐지기는 1분마다 돈다.
    deadline = time.monotonic() + args.timeout
    while True:
        seen = findings_since(node, start_ms)
        quiet = sorted(name for name, title in titles.items() if title not in seen)
        if not quiet:
            print(f"규칙 {len(titles)}개 모두 탐지 결과를 남겼습니다")
            return
        if time.monotonic() >= deadline:
            print(f"{args.timeout}초 안에 탐지 결과를 남기지 않은 규칙: {', '.join(quiet)}", file=sys.stderr)
            sys.exit(1)
        time.sleep(10)


if __name__ == "__main__":
    main()
