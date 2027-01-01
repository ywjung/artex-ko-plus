#!/usr/bin/env python3
# 실습 대상(OWASP Juice Shop)에 여러 출발지에서 온 것 같은 요청을 보내는 트래픽 발생기.
#
# 왜 필요한가
#   호스트에서 보낸 요청은 감사 프록시에 Docker 게이트웨이 주소 하나로 보인다. 그래서 SIEM 의
#   출발지 상위 목록과 출발지별 이상 징후(인증 실패 반복, 경로 탐색)를 연습할 거리가 없다.
#   이 발생기는 요청마다 X-Forwarded-For 로 출발지를 정해, 방문자 여럿과 공격 출발지 몇 곳이
#   섞인 트래픽을 만든다.
#
# 무엇을 보내나 (출발지마다 하나의 역할)
#   방문자      상품 검색·리뷰 보기 같은 평범한 탐색. 가끔 로그인 실패 한 번
#   로그인 대입  같은 출발지에서 틀린 비밀번호로 로그인 24회 → 인증 실패 반복
#   계정 집중    출발지 8곳이 번갈아 한 계정에 3회씩 로그인 → 한 계정에 여러 출발지
#   계정 훑기    한 출발지가 계정 15개에 한 번씩 로그인 → 한 출발지가 여러 계정
#               (둘 다 출발지마다 실패가 20회에 못 미쳐 인증 실패 반복으로는 보이지 않는다)
#   경로 탐색    /ftp 백업 파일, 키·로그 파일 이름을 36곳 찔러 봄(대부분 403·404) → 경로 탐색 의심
#   sqlmap      검색어에 SQL 인젝션 → 공격 도구 User-Agent, SQL 인젝션 탐지 규칙
#   Nuclei      설정·지표·키 노출 점검 → 공격 도구 User-Agent, 노출 탐지 규칙
#   이상 징후 기준은 securitysource/opensearch_anomaly.go 의 값(인증 실패 20회, 경로 25곳·4xx 20건)과
#   securitysource/opensearch_logins.go 의 값(한 계정에 출발지 5곳, 한 출발지에 계정 10개)이다.
#
# 출발지 주소
#   문서용 예약 대역(RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, RFC 3849: 2001:db8::/32)
#   에서 실행마다 새로 고른다. 실제 호스트를 가리키지 않으며, 대시보드 샘플 데이터가 쓰는 주소는 피한다.
#   이 대역은 위치 정보가 없으므로 지역 패널은 계속 샘플 데이터로만 채워진다.
#
# 먼저 할 일
#   프록시가 게이트웨이(호스트에서 들어온 요청)를 믿어야 X-Forwarded-For 가 source_ip 가 된다.
#     ARTEX_PRACTICE_TRUSTED_PROXIES=gateway ./scripts/local-start.sh
#   발생기는 요청 하나를 먼저 보내 감사 로그에서 이를 확인하고, 믿지 않으면 나머지를 보내지 않는다.
#   연습이 끝나면 ./scripts/local-start.sh 로 기본값(아무도 믿지 않음)으로 돌린다.
#
# 안전
#   이 기기나 사설망의 연습용 대상에만 보낸다(다른 주소는 거부). 계정을 만들거나 바꾸지 않으며
#   상태를 바꾸는 요청은 로그인 시도뿐이다. 일부러 취약하게 만든 실습 대상에만 쓸 것.
#
# 사용법
#   python3 -I scripts/practice-traffic.py               # 3분에 걸쳐 보냄
#   python3 -I scripts/practice-traffic.py --minutes 0   # 한꺼번에 보냄(요청 급증도 생길 수 있음)
#   python3 -I scripts/practice-traffic.py --visitors 30 # 방문자 출발지 수
#   python3 -I scripts/practice-traffic.py --dry-run     # 보내지 않고 계획만 표로
#
# 종료 코드
#   대상에 닿지 못하면 2, 프록시가 X-Forwarded-For 를 믿지 않거나 대상이 이 폴더의 설치가 아니면 3, 그 밖에는 0.

import argparse
import ipaddress
import json
import os
import random
import re
import socket
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional  # dict | None 은 macOS 기본 Python(3.9)이 읽지 못한다

ROOT = Path(__file__).resolve().parents[1]
AUDIT_LOG = ROOT / "evidence-local" / "juice-shop-defense" / "logs" / "audit.jsonl"

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
DOC_NET6 = ipaddress.ip_network("2001:db8::/32")
# scripts/opensearch-setup.py 의 샘플 데이터가 쓰는 주소. 겹치면 개요 상위 목록에서 한 출발지로 합쳐진다.
SAMPLE_IPS = {"192.0.2.101", "198.51.100.150", "203.0.113.77", "192.0.2.44", "198.51.100.9",
              "198.51.100.23", "203.0.113.11", "203.0.113.200"}
PROBE_IP = "192.0.2.254"  # 신뢰 확인 요청 전용

# securitysource/opensearch_anomaly.go 의 기준
AUTH_MIN = 20
SCAN_PATHS = 25
SCAN_CLIENT = 20
SCAN_RATIO = 0.3
# securitysource/opensearch_logins.go 의 기준
ACCOUNT_SOURCES = 5
SPRAY_ACCOUNTS = 10

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 16; SM-S931N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0",
]
SQLMAP_UA = "sqlmap/1.8.11#stable (https://sqlmap.org)"
NUCLEI_UA = "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"
SCANNER_UA = "Go-http-client/1.1"
STUFFER_UA = "python-requests/2.32.3"

WORDS = ["apple", "banana", "juice", "lemon", "melon", "orange", "carrot", "raspberry", "egg", "fruit"]
# Juice Shop 의 데모 계정 이름. 비밀번호는 매번 틀린 값을 만든다.
LOGIN_EMAILS = ["admin@juice-sh.op", "jim@juice-sh.op", "bender@juice-sh.op", "mc.safesearch@juice-sh.op",
                "amy@juice-sh.op", "morty@juice-sh.op", "wurstbrot@juice-sh.op", "support@juice-sh.op"]
TARGET_EMAIL = LOGIN_EMAILS[0]  # 계정 집중의 대상
ACCOUNT_ATTACKERS = 8
SPRAY_EMAILS = LOGIN_EMAILS + [f"{n}@juice-sh.op" for n in ("info", "sales", "test", "guest", "office", "backup", "dev")]

# 경로 탐색: Juice Shop 은 모르는 경로에 앱 화면(200)을 주므로, 4xx 가 나는 곳만 찌른다.
# /ftp 는 .md·.pdf 밖의 파일에 403, /encryptionkeys·/support/logs 는 없는 파일에 404 를 준다.
SCAN_PATHS_LIST = (
    ["/ftp", "/encryptionkeys", "/support/logs", "/metrics"]
    + [f"/ftp/{n}" for n in ("backup.zip", "backup.tar.gz", "db.sql", "dump.sql", "site.bak", "config.old",
                             "users.csv", "passwords.txt", "secret.key", "www.zip", "old.tar", "data.json")]
    + [f"/encryptionkeys/{n}" for n in ("id_rsa", "id_rsa.pub", "private.key", "server.key", "jwt.key",
                                        "premium.key.bak", "master.key", "tls.pem")]
    + [f"/support/logs/{n}" for n in ("access.log.1", "error.log", "debug.log", "app.log", "audit.log",
                                      "server.log", "access.log.gz", "trace.log")]
    + [f"/snippets/{n}" for n in (901, 902, 903, 904)]
)
SQLI_PAYLOADS = [
    "apple", "apple'", "apple')) AND 1=1--", "apple')) AND 1=2--", "apple')) OR 1=1--",
    "')) UNION SELECT sqlite_version(),2,3,4,5,6,7,8,9--",
    "')) UNION SELECT name,sql,3,4,5,6,7,8,9 FROM sqlite_master--",
    "')) UNION SELECT id,email,password,'4','5','6','7','8','9' FROM Users--",
    "apple')) AND (SELECT 1 FROM Users LIMIT 1)=1--", "1')) ORDER BY 9--",
]
NUCLEI_PATHS = ["/", "/metrics", "/rest/admin/application-configuration", "/rest/admin/application-version",
                "/ftp", "/encryptionkeys/jwt.pub", "/.well-known/security.txt", "/api/Users",
                "/?file=../../../../etc/passwd", "/redirect?to=http://example.invalid"]


@dataclass
class Req:
    at: float  # 시작부터 몇 초 뒤
    role: str
    source: str
    user_agent: str
    method: str
    path: str  # 쿼리 문자열 포함
    body: Optional[dict] = None


def doc_addresses(rnd, n, v6=0):
    """n addresses from the IPv4 documentation ranges and v6 from 2001:db8::/32,
    all distinct and none the sample data or the trust probe uses."""
    pool = [str(h) for net in DOC_NETS for h in net.hosts() if str(h) not in SAMPLE_IPS and str(h) != PROBE_IP]
    if n > len(pool):
        raise ValueError(f"출발지는 {len(pool)}곳까지입니다")
    out = rnd.sample(pool, n)
    out += [str(DOC_NET6[rnd.randrange(1, 2**32)]) for _ in range(v6)]
    return out


def session(rnd, start, span, count):
    """Times for count requests from one source: a session that lasts about a
    fifth of the span, starting at start. All zero when span is zero."""
    if span <= 0:
        return [0.0] * count
    gap = span * 0.2 / max(count, 1)
    t, out = start, []
    for _ in range(count):
        out.append(min(t, span))
        t += gap * rnd.uniform(0.5, 1.5)
    return out


def visitor_paths(rnd):
    paths = ["/"]
    for _ in range(rnd.randint(3, 11)):
        n = rnd.randint(1, 12)
        paths.append(rnd.choice([
            f"/rest/products/search?q={rnd.choice(WORDS)}",
            f"/rest/products/{n}/reviews",
            f"/api/Products/{n}",
            "/rest/languages",
            "/api/Quantitys",
            "/rest/memories",
        ]))
    return paths


def wrong_password(rnd):
    return f"{rnd.getrandbits(48):012x}"


def plan(rnd, visitors, minutes):
    """Every request of one run, in the order they are sent."""
    span = max(minutes, 0) * 60
    v6 = 1 if visitors >= 4 else 0
    attackers = 5 + ACCOUNT_ATTACKERS
    sources = doc_addresses(rnd, visitors - v6 + attackers, v6)
    stuffer, scanner, sqlmap, nuclei, sprayer, *ring = sources[:attackers]
    out = []

    def add(role, source, ua, items):
        times = session(rnd, rnd.uniform(0, span * 0.8), span, len(items))
        for at, (method, path, body) in zip(times, items):
            out.append(Req(at, role, source, ua, method, path, body))

    def login(email):
        return ("POST", "/rest/user/login", {"email": email, "password": wrong_password(rnd)})

    for source in sources[attackers:]:
        items = [("GET", p, None) for p in visitor_paths(rnd)]
        if rnd.random() < 0.3:  # 비밀번호를 한 번 틀리는 방문자
            items.insert(rnd.randint(1, len(items)), login(f"user{rnd.randint(1, 999)}@example.com"))
        add("방문자", source, rnd.choice(BROWSERS), items)
    add("로그인 대입", stuffer, STUFFER_UA, [login(rnd.choice(LOGIN_EMAILS)) for _ in range(24)])
    for source in ring:
        add("계정 집중", source, rnd.choice(BROWSERS), [login(TARGET_EMAIL) for _ in range(3)])
    add("계정 훑기", sprayer, STUFFER_UA, [login(email) for email in SPRAY_EMAILS])
    scan = list(SCAN_PATHS_LIST)
    rnd.shuffle(scan)
    add("경로 탐색", scanner, SCANNER_UA, [("GET", p, None) for p in scan])
    add("sqlmap", sqlmap, SQLMAP_UA, [
        ("GET", "/rest/products/search?" + urllib.parse.urlencode({"q": p}), None) for p in SQLI_PAYLOADS])
    add("Nuclei", nuclei, NUCLEI_UA, [("GET", p, None) for p in NUCLEI_PATHS])
    out.sort(key=lambda r: r.at)
    return out


def local_target(url):
    """The target must be this machine or a private network: a practice lab."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"http(s) 주소가 아닙니다: {url}")
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
    except socket.gaierror as e:
        raise ValueError(f"주소를 찾지 못했습니다: {parts.hostname} ({e})") from None
    for info in infos:
        addr = ipaddress.ip_address(info[4][0].split("%")[0])
        if not (addr.is_loopback or addr.is_private or addr.is_link_local):
            raise ValueError(f"이 기기나 사설망의 실습 대상에만 보냅니다: {parts.hostname} → {addr}")
    return url.rstrip("/")


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # 로컬 대상: 시스템 프록시를 쓰지 않는다


def send(target, r, timeout):
    data = None
    headers = {"User-Agent": r.user_agent, "X-Forwarded-For": r.source,
               "Accept": "application/json, text/html;q=0.9, */*;q=0.8"}
    if r.body is not None:
        data = json.dumps(r.body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(target + r.path, data=data, method=r.method, headers=headers)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            resp.read()
            return resp.getcode()
    except urllib.error.HTTPError as e:
        e.read()
        return e.code


def practice_port(env=None, file=ROOT / ".env.local"):
    """The port of this installation's practice target, read as compose reads it:
    the shell first, then .env.local. Two installations on one machine use
    different ports, and the other one's logs are not ours to fill."""
    value = (os.environ if env is None else env).get("ARTEX_PRACTICE_PORT", "")
    if not value and file.exists():
        found = re.findall(r"^\s*ARTEX_PRACTICE_PORT\s*=\s*[\"']?(\d+)", file.read_text(), re.M)
        value = found[-1] if found else ""
    return value or "3000"


def trusted(target, run_id, timeout, log=AUDIT_LOG, wait=5.0):
    """Whether the audit proxy took the probe's X-Forwarded-For as its source:
    True or False from its record in the local audit log, None when the log
    is not on this machine or the record does not show up in time."""
    ua = f"artex-traffic/1.0 (practice; probe; run={run_id})"
    send(target, Req(0, "probe", PROBE_IP, ua, "GET", "/rest/languages"), timeout)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            with open(log, "rb") as f:
                f.seek(0, 2)
                f.seek(max(f.tell() - 262144, 0))
                tail = f.read().decode("utf-8", "replace")
        except OSError:
            return None
        for line in reversed(tail.splitlines()):
            if run_id in line:
                try:
                    return json.loads(line).get("source_ip") == PROBE_IP
                except json.JSONDecodeError:
                    break
        time.sleep(0.2)
    return None


def pad(text, width):
    """text padded to width terminal columns: Korean letters take two."""
    used = sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)
    return text + " " * max(width - used, 0)


def status_class(code):
    return f"{code // 100}xx" if code else "오류"


def table(reqs, results=None):
    rows = {}
    for i, r in enumerate(reqs):
        row = rows.setdefault((r.role, r.source), {"ua": r.user_agent, "n": 0, "paths": set(), "codes": {}})
        row["n"] += 1
        row["paths"].add(r.path.partition("?")[0])
        if results is not None:
            key = status_class(results[i])
            row["codes"][key] = row["codes"].get(key, 0) + 1
    order = ["방문자", "로그인 대입", "계정 집중", "계정 훑기", "경로 탐색", "sqlmap", "Nuclei"]
    for (role, source), row in sorted(rows.items(), key=lambda kv: (order.index(kv[0][0]), kv[0][1])):
        codes = " ".join(f"{k} {v}" for k, v in sorted(row["codes"].items()))
        print(f"  {pad(role, 12)}{source:<26} 요청 {row['n']:>3}  경로 {len(row['paths']):>2}  {codes}".rstrip())
    return rows


def check_signals(rows):
    """Warnings for the roles whose responses fell short of the anomaly thresholds."""
    warnings = []
    ring = [row["codes"].get("4xx", 0) for (role, _), row in rows.items() if role == "계정 집중"]
    if sum(ring) < AUTH_MIN or sum(n > 0 for n in ring) < ACCOUNT_SOURCES:
        warnings.append(f"계정 집중의 4xx 가 출발지 {sum(n > 0 for n in ring)}곳에서 {sum(ring)}건이라 한 계정에 여러 출발지 기준"
                        f"({ACCOUNT_SOURCES}곳, {AUTH_MIN}건)에 못 미칩니다")
    for (role, source), row in rows.items():
        codes = row["codes"]
        client = codes.get("4xx", 0)
        if role == "로그인 대입" and client < AUTH_MIN:
            warnings.append(f"로그인 대입({source})의 4xx 가 {client}건이라 인증 실패 반복 기준({AUTH_MIN}건)에 못 미칩니다")
        if role == "계정 훑기" and client < SPRAY_ACCOUNTS:
            warnings.append(f"계정 훑기({source})의 4xx 가 {client}건이라 한 출발지가 여러 계정 기준"
                            f"(계정 {SPRAY_ACCOUNTS}개)에 못 미칩니다")
        if role == "경로 탐색" and (len(row["paths"]) < SCAN_PATHS or client < SCAN_CLIENT
                                  or client < row["n"] * SCAN_RATIO):
            warnings.append(f"경로 탐색({source})의 4xx 가 {client}건이라 경로 탐색 기준"
                            f"(경로 {SCAN_PATHS}곳, 4xx {SCAN_CLIENT}건·{int(SCAN_RATIO * 100)}%)에 못 미칩니다")
    return warnings


def main():
    ap = argparse.ArgumentParser(description="여러 출발지에서 온 것 같은 실습 트래픽 보내기")
    default = f"http://127.0.0.1:{practice_port()}"
    ap.add_argument("--target", default=default, help=f"대상 주소 (기본: {default}, 감사 프록시 경유)")
    ap.add_argument("--visitors", type=int, default=10, help="방문자 출발지 수 (기본 10, 1–500)")
    ap.add_argument("--minutes", type=float, default=3, help="보내는 데 걸릴 시간(분, 기본 3). 0 이면 한꺼번에")
    ap.add_argument("--seed", type=int, help="같은 출발지·순서를 다시 만들 때")
    ap.add_argument("--timeout", type=float, default=15.0, help="요청 제한 시간(초)")
    ap.add_argument("--dry-run", action="store_true", help="보내지 않고 계획만 보여 주기")
    args = ap.parse_args()
    if not 1 <= args.visitors <= 500:
        ap.error("--visitors 는 1–500 입니다")
    if not 0 <= args.minutes <= 120:
        ap.error("--minutes 는 0–120 입니다")
    try:
        target = local_target(args.target)
    except ValueError as e:
        ap.error(str(e))

    run_id = uuid.uuid4().hex
    reqs = plan(random.Random(args.seed), args.visitors, args.minutes)
    print(f"■ 실습 트래픽 — {target}")
    print(f"  출발지 {len({r.source for r in reqs})}곳, 요청 {len(reqs)}건, {args.minutes:g}분", flush=True)
    if args.dry_run:
        table(reqs)
        return

    try:
        ok = trusted(target, run_id, args.timeout, log=AUDIT_LOG)
    except (urllib.error.URLError, OSError) as e:
        print(f"대상에 닿지 못했습니다: {target}\n  ({e})", file=sys.stderr)
        sys.exit(2)
    if ok is False:
        print("감사 프록시가 X-Forwarded-For 를 믿지 않아, 보내도 모두 게이트웨이 주소 하나로 기록됩니다.\n"
              "  ARTEX_PRACTICE_TRUSTED_PROXIES=gateway ./scripts/local-start.sh 로 다시 시작한 뒤 실행하세요.",
              file=sys.stderr)
        sys.exit(3)
    if ok is None and AUDIT_LOG.exists():
        print(f"확인용 요청이 이 폴더의 감사 로그({AUDIT_LOG})에 남지 않았습니다. {target} 은 다른 설치의 실습 대상일 수 있어 "
              "나머지를 보내지 않습니다.\n  --target 으로 이 설치의 주소를 주세요.", file=sys.stderr)
        sys.exit(3)
    if ok is None:
        print(f"  감사 로그({AUDIT_LOG})에서 프록시 설정을 확인하지 못했습니다. 그대로 보냅니다.")

    results, start, errors = [], time.monotonic(), 0
    for i, r in enumerate(reqs):
        delay = start + r.at - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        try:
            results.append(send(target, r, args.timeout))
        except (urllib.error.URLError, OSError):
            results.append(0)
            errors += 1
        if (i + 1) % 50 == 0 and i + 1 < len(reqs):
            print(f"  보냄 {i + 1}/{len(reqs)}", flush=True)

    print("\n■ 보낸 요청")
    rows = table(reqs, results)
    for w in check_signals(rows):
        print(f"  ! {w}")
    if errors:
        print(f"  ! 대상에 닿지 못한 요청 {errors}건")
    print("\n  1–2분 뒤 SIEM 개요(앱의 방어 → SIEM 개요)에서 출발지 상위 목록과 이상 징후"
          "(인증 실패 반복·한 계정에 여러 출발지·한 출발지가 여러 계정·경로 탐색 의심·공격 도구 User-Agent)를 봅니다.")
    print("  Discover 검색식: peer_ip:*  (믿는 앞단을 거쳐 들어온 요청)")
    print("  연습이 끝나면 ./scripts/local-start.sh 로 프록시 설정을 기본값으로 돌립니다.")


if __name__ == "__main__":
    main()
