#!/usr/bin/env python3
"""Prepare the local practice OpenSearch node for ARTEX's OpenSearch log connection.

Run by scripts/practice-opensearch-start.sh. Idempotent: accounts, roles, the
ingest pipeline and the index template are (re)applied; the clearly labelled
sample index is rebuilt relative to the current time. Every request is pinned to
the node's own certificate (read from the container), never to an unverified peer.
"""

import argparse
import base64
import hashlib
import http.client
import json
import ssl
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

READER_USER = "artex_reader"
READER_ROLE = "artex_practice_reader"
WRITER_USER = "practice_writer"
WRITER_ROLE = "practice_log_writer"
PIPELINE = "practice-juice-shop"
LIVE_TEMPLATE, SAMPLE_TEMPLATE, OLD_TEMPLATE = "practice-juice-shop", "practice-sample", "practice-logs"
# Security Analytics detectors refuse index patterns, so every daily index joins
# this alias (through the index template) and the detector watches the alias.
LIVE_ALIAS = "practice-juice-shop"
BOOTSTRAP_INDEX = "practice-juice-shop-000000"
LOG_TYPE = "artex_web"
DETECTOR = "artex-practice-juice-shop"
RULES_DIR = Path(__file__).resolve().parent.parent / "lab" / "practice-opensearch" / "siem-rules"
# Reading findings by log type also looks the detector up.
FINDINGS_READ = ["cluster:admin/opensearch/securityanalytics/findings/get",
                 "cluster:admin/opensearch/securityanalytics/detector/search"]
SAMPLE_INDEX = "practice-sample-web"
TARGET = "juice-shop:3000"


class Node:
    def __init__(self, host, port, pin, user, password):
        self.host, self.port, self.pin = host, port, pin
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def as_user(self, user, password):
        return Node(self.host, self.port, self.pin, user, password)

    def call(self, method, path, body=None, ndjson=False, ok=(200, 201)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # Replaced by the exact leaf-certificate pin below.
        conn = http.client.HTTPSConnection(self.host, self.port, context=ctx, timeout=60)
        try:
            conn.connect()
            if hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() != self.pin:
                sys.exit("OpenSearch 인증서가 컨테이너의 인증서와 다릅니다. 중단합니다.")
            headers = {"Authorization": self.auth, "Accept": "application/json"}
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
        "description": "실습 로그 수집기: practice-juice-shop-* 쓰기",
        "cluster_permissions": ["cluster_composite_ops", "cluster_monitor"],
        "index_permissions": [{"index_patterns": ["practice-juice-shop-*"],
                               "allowed_actions": ["crud", "create_index", "indices:admin/mapping/put"]}],
    })
    for user, password, role, note in (
        (READER_USER, reader_password, READER_ROLE, "ARTEX 로그 연결(조회 전용)"),
        (WRITER_USER, writer_password, WRITER_ROLE, "Fluent Bit 실습 로그 수집기"),
    ):
        node.call("PUT", f"/_plugins/_security/api/internalusers/{user}", {"password": password, "description": note})
        node.call("PUT", f"/_plugins/_security/api/rolesmapping/{role}", {"users": [user]})


def templates(node):
    # The audit proxy writes no target or dataset; the pipeline adds them without
    # overwriting values a document already carries (the sample index sets its own).
    node.call("PUT", f"/_ingest/pipeline/{PIPELINE}", {
        "description": "실습 감사 프록시 로그를 ARTEX OpenSearch 연결 기본 필드에 맞춘다",
        "processors": [
            {"date": {"if": "ctx.timestamp != null", "field": "timestamp", "formats": ["ISO8601"], "target_field": "@timestamp"}},
            {"set": {"field": "target", "value": TARGET, "override": False}},
            {"set": {"if": "ctx.event_kind != null", "field": "event.dataset", "value": "juice_shop.{{{event_kind}}}", "override": False}},
        ],
    })
    keyword = {"type": "keyword", "ignore_above": 2048}
    body = {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0, "default_pipeline": PIPELINE},
        "mappings": {
            "dynamic_templates": [{"strings": {"match_mapping_type": "string", "mapping": keyword}}],
            "properties": {
                "@timestamp": {"type": "date"}, "timestamp": {"type": "date"}, "received_at": {"type": "date"},
                "event": {"properties": {"dataset": {"type": "keyword"}}},
                "id": keyword, "target": keyword, "path": keyword, "method": keyword, "status": {"type": "integer"},
                "action": keyword, "event_kind": keyword, "artex_verification_id": keyword, "source_ip": {"type": "ip"},
                "user": keyword, "session": keyword, "user_agent": keyword,
                "message": {"type": "text"}, "sample": {"type": "boolean"},
            },
        },
    }
    node.call("DELETE", f"/_index_template/{OLD_TEMPLATE}", ok=(200, 404))
    node.call("PUT", f"/_index_template/{SAMPLE_TEMPLATE}", {
        "index_patterns": ["practice-sample-*"], "priority": 200, "template": body})
    node.call("PUT", f"/_index_template/{LIVE_TEMPLATE}", {
        "index_patterns": ["practice-juice-shop-*"], "priority": 200,
        "template": {**body, "aliases": {LIVE_ALIAS: {}}}})
    # The alias (and the detector on it) must exist before the audit proxy has
    # written anything, so an empty first index is created when there is none. It
    # must be the oldest index: a detector on an alias follows rollover order and
    # only watches indexes created after the first one it tracked.
    _, live = node.call("GET", "/_resolve/index/practice-juice-shop-*")
    if not live.get("indices"):
        node.call("PUT", f"/{BOOTSTRAP_INDEX}")
    node.call("POST", "/_aliases", {"actions": [{"add": {"index": "practice-juice-shop-*", "alias": LIVE_ALIAS}}]})
    node.call("PUT", "/practice-juice-shop-*/_mapping", {"properties": {"user_agent": keyword}})


def siem(node):
    """Security Analytics: custom log type, Sigma rules and one detector (idempotent)."""
    api = "/_plugins/_security_analytics"
    _, found = node.call("POST", f"{api}/logtype/_search", {"size": 1, "query": {"term": {"name": LOG_TYPE}}})
    if not found["hits"]["hits"]:
        node.call("POST", f"{api}/logtype", {
            "name": LOG_TYPE, "description": "ARTEX 실습 웹 요청 감사 로그 (감사 프록시)", "source": "Custom"})
    _, found = node.call("POST", f"{api}/rules/_search?pre_packaged=false", {
        "size": 200, "query": {"nested": {"path": "rule", "query": {"term": {"rule.category": LOG_TYPE}}}}})
    existing = {hit["_source"]["title"]: (hit["_id"], hit["_source"].get("rule", "")) for hit in found["hits"]["hits"]}
    rules = {}
    for path in sorted(RULES_DIR.glob("*.yml")):
        text = path.read_text()
        rules[next(line.split(":", 1)[1].strip() for line in text.splitlines() if line.startswith("title:"))] = text
    if not rules:
        sys.exit(f"탐지 규칙 파일이 없습니다: {RULES_DIR}")
    _, found = node.call("POST", f"{api}/detectors/_search", {"size": 50, "query": {"match_all": {}}})
    current = [hit for hit in found["hits"]["hits"] if hit["_source"].get("name") == DETECTOR]
    unchanged = set(rules) == set(existing) and all(existing[t][1].strip() == rules[t].strip() for t in rules)
    wanted = sorted(existing[t][0] for t in rules) if unchanged else None
    if current and unchanged:
        used = current[0]["_source"]["inputs"][0]["detector_input"]
        if sorted(r["id"] for r in used["custom_rules"]) == wanted and used["indices"] == [LIVE_ALIAS]:
            return len(rules)
    # A rule cannot be changed while a detector uses it (the forced update fails in
    # 2.19), so changed rules replace the detector. Its earlier findings are dropped.
    for hit in current:
        node.call("DELETE", f"{api}/detectors/{hit['_id']}")
    rule_ids = []
    for title, text in rules.items():
        if title in existing and existing[title][1].strip() == text.strip():
            rule_ids.append(existing[title][0])
            continue
        if title in existing:
            node.call("DELETE", f"{api}/rules/{existing[title][0]}?forced=true")
        _, out = node.call("POST", f"{api}/rules?category={LOG_TYPE}", text)
        rule_ids.append(out["_id"])
    for title in set(existing) - set(rules):
        node.call("DELETE", f"{api}/rules/{existing[title][0]}?forced=true")
    node.call("POST", f"{api}/detectors", {
        "name": DETECTOR, "type": "detector", "detector_type": LOG_TYPE, "enabled": True,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [{"detector_input": {
            "description": "ARTEX 실습: 감사 프록시의 Juice Shop 요청 로그",
            "indices": [LIVE_ALIAS], "custom_rules": [{"id": i} for i in rule_ids], "pre_packaged_rules": []}}],
        # One alert per rule match; no notification channel is attached in the lab.
        "triggers": [{"name": "practice-any-rule", "severity": "3", "types": [LOG_TYPE],
                      "ids": [], "sev_levels": [], "tags": [], "actions": []}],
    })
    return len(rule_ids)


def sample_events(now):
    """Clearly labelled sample traffic (sample=true) for an immediate functional test."""
    attacker, visitor = "172.20.0.50", "172.20.0.21"
    plan = [
        (-118, "GET", "/", 200, visitor, "", "s-visitor"),
        (-117, "GET", "/rest/products/search", 200, visitor, "", "s-visitor"),
        (-96, "POST", "/rest/user/login", 401, attacker, "", "s-attacker"),
        (-95, "POST", "/rest/user/login", 401, attacker, "", "s-attacker"),
        (-95, "POST", "/rest/user/login", 401, attacker, "", "s-attacker"),
        (-94, "POST", "/rest/user/login", 200, attacker, "admin@juice-sh.op", "s-attacker"),
        (-93, "GET", "/rest/user/whoami", 200, attacker, "admin@juice-sh.op", "s-attacker"),
        (-90, "GET", "/administration", 200, attacker, "admin@juice-sh.op", "s-attacker"),
        (-88, "GET", "/api/Users", 200, attacker, "admin@juice-sh.op", "s-attacker"),
        (-70, "GET", "/ftp", 200, attacker, "admin@juice-sh.op", "s-attacker"),
        (-69, "GET", "/ftp/acquisitions.md", 200, attacker, "admin@juice-sh.op", "s-attacker"),
        (-68, "GET", "/ftp/legal.md", 200, attacker, "admin@juice-sh.op", "s-attacker"),
        (-66, "GET", "/ftp/coupons_2013.md.bak", 403, attacker, "admin@juice-sh.op", "s-attacker"),
        (-65, "GET", "/ftp/package.json.bak", 403, attacker, "admin@juice-sh.op", "s-attacker"),
        (-60, "GET", "/rest/basket/1", 200, visitor, "jim@juice-sh.op", "s-visitor"),
        (-30, "GET", "/rest/products/1/reviews", 200, visitor, "jim@juice-sh.op", "s-visitor"),
        (-12, "GET", "/ftp/eastere.gg", 403, attacker, "", "s-attacker"),
        (-5, "GET", "/rest/products/search", 200, visitor, "", "s-visitor"),
        (-2, "GET", "/", 200, visitor, "", "s-visitor"),
    ]
    for minutes, method, path, status, ip, user, session in plan:
        at = (now + timedelta(minutes=minutes)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        audit = {
            "id": str(uuid.uuid4()), "timestamp": at, "event_kind": "audit", "method": method, "path": path,
            "status": status, "action": "allowed", "source_ip": ip, "user": user, "session": session,
            "target": TARGET, "sample": True, "control_scope": "practice-sample",
            "event": {"dataset": "practice.sample.audit"},
        }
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
)


def detection_queries(node):
    """Each document rule as (short title, level, Lucene query), as the detector compiled it."""
    _, found = node.call("POST", "/_plugins/_security_analytics/rules/_search?pre_packaged=false", {
        "size": 200, "query": {"nested": {"path": "rule", "query": {"term": {"rule.category": LOG_TYPE}}}}})
    rules = []
    for hit in found["hits"]["hits"]:
        source = hit["_source"]
        # An aggregation rule counts documents its selection matches; alone, the
        # selection is not the rule, so it is left to the detector's own findings.
        if source.get("aggregationQueries") or not source.get("queries"):
            continue
        rules.append((source["title"].replace("ARTEX practice - ", ""), source.get("level", ""), source["queries"][0]["value"]))
    order = ["critical", "high", "medium", "low", "informational"]
    return sorted(rules, key=lambda r: (order.index(r[1]) if r[1] in order else len(order), r[0]))


SIEM_DASHBOARD = "artex-siem-overview"
SIEM_GUIDE = """### ARTEX 실습 SIEM 개요
감사 프록시가 기록한 Juice Shop 요청 로그(`practice-juice-shop-*`)를 보여 줍니다. 오른쪽 위 시간 범위로 기간을 바꿀 수 있습니다.

- **탐지 규칙 조건 일치**는 Security Analytics 탐지기(`artex-practice-juice-shop`)가 쓰는 규칙의 검색식을 로그에 그대로 적용한 요청 수입니다. 탐지기가 실제로 남긴 탐지 결과·경보와 집계 규칙(로그인 실패 반복)은 아래에서 확인합니다.
- [탐지 결과 (Findings)](/app/opensearch_security_analytics_dashboards#/findings) · [경보 (Alerts)](/app/opensearch_security_analytics_dashboards#/alerts) · [탐지기](/app/opensearch_security_analytics_dashboards#/detectors) · [탐지 규칙](/app/opensearch_security_analytics_dashboards#/rules)
- **프록시 경보**는 감사 프록시 자체 규칙(`/ftp` 경로)이 남긴 로그입니다. 출발지 IP는 프록시가 본 TCP 상대 주소입니다.
"""


def siem_objects(pattern, rules):
    """Saved objects for the SIEM overview: visualizations, one saved search, one dashboard."""
    audit = "event_kind:audit"
    rule_filters = [{"input": {"query": query, "language": "lucene"}, "label": f"[{level}] {title}"} for title, level, query in rules]
    suspicious = " OR ".join(f"({query})" for _, _, query in rules) or "event_kind:alert"
    count = {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "요청 수"}}

    def source(query, language):
        return json.dumps({"query": {"query": query, "language": language}, "filter": [],
                           "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})

    index_ref = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": pattern}]

    def vis(name, title, kind, params, aggs, query=audit, language="kuery"):
        indexed = kind != "markdown"
        meta = source(query, language) if indexed else json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
        return {"type": "visualization", "id": f"artex-siem-{name}", "references": index_ref if indexed else [], "attributes": {
            "title": title, "description": "", "version": 1, "uiStateJSON": "{}",
            "visState": json.dumps({"title": title, "type": kind, "params": params, "aggs": aggs}, ensure_ascii=False),
            "kibanaSavedObjectMeta": {"searchSourceJSON": meta}}}

    def terms(field, label, size=10, schema="bucket"):
        return {"id": "2", "enabled": True, "type": "terms", "schema": schema, "params": {
            "field": field, "orderBy": "1", "order": "desc", "size": size, "otherBucket": False, "missingBucket": False, "customLabel": label}}

    def over_time(agg_id="2"):
        return {"id": agg_id, "enabled": True, "type": "date_histogram", "schema": "segment", "params": {
            "field": "@timestamp", "useNormalizedOpenSearchInterval": True, "scaleMetricValues": False, "interval": "auto",
            "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}, "customLabel": "시각"}}

    def filters(items, schema="group", agg_id="3"):
        return {"id": agg_id, "enabled": True, "type": "filters", "schema": schema, "params": {"filters": items}}

    def kql(query, label):
        return {"input": {"query": query, "language": "kuery"}, "label": label}

    def chart(kind, horizontal=False, stacked=True, legend=True):
        category = {"id": "CategoryAxis-1", "type": "category", "position": "left" if horizontal else "bottom", "show": True, "style": {},
                    "scale": {"type": "linear"}, "labels": {"show": True, "filter": not horizontal, "truncate": 200}, "title": {}}
        value = {"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "bottom" if horizontal else "left", "show": True,
                 "style": {}, "scale": {"type": "linear", "mode": "normal"},
                 "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100}, "title": {"text": "요청 수"}}
        return {"type": kind, "grid": {"categoryLines": False}, "categoryAxes": [category], "valueAxes": [value],
                "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked" if stacked else "normal",
                                  "data": {"label": "요청 수", "id": "1"}, "valueAxis": "ValueAxis-1",
                                  "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
                "addTooltip": True, "addLegend": legend, "legendPosition": "right", "times": [], "addTimeMarker": False,
                "labels": {"show": False}, "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}

    metric = {"addTooltip": True, "addLegend": False, "type": "metric", "metric": {
        "percentageMode": False, "useRanges": False, "colorSchema": "Green to Red", "metricColorMode": "None",
        "colorsRange": [{"from": 0, "to": 1000000}], "labels": {"show": True}, "invertColors": False,
        "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 32}}}
    table = {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
             "sort": {"columnIndex": None, "direction": None}, "showTotal": False, "totalFunc": "sum", "percentageCol": ""}
    pie = {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True,
           "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}

    panels = [  # (object, x, y, width, height) on a 48-column grid
        (vis("guide", "안내", "markdown", {"fontSize": 12, "openLinksInNewTab": False, "markdown": SIEM_GUIDE}, []), 0, 0, 48, 9),
        (vis("totals", "요약", "metric", metric, [count, filters([
            kql(audit, "전체 요청"),
            {"input": {"query": suspicious, "language": "lucene"}, "label": "탐지 규칙 조건 일치"},
            kql("event_kind:audit and status >= 400", "오류 응답 (4xx·5xx)"),
            kql("event_kind:audit and artex_verification_id:*", "ARTEX 진단 요청"),
            kql("event_kind:alert", "프록시 경보"),
        ], agg_id="2")], query="", language="kuery"), 0, 9, 48, 7),
        (vis("requests", "시간대별 요청 (응답 상태)", "histogram", chart("histogram"), [count, over_time(), filters([
            kql("status >= 200 and status < 300", "2xx"), kql("status >= 300 and status < 400", "3xx"),
            kql("status >= 400 and status < 500", "4xx"), kql("status >= 500", "5xx"), kql("not status:*", "응답 없음"),
        ])]), 0, 16, 24, 13),
        (vis("rules-time", "시간대별 탐지 규칙 조건 일치", "histogram", chart("histogram"),
             [count, over_time(), filters(rule_filters)], query=suspicious, language="lucene"), 24, 16, 24, 13),
        (vis("rules", "탐지 규칙별 조건 일치 요청", "horizontal_bar", chart("horizontal_bar", horizontal=True, stacked=False, legend=False),
             [count, filters(rule_filters, schema="segment", agg_id="2")], query=suspicious, language="lucene"), 0, 29, 24, 13),
        (vis("status", "응답 상태 코드", "pie", pie, [count, terms("status", "상태 코드", schema="segment")]), 24, 29, 12, 13),
        (vis("methods", "요청 메서드", "pie", pie, [count, terms("method", "메서드", schema="segment")]), 36, 29, 12, 13),
        (vis("sources", "출발지 IP 상위 (의심 요청)", "table", table, [count, terms("source_ip", "출발지 IP")],
             query=suspicious, language="lucene"), 0, 42, 16, 13),
        (vis("paths", "의심 요청 경로 상위", "table", table, [count, terms("path", "경로")], query=suspicious, language="lucene"), 16, 42, 16, 13),
        (vis("agents", "User-Agent 상위", "table", table, [count, terms("user_agent", "User-Agent")]), 32, 42, 16, 13),
        (vis("logins", "로그인 실패 추이 (출발지 IP)", "histogram", chart("histogram"),
             [count, over_time(), {**terms("source_ip", "출발지 IP", size=5, schema="group"), "id": "3"}],
             query='event_kind:audit and path:"/rest/user/login" and status:401'), 0, 55, 24, 12),
        (vis("verification", "ARTEX 진단 실행별 요청", "table", table,
             [count, terms("artex_verification_id", "검증 ID (실행 UUID)")], query="event_kind:audit and artex_verification_id:*"), 24, 55, 24, 12),
        ({"type": "search", "id": "artex-siem-suspicious", "references": index_ref, "attributes": {
            "title": "최근 의심 요청 (탐지 규칙 조건 일치)", "description": "", "hits": 0, "version": 1,
            "columns": ["method", "path", "status", "source_ip", "user_agent", "artex_verification_id"],
            "sort": [["@timestamp", "desc"]],
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"query": suspicious, "language": "lucene"}, "filter": [], "highlightAll": True, "version": True,
                "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}}}, 0, 67, 48, 18),
    ]
    layout, references = [], []
    for position, (saved, x, y, w, h) in enumerate(panels):
        layout.append({"version": "2.19.0", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(position)},
                       "panelIndex": str(position), "embeddableConfig": {}, "panelRefName": f"panel_{position}"})
        references.append({"name": f"panel_{position}", "type": saved["type"], "id": saved["id"]})
    board = {"type": "dashboard", "id": SIEM_DASHBOARD, "references": references, "attributes": {
        "title": "ARTEX 실습 SIEM 개요", "description": "감사 프록시 요청 로그와 탐지 규칙 조건 일치 현황", "hits": 0, "version": 1,
        "panelsJSON": json.dumps(layout), "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
        "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now", "refreshInterval": {"pause": False, "value": 60000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}}
    return [saved for saved, *_ in panels] + [board]


def dashboards(host, port, password, rules):
    """Index patterns for Discover and the SIEM overview; reapplied on every run (overwrite)."""
    auth = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()

    def call(method, path, body):
        conn = http.client.HTTPConnection(host, port, timeout=60)
        try:
            conn.request(method, path, body=json.dumps(body, ensure_ascii=False).encode("utf-8"), headers={
                "Authorization": auth, "Content-Type": "application/json", "osd-xsrf": "true"})
            res = conn.getresponse()
            raw = res.read()
        finally:
            conn.close()
        if res.status not in (200, 201):
            sys.exit(f"Dashboards {method} {path} 실패: HTTP {res.status} {raw[:400].decode(errors='replace')}")
        return json.loads(raw) if raw else {}

    for object_id, title in INDEX_PATTERNS:
        call("POST", f"/api/saved_objects/index-pattern/{object_id}?overwrite=true",
             {"attributes": {"title": title, "timeFieldName": "@timestamp"}})
    call("POST", "/api/opensearch-dashboards/settings", {"changes": {"defaultIndex": INDEX_PATTERNS[0][0]}})
    print("Dashboards 인덱스 패턴: " + ", ".join(title for _, title in INDEX_PATTERNS))
    out = call("POST", "/api/saved_objects/_bulk_create?overwrite=true", siem_objects(INDEX_PATTERNS[0][0], rules))
    failed = [f"{o.get('type')}/{o.get('id')}: {o['error'].get('message')}" for o in out.get("saved_objects", []) if o.get("error")]
    if failed:
        sys.exit("Dashboards SIEM 대시보드 저장 실패: " + "; ".join(failed)[:600])
    print(f"Dashboards SIEM 대시보드: http://127.0.0.1:{port}/app/dashboards#/view/{SIEM_DASHBOARD}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--secrets", required=True, type=Path)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", default=9201, type=int)
    p.add_argument("--dashboards-port", default=5602, type=int)
    p.add_argument("--step", choices=("cluster", "dashboards"), default="cluster")
    a = p.parse_args()
    env = env_file(a.secrets / "compose.env")
    pem = (a.secrets / "esnode.pem").read_text()
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    admin = Node(a.host, a.port, pin, "admin", env["PRACTICE_OS_ADMIN_PASSWORD"])
    if a.step == "dashboards":
        dashboards(a.host, a.dashboards_port, env["PRACTICE_OS_ADMIN_PASSWORD"], detection_queries(admin))
        return
    reader_password = (a.secrets / "reader.password").read_text().strip()
    security(admin, reader_password, env["PRACTICE_OS_WRITER_PASSWORD"])
    templates(admin)
    samples = reseed(admin)
    rules = siem(admin)

    reader = admin.as_user(READER_USER, reader_password)
    _, who = reader.call("GET", "/_plugins/_security/authinfo")
    _, count = reader.call("GET", f"/{SAMPLE_INDEX}/_count")
    _, live = reader.call("GET", "/practice-juice-shop-*/_count")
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
  탐지 (Security Analytics)
    로그 유형 {LOG_TYPE} · 탐지기 {DETECTOR} · 규칙 {rules}개 · 탐지 결과 {findings.get('total_findings', 0)}건
    ARTEX 경보 스트림: 인덱스 practice-juice-shop-* · 종류 경보 · 탐지 로그 유형 {LOG_TYPE}
  조사 예시      대상 {TARGET}, 경로 /ftp, 최근 3시간
"""
    (a.secrets / "connection.txt").write_text(info)
    print(info, end="")


if __name__ == "__main__":
    main()
