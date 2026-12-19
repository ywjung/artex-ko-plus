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
TEMPLATE = "practice-logs"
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
        return res.status, json.loads(raw) if raw else {}


def env_file(path):
    values = {}
    for line in path.read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def security(node, reader_password, writer_password):
    node.call("PUT", f"/_plugins/_security/api/roles/{READER_ROLE}", {
        "description": "ARTEX 실습 조회 전용: practice-* 읽기, 인덱스 이름 조회",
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
    node.call("PUT", f"/_index_template/{TEMPLATE}", {
        "index_patterns": ["practice-juice-shop-*", "practice-sample-*"],
        "priority": 200,
        "template": {
            "settings": {"number_of_shards": 1, "number_of_replicas": 0, "default_pipeline": PIPELINE},
            "mappings": {
                "dynamic_templates": [{"strings": {"match_mapping_type": "string", "mapping": keyword}}],
                "properties": {
                    "@timestamp": {"type": "date"}, "timestamp": {"type": "date"}, "received_at": {"type": "date"},
                    "event": {"properties": {"dataset": {"type": "keyword"}}},
                    "id": keyword, "target": keyword, "path": keyword, "method": keyword, "status": {"type": "integer"},
                    "action": keyword, "event_kind": keyword, "artex_verification_id": keyword, "source_ip": {"type": "ip"},
                    "user": keyword, "session": keyword, "message": {"type": "text"}, "sample": {"type": "boolean"},
                },
            },
        },
    })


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


def dashboards(host, port, password):
    """Index patterns for Discover; reapplied on every run (overwrite)."""
    auth = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()

    def call(method, path, body):
        conn = http.client.HTTPConnection(host, port, timeout=60)
        try:
            conn.request(method, path, body=json.dumps(body).encode("utf-8"), headers={
                "Authorization": auth, "Content-Type": "application/json", "osd-xsrf": "true"})
            res = conn.getresponse()
            raw = res.read()
        finally:
            conn.close()
        if res.status not in (200, 201):
            sys.exit(f"Dashboards {method} {path} 실패: HTTP {res.status} {raw[:400].decode(errors='replace')}")

    for object_id, title in INDEX_PATTERNS:
        call("POST", f"/api/saved_objects/index-pattern/{object_id}?overwrite=true",
             {"attributes": {"title": title, "timeFieldName": "@timestamp"}})
    call("POST", "/api/opensearch-dashboards/settings", {"changes": {"defaultIndex": INDEX_PATTERNS[0][0]}})
    print("Dashboards 인덱스 패턴: " + ", ".join(title for _, title in INDEX_PATTERNS))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--secrets", required=True, type=Path)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", default=9201, type=int)
    p.add_argument("--dashboards-port", default=5602, type=int)
    p.add_argument("--step", choices=("cluster", "dashboards"), default="cluster")
    a = p.parse_args()
    env = env_file(a.secrets / "compose.env")
    if a.step == "dashboards":
        dashboards(a.host, a.dashboards_port, env["PRACTICE_OS_ADMIN_PASSWORD"])
        return
    reader_password = (a.secrets / "reader.password").read_text().strip()
    pem = (a.secrets / "esnode.pem").read_text()
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()

    admin = Node(a.host, a.port, pin, "admin", env["PRACTICE_OS_ADMIN_PASSWORD"])
    security(admin, reader_password, env["PRACTICE_OS_WRITER_PASSWORD"])
    templates(admin)
    samples = reseed(admin)

    reader = admin.as_user(READER_USER, reader_password)
    _, who = reader.call("GET", "/_plugins/_security/authinfo")
    _, count = reader.call("GET", f"/{SAMPLE_INDEX}/_count")
    _, live = reader.call("GET", "/practice-juice-shop-*/_count")
    if who.get("user_name") != READER_USER or count.get("count") != samples:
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
  조사 예시      대상 {TARGET}, 경로 /ftp, 최근 3시간
"""
    (a.secrets / "connection.txt").write_text(info)
    print(info, end="")


if __name__ == "__main__":
    main()
