#!/usr/bin/env python3
"""로그 수집기가 같은 로그를 두 번 저장하지 않는지 본다.

문서 _id 는 인덱스 하나 안에서만 중복을 막는다. 쓰기 인덱스는 하루마다 바뀌므로, 지난 로그를 다시 보내면
새 인덱스에 한 벌이 더 생긴다. 다시 보내는 길은 두 가지이고 둘 다 실제로 있었다.

  1. Docker Desktop 이 다시 켜지면 붙여 둔 폴더의 파일 번호(inode)가 바뀐다. 수집기는 번호로 파일을
     알아보므로 처음부터 다시 읽는다.
  2. 이미 있는 문서를 다시 보내면 거절 응답이 길어진다. 수집기가 응답을 끝까지 읽지 못하면 실패로 알고
     같은 묶음을 끝없이 다시 보낸다.

docker-compose.local.yml 이 적어 둔 이미지와 설정 파일을 그대로 쓰고, OpenSearch 자리에는 이 파일을 --serve 로
띄운 가짜 서버를 둔다. 실행 중인 스택과 그 데이터는 건드리지 않으며, 만든 컨테이너와 볼륨은 끝나면 지운다.

사용법: python3 -I lab/practice-opensearch/tests/log_shipper.py
환경 변수: PYTHON_IMAGE (기본 python:3.12-slim)
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve()
REPO = HERE.parents[3] if len(HERE.parents) > 3 else None  # 가짜 서버 컨테이너 안에는 저장소가 없다
HOST = "practice-opensearch"


# ── 가짜 OpenSearch ────────────────────────────────────────────────────────────

def serve():
    import ssl

    lock = threading.Lock()
    indexes, webs, bulks = [{}], [{}], [0]  # 요청 로그와 웹 서버 로그의 쓰기 인덱스들

    class Bulk(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def reply(self, body):
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            lines = self.rfile.read(int(self.headers.get("Content-Length", 0))).splitlines()
            items, errors = [], False
            with lock:
                bulks[0] += 1
                name, docs = f"practice-juice-shop-2026.01.01-{len(indexes):06d}", indexes[-1]
                for action, source in zip(lines[::2], lines[1::2]):
                    (op, meta), = json.loads(action).items()
                    if meta["_index"] == "practice-web-logs":
                        # _id 는 인제스트 파이프라인이 정한다. 여기서는 같은 재료(파일·위치·내용)로 대신한다.
                        line = json.loads(source)
                        webs[-1][f"{line['log_file']}|{line['log_offset']}|{line['log']}"] = line
                        items.append({op: {"_index": meta["_index"], "_id": "web", "status": 201}})
                        continue
                    item = {"_index": name, "_id": meta["_id"], "status": 201}
                    if op == "create" and meta["_id"] in docs:
                        errors = True
                        item.update(status=409, error={
                            "type": "version_conflict_engine_exception",
                            "reason": f"[{meta['_id']}]: version conflict, document already exists (current version [1])",
                            "index": name, "shard": "0", "index_uuid": "aAsFqTI0Tc2W0LCWgPNrOA"})
                    else:
                        docs[meta["_id"]] = json.loads(source)
                    items.append({op: item})
            self.reply({"took": 1, "errors": errors, "items": items})

    class Control(Bulk):
        def do_GET(self):
            with lock:
                self.reply({"bulks": bulks[0], "indexes": [sorted(docs) for docs in indexes],
                            "webs": [sorted(docs) for docs in webs]})

        def do_POST(self):
            with lock:
                indexes.append({})
                webs.append({})
            self.reply({})

    server = ThreadingHTTPServer(("", 9200), Bulk)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/tls/cert.pem", "/tls/key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("", 8080), Control).serve_forever()


# ── 시험 ───────────────────────────────────────────────────────────────────────

def docker(*args):
    done = subprocess.run(["docker", *args], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"docker {args[0]}: {done.stderr.strip()}")
    return done.stdout.strip()


def shipper_service():
    """compose 파일의 log-shipper 가 쓰는 이미지, 명령, 저장소에서 붙이는 설정 파일."""
    text = (REPO / "docker-compose.local.yml").read_text(encoding="utf-8")
    block = re.search(r"^  log-shipper:\n(.*?)(?=^  \S)", text, re.S | re.M).group(1)
    image = re.search(r"^    image: (\S+)", block, re.M).group(1)
    command = json.loads(re.search(r"^    command: (\[.*\])", block, re.M).group(1))
    files = re.findall(r"^      - \./(lab/practice-opensearch/\S+?):(\S+?):ro$", block, re.M)
    return image, command, files


def events(kind, count, start):
    for n in range(count):
        at = (start + timedelta(milliseconds=n)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        yield {"id": str(uuid.uuid4()), "timestamp": at, "received_at": at, "event_kind": kind,
               "instance_id": str(uuid.uuid4()), "method": "GET", "path": f"/rest/products/{n}/reviews",
               "status": 200, "action": "allowed", "source_ip": "10.210.1.1",
               "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko)"}


class LogShipper(unittest.TestCase):
    def setUp(self):
        self.run_id = f"artex-shipper-test-{uuid.uuid4().hex[:8]}"
        self.image, self.command, self.files = shipper_service()
        scratch = tempfile.TemporaryDirectory(prefix="artex-shipper-")
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name).resolve()
        self.logs, self.webs, self.tls = root / "logs", root / "web-logs", root / "tls"
        self.logs.mkdir()
        self.webs.mkdir()
        self.tls.mkdir()
        for name in ("audit.jsonl", "alerts.jsonl"):
            (self.logs / name).touch()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
                        "-keyout", str(self.tls / "key.pem"), "-out", str(self.tls / "cert.pem")],
                       check=True, capture_output=True)
        os.chmod(self.tls / "key.pem", 0o644)
        self.server = docker(
            "run", "-d", "--rm", "--name", f"{self.run_id}-os", "--add-host", f"{HOST}:127.0.0.1",
            "-p", "127.0.0.1::8080", "-v", f"{self.tls}:/tls:ro", "-v", f"{HERE}:/serve.py:ro",
            os.environ.get("PYTHON_IMAGE", "python:3.12-slim"), "python3", "/serve.py", "--serve")
        self.addCleanup(docker, "rm", "-f", self.server)
        self.control = "http://" + docker("port", self.server, "8080/tcp").splitlines()[0]
        self.state = None
        self.new_state()
        self.wait_for(lambda: self.stored() is not None, "가짜 서버가 뜨지 않았습니다")

    def new_state(self):
        self.state = f"{self.run_id}-state-{uuid.uuid4().hex[:4]}"
        docker("volume", "create", self.state)
        self.addCleanup(docker, "volume", "rm", "-f", self.state)

    def start(self):
        mounts = [part for source, target in self.files for part in ("-v", f"{REPO / source}:{target}:ro")]
        shipper = docker("run", "-d", "--network", f"container:{self.server}", "-e", "PRACTICE_OS_WRITER_PASSWORD=test",
                         *mounts, "-v", f"{self.tls / 'cert.pem'}:/fluent-bit/etc/practice/root-ca.pem:ro",
                         "-v", f"{self.logs}:/logs:ro", "-v", f"{self.webs}:/web-logs:ro", "-v", f"{self.state}:/state", self.image, *self.command)
        self.addCleanup(docker, "rm", "-f", shipper)
        return shipper

    def call(self, method="GET"):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request(self.control, method=method, data=b"" if method == "POST" else None),
                         timeout=10) as answer:
            return json.load(answer)

    def stored(self):
        try:
            return [len(ids) for ids in self.call()["indexes"]]
        except OSError:
            return None

    def wait_for(self, check, message, timeout=40):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if check():
                return
            time.sleep(0.5)
        self.fail(f"{message} (저장된 수: {self.stored()})")

    def write(self, name, records):
        with open(self.logs / name, "a", encoding="utf-8") as handle:
            handle.writelines(json.dumps(record) + "\n" for record in records)

    def renumber(self):
        """내용은 같고 파일 번호만 다른 파일로 바꾼다."""
        for name in ("audit.jsonl", "alerts.jsonl"):
            path, copy = self.logs / name, self.logs / f"{name}.copy"
            copy.write_bytes(path.read_bytes())
            before = path.stat().st_ino
            copy.replace(path)
            self.assertNotEqual(before, path.stat().st_ino)

    def test_reread_after_file_number_change(self):
        now = datetime.now(timezone.utc)
        self.write("audit.jsonl", events("audit", 300, now - timedelta(hours=2)))
        self.write("alerts.jsonl", events("alert", 20, now - timedelta(hours=3)))
        shipper = self.start()
        self.wait_for(lambda: self.stored() == [320], "처음 로그가 다 저장되지 않았습니다")
        time.sleep(12)  # 어디까지 보냈는지 적어 둘 시간
        docker("stop", "-t", "10", shipper)

        self.call("POST")  # 하루가 지나 쓰기 인덱스가 바뀐다
        self.renumber()
        # 멈춰 있는 동안 쌓인 로그는 빠뜨리지 않아야 한다.
        late = list(events("audit", 5, now - timedelta(minutes=1))) + list(events("alert", 2, now - timedelta(minutes=2)))
        self.write("audit.jsonl", late[:5])
        self.write("alerts.jsonl", late[5:])
        self.start()
        self.wait_for(lambda: self.stored()[1] >= 7, "멈춰 있는 동안 쌓인 로그가 저장되지 않았습니다")
        time.sleep(5)
        fresh = list(events("audit", 3, datetime.now(timezone.utc)))
        self.write("audit.jsonl", fresh)
        self.wait_for(lambda: {r["id"] for r in fresh} <= set(self.call()["indexes"][1]), "새 로그가 저장되지 않았습니다")
        again = set(self.call()["indexes"][1]) - {r["id"] for r in late + fresh}
        self.assertEqual(len(again), 0, "이미 보낸 로그가 새 인덱스에 다시 저장됐습니다")

    def test_web_logs_reread_after_file_number_change(self):
        def lines(first, count):
            return [f'203.0.113.9 - - [28/Dec/2026:10:00:00 +0900] "GET /item/{first + n} HTTP/1.1" 200 5 "-" "curl/8"' for n in range(count)]

        def shipped(index):
            return sorted(entry.split("|", 2)[2] for entry in self.call()["webs"][index])

        def put(name, rows, mode="a"):
            with open(self.webs / name, mode, encoding="utf-8") as handle:
                handle.writelines(row + "\n" for row in rows)

        kept, rotated = lines(0, 300), lines(1000, 200)
        put("kept.log", kept)
        put("rotated.log", rotated)
        put("app.jsonl", ['{"request":"GET /json HTTP/1.1"}'])
        put("notes.txt", ["읽지 않는 파일"])
        shipper = self.start()
        self.wait_for(lambda: len(self.call()["webs"][0]) == 501, "웹 로그가 다 저장되지 않았습니다")
        time.sleep(12)  # 어디까지 보냈는지 적어 둘 시간
        docker("stop", "-t", "10", shipper)

        self.call("POST")
        for path in list(self.webs.iterdir()):  # 내용은 같고 파일 번호만 다른 파일로 바꾼다
            copy = path.with_name(path.name + ".copy")
            copy.write_bytes(path.read_bytes())
            copy.replace(path)
        # 멈춰 있는 동안 한 파일에는 줄이 더 쌓이고, 한 파일은 새 파일로 넘어갔다. 둘 다 빠뜨리지 않아야 한다.
        late, fresh = lines(300, 5), lines(2000, 7)
        put("kept.log", late)
        put("rotated.log", fresh, "w")
        self.start()
        self.wait_for(lambda: len(self.call()["webs"][1]) >= 12, "멈춰 있는 동안 쌓인 웹 로그가 저장되지 않았습니다")
        time.sleep(5)
        self.assertEqual(shipped(1), sorted(late + fresh), "이미 보낸 웹 로그가 다시 저장됐거나 새 로그가 빠졌습니다")

    def test_large_batch_already_stored(self):
        self.write("audit.jsonl", events("audit", 4200, datetime.now(timezone.utc) - timedelta(hours=2)))
        docker("stop", "-t", "10", self.wait_shipped(4200))
        # 기억을 잃은 수집기가 모두 다시 보내고, 서버는 이미 있다고 길게 답한다.
        self.new_state()
        before = self.call()["bulks"]
        self.start()
        self.wait_for(lambda: self.call()["bulks"] > before, "다시 보내지 않았습니다")
        time.sleep(4)
        self.call("POST")
        sent = self.call()["bulks"]
        time.sleep(20)  # 실패로 알았다면 첫 재전송은 이 안에 온다
        self.assertEqual(self.stored(), [4200, 0], "이미 저장된 묶음을 다시 보냈습니다")
        self.assertEqual(self.call()["bulks"], sent)

    def wait_shipped(self, count):
        shipper = self.start()
        self.wait_for(lambda: self.stored() == [count], "로그가 다 저장되지 않았습니다")
        return shipper


if __name__ == "__main__":
    if sys.argv[1:] == ["--serve"]:
        serve()
    elif sys.argv[1:]:
        unittest.main(verbosity=2)
    else:
        # 기다리는 시간이 대부분이라 시험마다 따로 띄워 한꺼번에 돌린다.
        names = unittest.defaultTestLoader.getTestCaseNames(LogShipper)
        runs = [subprocess.Popen([sys.executable, "-I", str(HERE), f"LogShipper.{name}"]) for name in names]
        sys.exit(max([run.wait() for run in runs]))
