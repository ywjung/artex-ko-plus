"""siem-rule-noise.py: 로그를 빠짐없이 넣고, 끝나면 임시 인덱스를 지우고, 판정한 표를 바르게 센다."""

import contextlib
import gzip
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "siem-rule-noise.py"
spec = importlib.util.spec_from_file_location("siem_rule_noise", SCRIPT)
noise = importlib.util.module_from_spec(spec)
spec.loader.exec_module(noise)


class Setup:
    WEB_PIPELINE, WEB_DATASET = "practice-web-logs", "web.access"

    @staticmethod
    def web_mappings():
        return {}

    @staticmethod
    def detection_queries(_node):
        # 두 탐지기가 같은 규칙을 쓰므로 같은 규칙이 두 번 나온다.
        return [("SQL", "high", "path:sql"), ("SQL", "high", "path:sql"), ("XSS", "low", "path:xss")]


class Node:
    """부른 것을 적어 두고 정해진 답을 주는 OpenSearch."""

    def __init__(self, hits, refuse=False):
        self.hits, self.refuse, self.calls, self.sent = hits, refuse, [], []

    def call(self, method, path, body=None, ndjson=False, ok=(200, 201)):
        self.calls.append((method, path))
        if path.endswith("/_bulk"):
            docs = [json.loads(line) for line in body.splitlines()][1::2]
            self.sent += docs
            item = {"create": {"error": {"type": "bad"}}} if self.refuse else {"create": {}}
            return 200, {"errors": self.refuse, "items": [item] * len(docs)}
        if path.endswith("/_count"):
            return 200, {"count": len(self.hits)}
        if path.endswith("/_search"):
            if "aggs" in body:
                return 200, {"aggregations": {"from": {}, "to": {}, "sources": {"value": 1}}}
            start = body.get("search_after", [0])[0]
            page = self.hits[start:start + body["size"]]
            return 200, {"hits": {"hits": [{"_source": hit, "sort": [start + n + 1]} for n, hit in enumerate(page)]}}
        return 200, {}


def hit(path, status=200):
    return {"method": "GET", "path": path, "query": "a=1", "user_agent": "UA", "status": status}


class Noise(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_reads_plain_and_packed_logs_in_batches(self):
        plain, packed = self.folder / "a.log", self.folder / "b.log.gz"
        plain.write_text("one\r\n\n두 줄\n" + "x" * (noise.LONGEST_LINE + 1) + "\n", encoding="utf-8")
        with gzip.open(packed, "wt", encoding="utf-8") as file:
            file.write("three\n" * noise.BATCH_LINES)
        node = Node([])
        self.assertEqual(noise.load(node, "i", [plain, packed]), noise.BATCH_LINES + 2)
        self.assertEqual([doc["log"] for doc in node.sent[:3]], ["one", "두 줄", "three"])
        self.assertEqual(sum(path.endswith("/_bulk") for _, path in node.calls), 2)

    def test_groups_the_same_requests_over_pages(self):
        node = Node([hit("/a")] * 1500 + [hit("/b")] * 700 + [hit("/b", 404)])
        found = noise.requests(node, "i", {}, None)
        self.assertEqual([(key[1], key[4], count) for key, count in found], [("/a", "200", 1500), ("/b", "200", 700), ("/b", "404", 1)])

    def test_removes_the_index_however_it_ends(self):
        log = self.folder / "a.log"
        log.write_text("one\n", encoding="utf-8")
        for refuse in (False, True):
            node = Node([hit("/a")], refuse)
            with contextlib.suppress(SystemExit):
                summary, results = noise.measure(Setup, node, [log])
                self.assertEqual((summary["lines"], [r["rule"] for r in results]), (1, ["SQL", "XSS"]))
            made = [path for method, path in node.calls if method == "PUT"]
            self.assertEqual([path for method, path in node.calls if method == "DELETE"], made)
            # 탐지기가 보는 인덱스와 보존 정책의 이름에 걸리지 않아야 한다.
            self.assertTrue(made[0].startswith("/artex-rule-noise-"))

    def test_counts_what_a_person_judged(self):
        table = self.folder / "hits.csv"
        noise.write_csv(table, [
            {"rule": "SQL", "level": "high", "requests": [(("GET", "/a", "=1+1", "-", "200"), 3), (("GET", "/b,c", "", "", "404"), 1)]},
            {"rule": "XSS", "level": "low", "requests": [(("GET", "/d", "", "", "200"), 2)]}])
        rows = table.read_text(encoding="utf-8-sig").splitlines()
        self.assertIn("'=1+1", rows[1])  # 표 계산 프로그램에서 수식이 되지 않는다
        table.write_text("\n".join([rows[0], rows[1] + "오탐", rows[2] + " 공격 ", rows[3]]) + "\n", encoding="utf-8-sig")
        counted = noise.judged(table)
        self.assertEqual(counted, {"SQL": {"오탐": 3, "공격": 1, "": 0}, "XSS": {"오탐": 0, "공격": 0, "": 2}})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            noise.show_judged(counted)
        self.assertIn("오탐  75%  (오탐 3 · 공격 1)  SQL", out.getvalue())
        table.write_text("\n".join([rows[0], rows[1] + "아마도"]) + "\n", encoding="utf-8-sig")
        with self.assertRaises(SystemExit):
            noise.judged(table)


if __name__ == "__main__":
    unittest.main()
