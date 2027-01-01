"""opensearch-setup.py 의 siem(): 규칙이 바뀌면 지금 탐지기를 지우지 않고 물러나게 해서
그 탐지 결과가 계속 조회되게 한다. Security Analytics API 를 흉내 낸 가짜 노드로 확인한다."""

from datetime import datetime, timedelta, timezone
import importlib.util
import itertools
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("opensearch_setup", ROOT / "scripts" / "opensearch-setup.py")
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)
SAP = setup.SAP


class FakeSecurityAnalytics:
    """규칙·탐지기 저장소만 흉내 낸다. 쓰는 탐지기가 있는 규칙은 forced 없이 지울 수 없고,
    forced 로 지우면 실제처럼 그 탐지기의 규칙 목록에서도 빠진다."""

    def __init__(self):
        self.ids = (f"id{n}" for n in itertools.count(1))
        self.logtypes, self.rules, self.detectors, self.calls = [], {}, {}, []

    def call(self, method, path, body=None, ndjson=False, ok=(200, 201)):
        self.calls.append((method, path))
        route = path.split("?")[0]
        if route == f"{SAP}/logtype/_search":
            return 200, {"hits": {"hits": [{"_id": n} for n in self.logtypes]}}
        if route == f"{SAP}/logtype":
            self.logtypes.append(body["name"])
            return 201, {}
        if route == f"{SAP}/rules/_search":
            return 200, {"hits": {"hits": [{"_id": i, "_source": dict(r)} for i, r in self.rules.items()]}}
        if route == f"{SAP}/rules" and method == "POST":
            rule_id = next(self.ids)
            title = next(line.split(":", 1)[1].strip() for line in body.splitlines() if line.startswith("title:"))
            level = next(line.split(":", 1)[1].strip() for line in body.splitlines() if line.startswith("level:"))
            self.rules[rule_id] = {"title": title, "rule": body, "level": level, "queries": [{"value": f"q-{rule_id}"}]}
            return 201, {"_id": rule_id}
        if route.startswith(f"{SAP}/rules/") and method == "DELETE":
            rule_id = route.rsplit("/", 1)[1]
            users = [d for d in self.detectors.values() if rule_id in self.rule_ids(d)]
            if users and "forced=true" not in path:
                raise AssertionError(f"rule {rule_id} is used by a detector")
            for detector in users:
                detector["inputs"][0]["detector_input"]["custom_rules"] = [
                    r for r in detector["inputs"][0]["detector_input"]["custom_rules"] if r["id"] != rule_id]
            self.rules.pop(rule_id, None)
            return 200, {}
        if route == f"{SAP}/detectors/_search":
            return 200, {"hits": {"hits": [{"_id": i, "_source": d} for i, d in self.detectors.items()]}}
        if route == f"{SAP}/detectors" and method == "POST":
            self.check_rules(body)
            detector_id = next(self.ids)
            self.detectors[detector_id] = body
            return 201, {"_id": detector_id}
        if route.startswith(f"{SAP}/detectors/") and method == "PUT":
            self.check_rules(body)
            self.detectors[route.rsplit("/", 1)[1]] = body
            return 200, {}
        if route.startswith(f"{SAP}/detectors/") and method == "DELETE":
            self.detectors.pop(route.rsplit("/", 1)[1], None)
            return 200, {}
        raise AssertionError(f"unexpected call {method} {path}")

    def check_rules(self, detector):
        for rule_id in self.rule_ids(detector):
            assert rule_id in self.rules, f"detector names a missing rule {rule_id}"

    @staticmethod
    def rule_ids(detector):
        return [r["id"] for r in detector["inputs"][0]["detector_input"]["custom_rules"]]

    def named(self, prefix):
        return {i: d for i, d in self.detectors.items() if d["name"].startswith(prefix)}

    def active(self, alias=None):
        """지금 탐지기들 {ID: 탐지기}. 별칭마다 한 벌이고, 규칙이 많으면 여러 개로 나뉜다."""
        found = {i: d for i, d in self.detectors.items() if not d["name"].startswith(setup.RETIRED_PREFIX)}
        sets = {a: {i: d for i, d in found.items() if d["inputs"][0]["detector_input"]["indices"] == [a]} for a in setup.WATCHED}
        assert sum(map(len, sets.values())) == len(found), "보는 별칭이 하나가 아닌 탐지기가 있습니다"
        for a, own in sets.items():
            names = [d["name"] for d in own.values()]
            assert names == [setup.detector_name(n, a) for n in range(len(names))] and names, names
        rules = [sorted(r for d in own.values() for r in self.rule_ids(d)) for own in sets.values()]
        assert rules.count(rules[0]) == len(rules), "별칭마다 규칙이 다릅니다"
        return found if alias is None else sets[alias]

    def active_rules(self):
        return [rule_id for d in self.active(setup.LIVE_ALIAS).values() for rule_id in self.rule_ids(d)]


class RetireInsteadOfDelete(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.rules_dir = self.tmp / "siem-rules"
        shutil.copytree(setup.RULES_DIR, self.rules_dir)
        self.saved = setup.RULES_DIR
        setup.RULES_DIR = self.rules_dir
        self.addCleanup(setattr, setup, "RULES_DIR", self.saved)
        self.sa = FakeSecurityAnalytics()
        self.clock = datetime(2026, 12, 22, 6, 0, tzinfo=timezone.utc)
        self.count = len(list(self.rules_dir.glob("*.yml")))

    def run_setup(self, **kw):
        self.clock += timedelta(minutes=1)
        return setup.siem(self.sa, now=self.clock, **kw)

    def change(self, name="sql_injection.yml", note="x"):
        path = self.rules_dir / name
        path.write_text(path.read_text(encoding="utf-8") + f"# {note}\n", encoding="utf-8")

    def test_first_run_creates_rules_and_enabled_detectors(self):
        self.assertEqual(self.run_setup(), self.count)
        for detector in self.sa.active().values():
            self.assertTrue(detector["enabled"])
        self.assertEqual(sorted(self.sa.active_rules()), sorted(self.sa.rules))
        self.assertEqual(self.sa.named(setup.RETIRED_PREFIX), {})

    def test_unchanged_rules_change_nothing(self):
        self.run_setup()
        before = (dict(self.sa.rules), {i: d["name"] for i, d in self.sa.detectors.items()})
        self.sa.calls.clear()
        self.assertEqual(self.run_setup(), self.count)
        self.assertEqual((dict(self.sa.rules), {i: d["name"] for i, d in self.sa.detectors.items()}), before)
        self.assertFalse([c for c in self.sa.calls if c[0] in ("PUT", "DELETE") or c[1].endswith("/detectors")])

    def keep_rules(self, count):
        """규칙 파일을 count 개만 남긴다."""
        for path in sorted(self.rules_dir.glob("*.yml"))[count:]:
            path.unlink()
        self.count = count

    def add_rules(self, count):
        text = (self.rules_dir / "ftp_directory_access.yml").read_text(encoding="utf-8")
        for n in range(count):
            (self.rules_dir / f"zz_added_{n:02}.yml").write_text(
                text.replace("FTP directory access", f"Added {n:02}"), encoding="utf-8")
        self.count += count

    def sizes(self):
        return [len(self.sa.rule_ids(d)) for d in self.sa.active(setup.LIVE_ALIAS).values()]

    def test_a_changed_rule_retires_the_detector_with_its_rules(self):
        self.keep_rules(setup.RULES_PER_DETECTOR)
        self.run_setup()
        old_ids = list(self.sa.active())
        (old_id, old), = self.sa.active(setup.LIVE_ALIAS).items()
        old_rules = self.sa.rule_ids(old)
        self.change("ftp_directory_access.yml")
        self.run_setup()
        retired = self.sa.named(setup.RETIRED_PREFIX)
        self.assertEqual(list(retired), old_ids)  # 별칭마다 하나씩 함께 물러난다
        self.assertFalse(retired[old_id]["enabled"])
        self.assertEqual(sorted(d["name"] for d in retired.values()),
                         [setup.RETIRED_PREFIX + "20261222-060200-1", setup.RETIRED_PREFIX + "20261222-060200-2"])
        # The retired detector keeps every rule it had, so its findings stay readable.
        self.assertEqual(self.sa.rule_ids(retired[old_id]), old_rules)
        self.assertTrue(set(old_rules) <= set(self.sa.rules))
        (new_id, new), = self.sa.active(setup.LIVE_ALIAS).items()
        self.assertNotEqual(new_id, old_id)
        self.assertTrue(new["enabled"])
        # Unchanged rules are shared; only the changed one is a new document.
        self.assertEqual(len(set(self.sa.rule_ids(new)) - set(old_rules)), 1)
        self.assertEqual(len(self.sa.rules), self.count + 1)

    def test_no_detector_holds_more_rules_than_one_run_reports(self):
        # 탐지기는 한 번 돌 때 걸린 규칙을 10개까지만 돌려받는다. 넘으면 나머지 규칙의 탐지 결과가 조용히 빠진다.
        self.assertEqual(setup.RULES_PER_DETECTOR, 10)
        self.keep_rules(10)
        self.run_setup()
        self.assertEqual(self.sizes(), [10])
        self.add_rules(11)
        self.assertEqual(self.run_setup(), 21)
        self.assertEqual(self.sizes(), [10, 10, 1])
        self.assertEqual(len(set(self.sa.active_rules())), 21)
        self.assertEqual([d["name"] for d in self.sa.active(setup.LIVE_ALIAS).values()],
                         [setup.DETECTOR, setup.DETECTOR + "-2", setup.DETECTOR + "-3"])
        self.assertEqual(len(setup.current_rules(self.sa)), 21)
        # 그대로 다시 실행하면 바꾸지 않고, 한 탐지기에 규칙이 너무 많으면(예전 스크립트가 만든 것) 나눈다.
        before = set(self.sa.active())
        self.run_setup()
        self.assertEqual(set(self.sa.active()), before)
        rules = self.sa.active_rules()
        self.sa.detectors = {"wide": setup.detector_body(setup.DETECTOR, rules)}
        self.run_setup()
        self.assertEqual(self.sizes(), [10, 10, 1])
        self.assertEqual(list(self.sa.named(setup.RETIRED_PREFIX)), ["wide"])

    def test_detectors_from_before_web_logs_are_replaced(self):
        # 웹 로그를 보기 전의 설치: 감사 로그의 탐지기만 있다. 규칙이 그대로여도 웹 로그의 탐지기가 생겨야 한다.
        self.run_setup()
        for detector_id in self.sa.active(setup.WEB_ALIAS):
            del self.sa.detectors[detector_id]
        self.run_setup()
        self.assertTrue(self.sa.active(setup.WEB_ALIAS))
        self.assertTrue(self.sa.named(setup.RETIRED_PREFIX))

    def test_only_the_latest_retired_detectors_are_kept(self):
        self.run_setup()
        for n in range(setup.RETIRED_KEEP + 2):
            self.change(note=str(n))
            self.run_setup()
        # 함께 물러난 탐지기(이름의 시각이 같다)는 함께 남거나 함께 지워진다.
        changes = {}
        for detector in self.sa.named(setup.RETIRED_PREFIX).values():
            changes.setdefault(setup.retired_at({"_source": detector}), []).extend(self.sa.rule_ids(detector))
        self.assertEqual(sorted(changes), [f"20261222-06{n:02}00" for n in range(4, 4 + setup.RETIRED_KEEP)])
        # No rule is left that no detector uses, and every kept change still has all its rules.
        self.assertEqual(set(self.sa.rules), set(self.sa.active_rules()).union(*changes.values()))
        for rules in changes.values():
            self.assertEqual(len(rules), self.count * len(setup.WATCHED))

    def test_a_removed_rule_file_stays_while_a_retired_detector_uses_it(self):
        self.run_setup()
        (self.rules_dir / "ftp_directory_access.yml").unlink()
        self.assertEqual(self.run_setup(), self.count - 1)
        titles = [r["title"] for r in self.sa.rules.values()]
        self.assertIn("ARTEX practice - FTP directory access", titles)
        self.assertNotIn("ARTEX practice - FTP directory access",
                         [self.sa.rules[i]["title"] for i in self.sa.active_rules()])

    def test_renew_retires_even_when_rules_are_the_same(self):
        self.run_setup()
        old = list(self.sa.active())
        self.run_setup(renew=True)
        self.assertEqual(list(self.sa.named(setup.RETIRED_PREFIX)), old)
        self.assertEqual(len(self.sa.rules), self.count)

    def test_dashboard_queries_come_from_the_current_detectors_only(self):
        self.run_setup()
        self.change()
        self.run_setup()
        queries = setup.detection_queries(self.sa)
        self.assertEqual(len(queries), self.count)
        self.assertEqual(sorted(q for _, _, q in queries), sorted(f"q-{i}" for i in self.sa.active_rules()))


class RulesFile(unittest.TestCase):
    """앱이 지난 로그를 다시 검사할 때 읽는 규칙 파일: 지금 탐지기의 규칙만, 탐지기가 쓰는 쿼리 그대로."""

    def test_current_rules_only(self):
        node = FakeSecurityAnalytics()
        setup.siem(node)
        rule_id = next(iter(node.rules))
        node.rules[rule_id]["aggregationQueries"] = [{"value": "{}"}]
        node.rules[rule_id]["tags"] = [{"value": "attack.t1190"}]
        node.rules[rule_id]["description"] = "무엇을 찾는지"
        node.rules[rule_id]["false_positives"] = [{"value": "점검"}]
        node.rules["stale"] = {"title": "예전 판", "level": "low", "queries": [{"value": "a: b"}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "practice-rules" / "rules.json"
            for _ in range(2):  # 다시 실행해도 같은 파일로 바꿔 넣는다
                setup.write_rules_file(path, setup.current_rules(node))
            rules = {r["id"]: r for r in json.loads(path.read_text())["rules"]}
            self.assertEqual([p.name for p in path.parent.iterdir()], ["rules.json"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        self.assertEqual(set(rules), set(node.rules) - {"stale"})
        self.assertEqual(rules[rule_id], {"id": rule_id, "title": node.rules[rule_id]["title"], "level": node.rules[rule_id]["level"],
                                          "tags": ["attack.t1190"], "query": f"q-{rule_id}", "aggregation": True,
                                          "description": "무엇을 찾는지", "false_positives": ["점검"]})


class Mappings(unittest.TestCase):
    """규칙이 읽는 필드는 새 인덱스와 지금 쓰는 인덱스의 매핑에 모두 있어야 한다. 매핑에 없는 필드를 쓰는 규칙은
    실제 탐지기에서 통째로 빠지는데(2.19.9 에서 확인), 검색으로 보면 걸리는 것처럼 보인다."""

    class Node:
        def __init__(self):
            self.puts = []

        def call(self, method, path, body=None, ndjson=False, ok=(200, 201)):
            if method == "PUT" and body:
                self.puts.append((path, body))
            alias = path.rsplit("/", 1)[1]
            return 200, {f"{alias}-2026.12.22-000001": {"aliases": {alias: {"is_write_index": True}}}}

    def setUp(self):
        node = self.Node()
        setup.templates(node)
        self.current = {}
        for path, body in node.puts:
            if path.endswith("/_mapping"):
                self.current.setdefault(path.split("/")[1], {}).update(body["properties"])
        self.fresh = {body["index_patterns"][0]: body["template"]["mappings"]["properties"]
                      for path, body in node.puts if path.startswith("/_index_template/")}

    def test_every_copy_is_mapped_in_new_and_current_indexes(self):
        copies = {field for copy in (setup.NORMALIZED, setup.UNCOMMENTED) for field in copy.values()}
        self.assertEqual(len(copies), 6)
        for pattern in ("practice-juice-shop-*", "practice-web-logs-*"):
            self.assertLessEqual(copies, set(self.fresh[pattern]), pattern)
            self.assertLessEqual(copies, set(self.current[pattern]), pattern)

    def test_a_value_that_is_no_address_does_not_refuse_a_web_log(self):
        # 색인이 거절하면 수집기가 그 줄을 끝없이 다시 보낸다.
        for properties in (self.fresh["practice-web-logs-*"], self.current["practice-web-logs-*"]):
            self.assertEqual(properties["source_ip"], {"type": "ip", "ignore_malformed": True})


if __name__ == "__main__":
    unittest.main()
