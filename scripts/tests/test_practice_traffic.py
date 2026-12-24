"""The practice traffic generator: its plan crosses the SIEM's anomaly
thresholds, its sources stay in the documentation ranges, and it checks that
the audit proxy believes X-Forwarded-For before sending."""

import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import random
import re
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


traffic = load("practice-traffic")
sectest = load("practice-sectest")

GO_ANOMALY = (ROOT / "securitysource" / "opensearch_anomaly.go").read_text()
GO_LOGINS = (ROOT / "securitysource" / "opensearch_logins.go").read_text()


def go_const(name, source=GO_ANOMALY):
    return float(re.search(rf"^\s*{name}\s*=\s*([0-9.]+)", source, re.M).group(1))


def by_role(reqs, role):
    return [r for r in reqs if r.role == role]


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.reqs = traffic.plan(random.Random(3), 10, 3)

    def test_thresholds_match_the_siem(self):
        self.assertEqual(traffic.AUTH_MIN, go_const("anomalyAuthMin"))
        self.assertEqual(traffic.SCAN_PATHS, go_const("anomalyScanPaths"))
        self.assertEqual(traffic.SCAN_CLIENT, go_const("anomalyScanClient"))
        self.assertEqual(traffic.SCAN_RATIO, go_const("anomalyScanRatio"))
        self.assertEqual(traffic.ACCOUNT_SOURCES, go_const("loginSourcesMin", GO_LOGINS))
        self.assertEqual(traffic.SPRAY_ACCOUNTS, go_const("loginAccountsMin", GO_LOGINS))

    def test_brute_force_crosses_the_auth_threshold(self):
        logins = by_role(self.reqs, "로그인 대입")
        self.assertGreaterEqual(len(logins), traffic.AUTH_MIN)
        self.assertEqual({(r.method, r.path) for r in logins}, {("POST", "/rest/user/login")})
        self.assertEqual(len({r.source for r in logins}), 1)

    def test_spread_logins_show_only_by_account(self):
        ring = by_role(self.reqs, "계정 집중")
        self.assertEqual({r.body["email"] for r in ring}, {traffic.TARGET_EMAIL})
        self.assertGreaterEqual(len(ring), traffic.AUTH_MIN)
        per_source = [sum(r.source == s for r in ring) for s in {r.source for r in ring}]
        self.assertGreaterEqual(len(per_source), traffic.ACCOUNT_SOURCES)
        spray = by_role(self.reqs, "계정 훑기")
        self.assertEqual(len({r.source for r in spray}), 1)
        self.assertGreaterEqual(len({r.body["email"] for r in spray}), traffic.SPRAY_ACCOUNTS)
        # Counted by address alone, neither is repeated authentication failures.
        self.assertLess(max(*per_source, len(spray)), traffic.AUTH_MIN)

    def test_scan_crosses_the_scan_threshold(self):
        scan = by_role(self.reqs, "경로 탐색")
        paths = {r.path for r in scan}
        self.assertGreaterEqual(len(paths), traffic.SCAN_PATHS)
        # Juice Shop answers these four; every other scanned path is a 403 or 404.
        found = {"/ftp", "/encryptionkeys", "/support/logs", "/metrics"}
        client = [p for p in paths if p not in found]
        self.assertTrue(found <= paths)
        self.assertGreaterEqual(len(client), traffic.SCAN_CLIENT)
        self.assertGreaterEqual(len(client), len(scan) * traffic.SCAN_RATIO)
        # 403s count as auth failures: the scanner alone must not look like a brute force.
        forbidden = [p for p in client if p.startswith("/ftp/")]
        self.assertLess(len(forbidden), traffic.AUTH_MIN)

    def test_only_the_tools_announce_a_tool(self):
        tools = re.search(r"var anomalyTools = \[\]string\{(.*?)\}", GO_ANOMALY, re.S).group(1)
        tools = re.findall(r'"([^"]+)"', tools)
        def tool(ua):
            return any(t in ua.lower() for t in tools)
        self.assertTrue(tool(traffic.SQLMAP_UA))
        self.assertTrue(tool(traffic.NUCLEI_UA))
        for ua in [traffic.SCANNER_UA, traffic.STUFFER_UA, *traffic.BROWSERS]:
            self.assertFalse(tool(ua), ua)

    def test_sources_are_documentation_addresses(self):
        roles = {}
        for r in self.reqs:
            roles.setdefault(r.source, set()).add(r.role)
        self.assertEqual(len(roles), 10 + 5 + traffic.ACCOUNT_ATTACKERS)
        self.assertTrue(all(len(v) == 1 for v in roles.values()), "one role per source")
        sample = set(re.findall(r'"((?:\d{1,3}\.){3}\d{1,3})"',
                                (ROOT / "scripts" / "opensearch-setup.py").read_text()))
        sample = {ip for ip in sample if any(ipaddress.ip_address(ip) in net for net in traffic.DOC_NETS)}
        self.assertEqual(traffic.SAMPLE_IPS, sample, "the sample data's addresses changed")
        v6 = 0
        for source in roles:
            addr = ipaddress.ip_address(source)
            if addr.version == 6:
                v6 += 1
                self.assertIn(addr, traffic.DOC_NET6)
            else:
                self.assertTrue(any(addr in net for net in traffic.DOC_NETS), source)
            self.assertNotIn(source, traffic.SAMPLE_IPS)
            self.assertNotEqual(source, traffic.PROBE_IP)
        self.assertEqual(v6, 1)

    def test_timing(self):
        self.assertEqual([r.at for r in self.reqs], sorted(r.at for r in self.reqs))
        self.assertTrue(all(0 <= r.at <= 180 for r in self.reqs))
        self.assertGreater(self.reqs[-1].at, 60, "spread over the span, not sent at once")
        burst = traffic.plan(random.Random(3), 10, 0)
        self.assertTrue(all(r.at == 0 for r in burst))

    def test_seed_repeats_the_run(self):
        self.assertEqual(traffic.plan(random.Random(9), 5, 1), traffic.plan(random.Random(9), 5, 1))
        self.assertNotEqual(traffic.plan(random.Random(9), 5, 1), traffic.plan(random.Random(10), 5, 1))


class TargetTests(unittest.TestCase):
    def test_local_targets_only(self):
        self.assertEqual(traffic.local_target("http://127.0.0.1:3000/"), "http://127.0.0.1:3000")
        self.assertEqual(traffic.local_target("http://10.0.0.5:3000"), "http://10.0.0.5:3000")
        for url in ("http://8.8.8.8", "ftp://127.0.0.1", "127.0.0.1:3000"):
            with self.assertRaises(ValueError, msg=url):
                traffic.local_target(url)


class FakeProxy(BaseHTTPRequestHandler):
    """Writes an audit record the way the practice proxy does, believing
    X-Forwarded-For only when told to."""
    trust = False
    log = None

    def do_GET(self):
        source = self.headers["X-Forwarded-For"] if self.trust else self.client_address[0]
        record = {"path": self.path, "user_agent": self.headers["User-Agent"], "source_ip": source}
        if self.log:
            with open(self.log, "a") as f:
                f.write(json.dumps(record) + "\n")
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"[]")

    def log_message(self, *args):
        pass


class TrustTests(unittest.TestCase):
    def serve(self, trust, log):
        handler = type("Proxy", (FakeProxy,), {"trust": trust, "log": log})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def test_reads_the_probe_from_the_audit_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            log.write_text('{"user_agent": "earlier"}\n')
            self.assertTrue(traffic.trusted(self.serve(True, log), "run-a", 5, log=log, wait=2))
            self.assertFalse(traffic.trusted(self.serve(False, log), "run-b", 5, log=log, wait=2))

    def test_unknown_without_the_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "audit.jsonl"
            self.assertIsNone(traffic.trusted(self.serve(True, None), "run-c", 5, log=missing, wait=0.5))
            missing.write_text("")
            self.assertIsNone(traffic.trusted(self.serve(True, None), "run-d", 5, log=missing, wait=0.5))


    def test_does_not_fill_the_logs_of_another_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            log.write_text("")
            sent = []
            # The target answers but writes its records somewhere else.
            with mock.patch.object(traffic, "AUDIT_LOG", log), \
                    mock.patch.object(traffic, "trusted", return_value=None), \
                    mock.patch.object(traffic, "send", side_effect=lambda *a: sent.append(a) or 200), \
                    mock.patch("sys.argv", ["practice-traffic.py", "--minutes", "0"]), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as stop:
                    traffic.main()
            self.assertEqual((stop.exception.code, sent), (3, []))
            self.assertIn("다른 설치", err.getvalue())

    def test_the_default_target_follows_this_installation(self):
        for script in (traffic, sectest):
            with self.subTest(script=script.__name__), tempfile.TemporaryDirectory() as tmp:
                env = Path(tmp) / ".env.local"
                self.assertEqual(script.practice_port({}, env), "3000")
                env.write_text("ARTEX_PRACTICE_PORT=3000\nARTEX_PRACTICE_PORT='3001'  # 옮김\n")
                self.assertEqual(script.practice_port({}, env), "3001")
                self.assertEqual(script.practice_port({"ARTEX_PRACTICE_PORT": "3002"}, env), "3002")


class SignalTests(unittest.TestCase):
    def test_warns_when_responses_fall_short(self):
        reqs = traffic.plan(random.Random(5), 2, 0)
        ok = [403 if r.role in ("로그인 대입", "계정 집중", "계정 훑기", "경로 탐색") else 200 for r in reqs]
        # A target that serves its app page for every path gives the scan nothing.
        flat = [200] * len(reqs)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(traffic.check_signals(traffic.table(reqs, ok)), [])
            warnings = traffic.check_signals(traffic.table(reqs, flat))
        self.assertEqual(len(warnings), 4)


if __name__ == "__main__":
    unittest.main()
