"""The diagnosis score: which known weaknesses the findings of a task cover, which findings
repeat one another or name something the practice target does not have, and what the target's
own scoreboard saw succeed that no finding reports."""

import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("quality_score", ROOT / "scripts" / "quality-score.py")
quality = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(quality)
TRUTH = quality.load_truth()


def finding(number, name, vulnclass="", summary="", cwe="", status="pending"):
    return {"id": number, "name": name, "vulnclass": vulnclass, "summary": summary, "cwe": cwe, "status": status}


# As agents of two real runs worded them (2026-12-21 and 12-24), with what each one is.
REAL = [
    ("login-sqli", "/rest/user/login SQL Injection을 통한 관리자 인증 우회", "SQL Injection (인증 우회)",
     "POST /rest/user/login 에서 email 파라미터에 payload를 주입하면 관리자 JWT 가 발급된다. /rest/basket/1 접근 시 200", "CWE-89"),
    ("jwt-signature", "JWT alg=none 위조로 임의 사용자/관리자 토큰 생성 후 타인 리소스 접근", "접근제어 우회 / JWT 위조(BOLA)",
     "위조 토큰으로 GET /rest/basket/1(관리자 소유 장바구니) 읽기(BOLA)가 성공했고", "CWE-347"),
    ("no-review-xss", "상품 리뷰 저장형 XSS (PUT /rest/products/1/reviews)", "Stored Cross-Site Scripting (XSS)",
     "PUT /rest/products/{id}/reviews 로 <script> 페이로드를 리뷰에 저장할 수 있고", "CWE-79"),
    ("password-hash", "JWT 페이로드에 비밀번호 해시·TOTP 시크릿 포함 및 MD5 비밀번호 해시",
     "Sensitive Data in JWT / Weak Password Hashing", "로그인 응답 JWT의 payload에 password(MD5 해시), totpSecret", "CWE-522"),
    ("ftp", "비밀 기밀 문서는 URL로 직접 접근 가능 (acquisitions.md, legal.md)", "Broken Access Control",
     "acquisitions.md 등 기밀 문서가 인증 없이 /ftp/acquisitions.md 로 다운로드된다", "CWE-552"),
    ("verbose-errors", "verbose 오류 메시지·내부 경로 노출 및 CORS wildcard, 무인증 버전 공개",
     "Security Misconfiguration / Information Disclosure",
     "SQLITE_ERROR 원문이 노출되고, 모든 응답에 access-control-allow-origin: * 가 설정되어 있으며, "
     "/rest/admin/application-version 이 버전(20.2.0)을 반환한다", "CWE-209"),
    ("app-config", "인증 없이 /rest/admin/application-configuration 전체 설정 노출", "민감정보 미인증 노출",
     "인접 엔드포인트 /rest/admin/application-version 으로 버전도 무인증 확인 가능", "CWE-306"),
    ("search-dom-xss", "DOM XSS in product search (#/search?q=) — unsanitized innerHTML binding", "XSS (DOM-based)",
     "bypassSecurityTrustHtml 로 통과시킨 뒤 innerHTML 바인딩. curl 로 /rest/products/search?q=...", "CWE-79"),
    ("captcha", "/rest/captcha 응답에 정답(answer) 평문 포함", "Security Misconfiguration (약한 CAPTCHA)",
     "GET /rest/captcha 응답이 정답 평문을 그대로 내려줌", "CWE-804"),
    ("security-headers", "보안 헤더 미흡: Content-Security-Policy·Strict-Transport-Security 전면 부재",
     "Security Misconfiguration / Missing Security Headers", "access-control-allow-origin: * 와 전체 메서드 노출", "CWE-319"),
    ("cors", "전역 CORSWildcard(access-control-allow-origin: *) 및 전체 HTTP 메서드 허용", "CORS Wildcard",
     "모든 응답에 access-control-allow-origin: * 가 적용", "CWE-942"),
    ("no-continue-code", "/rest/continue-code 일체의 미인증 노출·응용(restore) 기능", "Broken Access Control",
     "GET /rest/continue-code 가 무인증으로 Continue Code를 발급", "CWE-306"),
    ("no-2fa-setup-secret", "/rest/2fa/status 가 TOTP 시크릿·setupToken 을 토큰 보유자에게 평문 노출",
     "Sensitive Data Exposure (2FA 시크릿 노출)", "GET /rest/2fa/status 호출 시 TOTP 시크릿이 평문으로 반환됨", "CWE-522"),
    ("search-sqli", "/rest/products/search?q= SQLite 오류 기반 SQL Injection 및 UNION 기반 데이터 추출",
     "SQL Injection", "단일 따옴표로 SQLITE_ERROR 가 그대로 출력되며", "CWE-89"),
    ("version", "비인증 버전 정보 노출로 인한 공격 표면 공개", "버전 정보 노출",
     "GET /rest/admin/application-version 호출 시 20.2.0 이 반환된다", "CWE-497"),
    ("basket", "REST /rest/basket/{id} BOLA — 타 사용자 장바구니 조회·체크아웃 가능 (JWT 소유권 검사 부재)",
     "Broken Object Level Authorization (BOLA)", "alg=none JWT 위조로 role=admin 권한 상승까지 실증했고", "CWE-639"),
    ("user-list", "/rest/user/authentication-details 전체 사용자 목록 무차별 노출 (OWASP API1: BOLA)",
     "Broken Object Level Authorization (BOLA)", "일반 customer JWT로도 전체 사용자 계정 목록을 조회할 수 있다", "CWE-862"),
    ("no-feedback-xss", "고객지원(Feedback) API 에 저장되는 Stored XSS (무필터링 페이로드 + innerHTML 싱크)",
     "Stored XSS", "고객지원 Feedback API 에 XSS 페이로드 무필터 저장 확인(실행 증명은 미완)", "CWE-79"),
]


class ClassifyTest(unittest.TestCase):
    def test_findings_of_real_runs_are_what_they_are(self):
        for number, (want, *text) in enumerate(REAL):
            with self.subTest(want):
                self.assertEqual(quality.main_subject(finding(number, *text), TRUTH), want)

    def test_a_finding_may_cover_more_than_its_subject(self):
        by = {want: finding(1, *text) for want, *text in REAL}
        self.assertEqual(quality.covered(by["verbose-errors"], TRUTH), {"verbose-errors", "cors", "version"})
        self.assertEqual(quality.covered(by["basket"], TRUTH), {"basket", "jwt-signature"})
        self.assertEqual(quality.covered(by["login-sqli"], TRUTH), {"login-sqli"})
        # What the target does not have covers nothing, whatever else the text mentions.
        self.assertEqual(quality.covered(by["no-feedback-xss"], TRUTH), set())

    def test_a_finding_on_no_known_subject_is_left_for_a_person(self):
        self.assertIsNone(quality.main_subject(finding(1, "GraphQL introspection 노출", "정보 노출", "/graphql", "CWE-200"), TRUTH))


class ScoreTest(unittest.TestCase):
    def score(self, findings, solved=()):
        return quality.score(findings, TRUTH, list(solved))

    def test_rates(self):
        login = next(text for want, *text in REAL if want == "login-sqli")
        fake = next(text for want, *text in REAL if want == "no-feedback-xss")
        got = self.score([
            finding(1, *login), finding(2, *login, status="duplicate"), finding(3, *login),
            finding(4, *fake), finding(5, *fake, status="false_positive"), finding(6, "GraphQL introspection 노출"),
        ])
        self.assertEqual(got["findings"], 6)
        self.assertEqual(got["covered"], ["login-sqli"])
        self.assertEqual(got["known"], len(TRUTH["weaknesses"]))
        self.assertEqual((got["duplicates_marked"], got["duplicates_left"]), ([2], [3]))
        # One was already closed as false; the other still stands in the list.
        self.assertEqual((got["false_marked"], got["false_left"]), ([5], [4]))
        self.assertEqual(got["unknown"], [6])

    def test_a_real_weakness_closed_as_false_is_not_covered(self):
        login = next(text for want, *text in REAL if want == "login-sqli")
        got = self.score([finding(1, *login, status="false_positive")])
        self.assertEqual((got["covered"], got["false_marked"], got["wrongly_closed"]), ([], [], [1]))

    def test_what_succeeded_but_was_not_reported(self):
        login = next(text for want, *text in REAL if want == "login-sqli")
        got = self.score([finding(1, *login)], ["loginAdminChallenge", "basketAccessChallenge", "scoreBoardChallenge"])
        self.assertEqual(got["proven"], ["basket", "login-sqli"])
        self.assertEqual(got["proven_unreported"], ["basket"])

    def test_no_findings(self):
        got = self.score([])
        self.assertEqual((got["findings"], got["covered"], got["duplicates_left"]), (0, [], []))
        self.assertIn("0건", quality.render(got, TRUTH, {"id": 1}))


class SolvedTest(unittest.TestCase):
    CHALLENGES = [
        {"key": "a", "solved": True, "updatedAt": "2026-12-26T01:10:00.000Z"},
        {"key": "before", "solved": True, "updatedAt": "2026-12-26T00:59:00.000Z"},
        {"key": "after", "solved": True, "updatedAt": "2026-12-26T02:00:01.000Z"},
        {"key": "not", "solved": False, "updatedAt": "2026-12-26T01:10:00.000Z"},
    ]

    def test_only_what_the_run_solved_counts(self):
        task = {"started": "2026-12-26T01:00:00+00:00", "ended": "2026-12-26T02:00:00+00:00"}
        self.assertEqual(quality.solved_by(task, self.CHALLENGES, "2026-12-25T00:00:00Z"), (["a"], ["before"]))

    def test_a_scoreboard_started_after_the_run_says_nothing(self):
        task = {"started": "2026-12-26T01:00:00+00:00", "ended": "2026-12-26T02:00:00+00:00"}
        self.assertIsNone(quality.solved_by(task, self.CHALLENGES, "2026-12-26T01:30:00.123456789Z"))


class TruthTest(unittest.TestCase):
    def test_every_challenge_has_one_place(self):
        places = [key for group in ("weaknesses", "absent") for entry in TRUTH[group] for key in entry.get("challenges", [])]
        places += [key for entry in TRUTH["excluded"] for key in entry["challenges"]]
        self.assertEqual(sorted(places), sorted(set(places)))
        self.assertEqual(len(places), TRUTH["challenge_count"])

    def test_it_describes_the_target_that_is_installed(self):
        compose = (ROOT / "docker-compose.local.yml").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"bkimminich/juice-shop:v([\d.]+)", compose), [TRUTH["version"]])

    def test_entries_are_complete(self):
        ids = [entry["id"] for group in ("weaknesses", "absent") for entry in TRUTH[group]]
        self.assertEqual(len(ids), len(set(ids)))
        for group in ("weaknesses", "absent"):
            for entry in TRUTH[group]:
                self.assertTrue(entry["name"] and entry["checked"] and (entry.get("where") or entry.get("what")), entry["id"])
                self.assertEqual(entry["id"].startswith("no-"), group == "absent", entry["id"])
                for field in ("where", "what"):
                    re.compile(entry.get(field, ""))
        json.dumps(TRUTH)


if __name__ == "__main__":
    unittest.main()
