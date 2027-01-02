"""실습 SIEM 탐지 규칙(lab/practice-opensearch/siem-rules/*.yml) 검사.

scripts/opensearch-setup.py 는 이 규칙을 Security Analytics(SA)에 올리고, 대시보드의 규칙·ATT&CK
패널은 SA 가 컴파일한 쿼리를 그대로 쓴다. 이 검사는 OpenSearch 없이 다음을 확인한다.

  1. 규칙 형식    pySigma 가 읽을 수 있고 파일마다 규칙이 하나다. id 와 제목이 겹치지 않고, 제목
                  접두어·수준·ATT&CK 태그가 setup 과 대시보드가 기대하는 모양이다.
  2. 필드         규칙이 쓰는 필드가 인덱스 매핑(opensearch-setup.index_mappings)에 있다. 문자열
                  비교는 keyword 필드에, 숫자 비교는 숫자 필드에 건다. 문자열 값에는 공백이 없다.
                  SA 는 값 안의 공백을 _ws_ 로 적고, keyword 필드에서는 이것을 공백으로 되돌리지
                  않아 실제 탐지기에서 그 패턴이 아무 문서와도 맞지 않는다(OpenSearch 2.19 에서
                  확인). 공백 자리에는 한 글자 와일드카드 ? 를 쓴다.
  3. 예시 이벤트  rule-events/<규칙>.json 의 positive 는 모두 걸리고 negative 는 하나도 걸리지 않는다.
                  live(실제로 보낼 요청)는 규칙마다 있고, 감사 프록시가 남길 이벤트로 바꾸면 그 규칙에
                  걸린다. 스택 통합 시험이 이 요청을 실제로 보내 탐지기에서 걸리는지 본다(live_rules.py).
  4. 샘플 데이터  setup 이 넣는 샘플 요청 가운데 규칙마다 한 건 이상 걸린다. 그래야 처음 설치한
                  대시보드의 규칙·ATT&CK 패널이 비지 않는다.

일치 판정
  규칙 해석은 pySigma 에 맡긴다. 여기서는 pySigma 가 만든 조건 트리(AND·OR·NOT·필드=값)를 따라가며
  이벤트에 대 볼 뿐이다. 모르는 노드나 값 종류가 나오면 통과시키지 않고 오류를 낸다.
  문자열 비교는 대소문자를 구분한다. SA 가 만든 쿼리는 keyword 필드에 와일드카드로 걸리고, keyword
  필드는 대소문자를 구분하기 때문이다. SA 자체의 해석은 스택 통합 시험(scripts/stack-smoke.sh)이
  실제 OpenSearch 에서 확인한다.

실행: lab/practice-opensearch/tests/run.sh (컨테이너 안에서 고정한 pySigma 를 설치해 돈다).
pySigma 가 설치된 환경이면 python3 -m unittest discover -s lab/practice-opensearch/tests 로도 돈다.
"""

import importlib.util
import json
import re
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaNumber, SigmaString, SpecialChars

import live_rules

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RULES_DIR = ROOT / "lab" / "practice-opensearch" / "siem-rules"
EVENTS_DIR = HERE / "rule-events"
TITLE_PREFIX = "ARTEX practice - "
TECHNIQUE = re.compile(r"t\d{4}(\.\d{3})?")
NUMBER_TYPES = {"byte", "short", "integer", "long", "float", "double"}
MISSING = object()


def load_setup():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("opensearch_setup", ROOT / "scripts" / "opensearch-setup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SETUP = load_setup()


def rule_files():
    # setup 과 같은 기준: 점으로 시작하는 파일(macOS 메타데이터)은 규칙이 아니다.
    return [path for path in sorted(RULES_DIR.glob("*.yml")) if not path.name.startswith(".")]


def parse(path):
    return list(SigmaCollection.from_yaml(path.read_text(encoding="utf-8")).rules)


def parsed_rules():
    """{파일 이름(확장자 제외): SigmaRule}. 읽을 수 없거나 규칙이 하나가 아닌 파일은 빠진다
    (RuleFormat 이 실패로 알린다)."""
    rules = {}
    for path in rule_files():
        try:
            found = parse(path)
        except Exception:  # noqa: BLE001 - 형식 검사가 원인을 보여 준다
            continue
        if len(found) == 1 and isinstance(found[0], SigmaRule):
            rules[path.stem] = found[0]
    return rules


RULES = parsed_rules()


def leaves(node):
    if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
        for arg in node.args:
            yield from leaves(arg)
    elif isinstance(node, ConditionFieldEqualsValueExpression):
        yield node
    else:
        raise TypeError(f"이 검사가 다루지 않는 조건 노드: {type(node).__name__}")


def rule_leaves(rule):
    for condition in rule.detection.parsed_condition:
        yield from leaves(condition.parsed)


def string_pattern(value):
    parts = []
    for part in value.s:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(part, str):
            parts.append(re.escape(part))
        else:
            raise TypeError(f"이 검사가 다루지 않는 문자열 조각: {part!r}")
    # 대소문자를 구분한다(OpenSearch keyword 필드와 같다).
    return re.compile("^" + "".join(parts) + "$", re.DOTALL)


def lookup(event, field):
    value = event
    for name in field.split("."):
        if not isinstance(value, dict) or name not in value:
            return MISSING
        value = value[name]
    return value


def leaf_matches(leaf, event):
    observed = lookup(event, leaf.field)
    if observed is MISSING or observed is None:
        return False
    if isinstance(leaf.value, SigmaString):
        # 값이 여럿이면(query_sql) 하나만 맞아도 걸린다. OpenSearch 의 keyword 필드와 같다.
        values = observed if isinstance(observed, list) else [observed]
        return any(string_pattern(leaf.value).match(str(value)) for value in values)
    if isinstance(leaf.value, SigmaNumber):
        return isinstance(observed, (int, float)) and not isinstance(observed, bool) and observed == leaf.value.number
    raise TypeError(f"이 검사가 다루지 않는 값 종류: {type(leaf.value).__name__}")


def evaluate(node, event):
    if isinstance(node, ConditionAND):
        return all(evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(evaluate(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return refuted(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return leaf_matches(node, event)
    raise TypeError(f"이 검사가 다루지 않는 조건 노드: {type(node).__name__}")


def refuted(node, event):
    """not 의 안쪽. Security Analytics 는 not 을 조건 하나하나로 내려보내고 "그 필드가 있고 값이 다르다"로 바꾼다
    (NOT x: "v" AND _exists_: x). 그래서 필드가 없는 이벤트는 not 에도 걸리지 않는다."""
    if isinstance(node, ConditionAND):
        return any(refuted(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return all(refuted(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return evaluate(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return lookup(event, node.field) not in (MISSING, None) and not leaf_matches(node, event)
    raise TypeError(f"이 검사가 다루지 않는 조건 노드: {type(node).__name__}")


def matches(rule, event):
    """규칙이 OpenSearch 에 들어간 이 이벤트에 걸리는지. 수집 파이프라인이 붙이는 정규화 필드(query_norm 등)를
    setup 과 같은 방식으로 붙여 본다(live_rules.py 가 실제 파이프라인과 같은지 확인한다)."""
    event = SETUP.with_normalized(event)
    return any(evaluate(condition.parsed, event) for condition in rule.detection.parsed_condition)


def mapped_fields(properties, prefix=""):
    fields = {}
    for name, spec in properties.items():
        if "properties" in spec:
            fields.update(mapped_fields(spec["properties"], f"{prefix}{name}."))
        else:
            fields[f"{prefix}{name}"] = spec["type"]
    return fields


def attack_tags(rule):
    tags = [str(tag) for tag in rule.tags]
    values = [tag[len("attack."):] for tag in tags if tag.startswith("attack.")]
    tactics = [v for v in values if not TECHNIQUE.fullmatch(v)]
    techniques = [v for v in values if TECHNIQUE.fullmatch(v)]
    return tactics, techniques


class RuleFormat(unittest.TestCase):
    def test_there_are_rules(self):
        self.assertTrue(rule_files(), f"규칙 파일이 없습니다: {RULES_DIR}")

    def test_every_file_is_one_sigma_rule(self):
        for path in rule_files():
            with self.subTest(rule=path.name):
                found = parse(path)
                self.assertEqual(len(found), 1, "파일마다 규칙이 하나여야 합니다")
                self.assertIsInstance(found[0], SigmaRule, "상관 규칙·필터는 setup 이 다루지 않습니다")
                self.assertIsNotNone(found[0].id, "id 가 없습니다")

    def test_ids_and_titles_are_unique(self):
        # setup 은 제목으로 SA 에 올린 규칙을 찾으므로 제목이 겹치면 한쪽이 덮인다.
        ids = [str(rule.id) for rule in RULES.values()]
        titles = [rule.title for rule in RULES.values()]
        self.assertEqual(len(ids), len(set(ids)), f"id 가 겹칩니다: {sorted(ids)}")
        self.assertEqual(len(titles), len(set(titles)), f"제목이 겹칩니다: {sorted(titles)}")

    def test_title_prefix_and_level(self):
        for name, rule in RULES.items():
            with self.subTest(rule=name):
                self.assertTrue(rule.title.startswith(TITLE_PREFIX), f"제목은 '{TITLE_PREFIX}' 로 시작해야 합니다")
                self.assertIsNotNone(rule.level, "level 이 없습니다")
                self.assertIn(rule.level.name.lower(), SETUP.LEVELS)

    def test_attack_tags_feed_the_dashboard(self):
        # 대시보드의 ATT&CK 패널은 setup.rule_attack_tags() 가 규칙 파일을 줄 단위로 읽은 결과를 쓴다.
        # 같은 결과가 나오는지 확인해, 태그를 한 줄로 적는 것 같은 형식 차이를 잡는다.
        from_setup = SETUP.rule_attack_tags()
        for name, rule in RULES.items():
            with self.subTest(rule=name):
                tactics, techniques = attack_tags(rule)
                self.assertEqual(len(tactics), 1, f"ATT&CK 전술 태그가 하나여야 합니다: {tactics}")
                self.assertIn(tactics[0], SETUP.ATTACK_TACTICS)
                self.assertEqual(len(techniques), 1, f"ATT&CK 기법 태그가 하나여야 합니다: {techniques}")
                short = rule.title[len(TITLE_PREFIX):]
                self.assertEqual(from_setup.get(short), (tactics[0], techniques[0].upper()),
                                 "setup.rule_attack_tags() 가 읽은 값이 규칙과 다릅니다")


class RuleFields(unittest.TestCase):
    def test_fields_are_mapped_with_a_matching_type(self):
        fields = mapped_fields(SETUP.index_mappings()["properties"])
        for name, rule in RULES.items():
            for leaf in rule_leaves(rule):
                with self.subTest(rule=name, field=leaf.field):
                    self.assertIn(leaf.field, fields, "인덱스 매핑에 없는 필드라 규칙이 걸리지 않습니다")
                    if isinstance(leaf.value, SigmaString):
                        self.assertEqual(fields[leaf.field], "keyword", "문자열 비교는 keyword 필드에만 겁니다")
                    elif isinstance(leaf.value, SigmaNumber):
                        self.assertIn(fields[leaf.field], NUMBER_TYPES, "숫자 비교는 숫자 필드에만 겁니다")
                    else:
                        self.fail(f"이 검사가 다루지 않는 값 종류: {type(leaf.value).__name__}")


    def test_string_values_have_no_whitespace(self):
        # 공백이 든 패턴은 이 검사의 예시 이벤트에는 걸려도 실제 탐지기에서는 걸리지 않는다(위 2번).
        for name, rule in RULES.items():
            for leaf in rule_leaves(rule):
                if not isinstance(leaf.value, SigmaString):
                    continue
                text = "".join(part for part in leaf.value.s if isinstance(part, str))
                with self.subTest(rule=name, field=leaf.field, value=text):
                    self.assertIsNone(re.search(r"\s", text), "공백 자리에는 한 글자 와일드카드 ? 를 씁니다")


class RuleEvents(unittest.TestCase):
    def test_every_rule_has_example_events(self):
        rules = {path.stem for path in rule_files()}
        events = {path.stem for path in EVENTS_DIR.glob("*.json")}
        self.assertEqual(sorted(rules - events), [], "예시 이벤트 파일(rule-events/<규칙>.json)이 없는 규칙")
        self.assertEqual(sorted(events - rules), [], "규칙 파일이 없는 예시 이벤트")

    def examples(self, kind):
        for name, rule in RULES.items():
            path = EVENTS_DIR / f"{name}.json"
            if path.exists():
                events = json.loads(path.read_text(encoding="utf-8")).get(kind, [])
                with self.subTest(rule=name):
                    self.assertTrue(events, f"{kind} 예시가 없습니다")
                yield name, rule, events

    def test_positive_events_match(self):
        for name, rule, events in self.examples("positive"):
            for event in events:
                with self.subTest(rule=name, event=event):
                    self.assertTrue(matches(rule, event), "걸려야 할 이벤트가 걸리지 않았습니다")

    def test_body_fields_are_read_from_the_proxy(self):
        fields = live_rules.recorded_fields()
        self.assertEqual(fields.get("POST /rest/user/login"), ["email"])
        self.assertNotIn("password", [name for names in fields.values() for name in names])
        # 프록시 시험(scripts/practice-audit-proxy.test.mjs)과 같은 기준: 공격처럼 보이는 값만, 비밀값은 빼고.
        self.assertEqual(live_rules.body_fields("POST", "/rest/user/login/", {"password": "' or 1=1--", "email": "a@b.c"}), "email=a@b.c")
        self.assertEqual(live_rules.body_fields("PUT", "/rest/products/1/reviews", {"message": "<script>", "author": "Kim"}), "message=<script>")
        self.assertIsNone(live_rules.body_fields("POST", "/api/Users", {"email": "a@b.c", "securityAnswer": "<x>", "new": "'"}))

    def test_every_rule_has_a_live_request(self):
        rules = {path.stem for path in rule_files()}
        self.assertEqual(sorted(rules - set(live_rules.live_requests())), [],
                         "실제로 보낼 요청(rule-events/<규칙>.json 의 live)이 없는 규칙")

    def test_live_requests_match_their_rule(self):
        titles = {path.stem: live_rules.rule_title(path) for path in rule_files()}
        for name, lives in live_rules.live_requests().items():
            for live in lives:
                with self.subTest(rule=name, live=live):
                    self.assertIn(name, RULES)
                    self.assertEqual(titles[name], RULES[name].title, "live_rules 가 읽은 제목이 규칙과 다릅니다")
                    self.assertTrue(matches(RULES[name], live_rules.audit_event(live)),
                                    "live 요청을 감사 프록시가 남길 이벤트로 바꾸면 규칙에 걸려야 합니다")

    def test_quiet_requests_do_not_match_their_rule(self):
        for name, quiet in live_rules.live_requests("quiet").items():
            for live in quiet:
                with self.subTest(rule=name, quiet=live):
                    self.assertFalse(matches(RULES[name], live_rules.audit_event(live)), "걸리면 안 되는 요청이 걸립니다")

    def test_rules_with_an_exception_send_it_for_real(self):
        # SA 가 not 을 다르게 해석하면 여기서는 알 수 없다. 예외가 있는 규칙은 실제로 보낼 quiet 가 있어야 한다.
        def negated(node):
            return isinstance(node, ConditionNOT) or any(negated(arg) for arg in getattr(node, "args", []))
        excepted = {name for name, rule in RULES.items()
                    if any(negated(condition.parsed) for condition in rule.detection.parsed_condition)}
        self.assertEqual(sorted(excepted - set(live_rules.live_requests("quiet"))), [], "quiet 요청이 없는 규칙")

    def test_negative_events_do_not_match(self):
        for name, rule, events in self.examples("negative"):
            for event in events:
                with self.subTest(rule=name, event=event):
                    self.assertFalse(matches(rule, event), "걸리면 안 되는 이벤트가 걸렸습니다")


class SqlCopies(unittest.TestCase):
    """SQL 주석을 걷어 낸 사본(query_sql 등). 주석인지는 데이터베이스와 앞뒤 글에 달려 있어, 읽는 방법에 따라 달라지면 모두 남긴다."""

    def test_ordinary_values_stay_one_string(self):
        self.assertEqual(SETUP.uncommented("q=Apple%20%20Juice&page=2"), "q=apple juice&page=2")
        self.assertEqual(SETUP.uncommented("q=red # not-a-comment"), "q=red # not-a-comment")
        self.assertEqual(SETUP.uncommented("id=1/**/or/* x */2"), "id=1 or 2")

    def test_a_line_comment_may_be_ordinary_text(self):
        # # 와 -- 는 따옴표 안이나 다른 매개변수에서는 주석이 아니다. 거기서 줄 끝까지 지우면 뒤의 공격이 함께 사라진다.
        self.assertEqual(SETUP.uncommented("x=%23&id=1/**/or/**/2&y=%0a3"), ["x= 3", "x=#&id=1 or 2&y= 3"])
        self.assertEqual(SETUP.uncommented("id=1--1/**/or/**/2%0a"), ["id=1 ", "id=1--1 or 2 "])

    def test_an_executed_comment_may_be_an_ordinary_one(self):
        # MySQL 은 /*!50000 */ 안을, MariaDB 는 /*M!100000 */ 안도 실행한다. 다른 데이터베이스나 낮은 판에서는 보통 주석이다.
        self.assertEqual(SETUP.uncommented("a/*!50000x*/b"), ["a x b", "a b"])
        self.assertEqual(SETUP.uncommented("a/*M!100000 x*/b"), ["a x b", "a b"])


class MaskedValues(unittest.TestCase):
    def test_words_a_rule_looks_for_are_no_secrets(self):
        """웹 로그의 비밀값을 가릴 때 글자와 숫자로만 된 값은 번호나 토큰으로 본다(sid=information_schema.tables).
        규칙이 그런 낱말로 찾는 공격은 목록에 적혀 있어야 가려지지 않는다."""
        words = SETUP.WEB_SECRETS["attacks"]
        for name, rule in RULES.items():
            for leaf in rule_leaves(rule):
                if not isinstance(leaf.value, SigmaString) or not re.fullmatch(r"(query|body_fields)(_norm|_sql)?", leaf.field):
                    continue
                text = "".join(part if isinstance(part, str) else " " for part in leaf.value.s).strip().lower()
                if re.fullmatch(r"[\w.:=#-]{6,}", text) and re.search("[a-z]{3}", text):
                    with self.subTest(rule=name, field=leaf.field, value=text):
                        self.assertTrue(any(word in text for word in words), "WEB_SECRETS 의 attacks 에 없는 낱말")


class SampleCoverage(unittest.TestCase):
    def test_every_rule_fires_on_sample_data(self):
        samples = list(SETUP.sample_events(datetime.now(timezone.utc)))
        for name, rule in RULES.items():
            with self.subTest(rule=name):
                hits = sum(1 for event in samples if matches(rule, event))
                self.assertGreater(hits, 0, "샘플 데이터(opensearch-setup.sample_events)에 이 규칙에 걸리는 요청이 없습니다")


if __name__ == "__main__":
    unittest.main()
