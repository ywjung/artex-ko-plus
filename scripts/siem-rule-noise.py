#!/usr/bin/env python3
"""평소 접속 로그에 탐지 규칙이 얼마나 걸리는지 잰다.

공격이 없는 로그에서 규칙에 걸린 요청은 모두 오탐이다. 이 스크립트는 접속 로그 파일을 실제 수집 파이프라인에
통과시켜, 탐지기가 쓰는 규칙으로 검색하고, 규칙마다 몇 건이 걸렸는지와 어떤 요청이 걸렸는지를 보여 준다.

  python3 scripts/siem-rule-noise.py access.log [access.log.1.gz …]
  python3 scripts/siem-rule-noise.py --csv hits.csv access.log       걸린 요청을 판정할 표로 저장한다
  python3 scripts/siem-rule-noise.py --judged hits.csv               판정을 적은 표로 오탐률을 계산한다

운영 중인 웹 서버의 로그에는 실제 공격 시도도 섞여 있다. 그러니 걸린 건수를 그대로 오탐으로 세지 않는다.
--csv 로 저장한 표의 "판정" 칸에 오탐 또는 공격이라고 적은 뒤 --judged 로 계산한다.

로그는 이 컴퓨터의 OpenSearch 에 만든 임시 인덱스에만 넣고, 끝나면(중간에 멈춰도) 인덱스를 지운다. 탐지기가
보는 인덱스가 아니므로 SIEM 화면과 탐지 결과에는 나오지 않는다. 비밀값은 파이프라인이 가린다.
"""

import argparse
import csv
import gzip
import importlib.util
import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BATCH_LINES, BATCH_BYTES = 2000, 5 << 20
LONGEST_LINE = 256 << 10  # 로그 수집기도 이보다 긴 줄은 버린다(fluent-bit.conf 의 Buffer_Max_Size)
SHOWN = 5  # 화면에 보일 요청의 수(규칙마다)
COLUMNS = ["규칙", "수준", "메서드", "경로", "쿼리", "User-Agent", "상태", "건수", "판정"]
FALSE_POSITIVE, ATTACK = "오탐", "공격"
FIELDS = ["method", "path", "query", "user_agent", "status"]


def setup_module():
    spec = importlib.util.spec_from_file_location("opensearch_setup", ROOT / "scripts" / "opensearch-setup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def lines(paths):
    """빈 줄과 너무 긴 줄을 뺀 로그 줄."""
    for path in paths:
        with (gzip.open if path.suffix == ".gz" else open)(path, "rt", encoding="utf-8", errors="replace") as file:
            for line in file:
                line = line.rstrip("\r\n")
                if line.strip() and len(line.encode()) <= LONGEST_LINE:
                    yield line


def batches(source):
    """한 번에 보낼 만큼씩 묶은 bulk 본문."""
    part, size = [], 0
    for line in source:
        part.append('{"create":{}}\n' + json.dumps({"log": line}, ensure_ascii=False) + "\n")
        size += len(part[-1].encode())
        if len(part) == BATCH_LINES or size >= BATCH_BYTES:
            yield "".join(part)
            part, size = [], 0
    if part:
        yield "".join(part)


def load(node, index, paths):
    """로그를 넣고 넣은 줄 수를 돌려준다. 하나라도 거절되면 멈춘다. 빠진 줄이 있으면 건수를 믿을 수 없다."""
    total = 0
    for body in batches(lines(paths)):
        _, result = node.call("POST", f"/{index}/_bulk", body, ndjson=True)
        if result["errors"]:
            first = next(item["create"]["error"] for item in result["items"] if "error" in item["create"])
            sys.exit(f"로그를 넣지 못했습니다: {json.dumps(first, ensure_ascii=False)[:400]}")
        total += len(result["items"])
    node.call("POST", f"/{index}/_refresh")
    return total


def matches(query):
    return {"query_string": {"query": query, "analyze_wildcard": True}}


def requests(node, index, query, limit):
    """걸린 요청을 메서드·경로·쿼리가 같은 것끼리 묶어, 많은 순서로 돌려준다."""
    found, after = {}, None
    while True:
        body = {"size": 1000, "query": query, "_source": FIELDS, "sort": [{"_doc": "asc"}]}
        if after:
            body["search_after"] = after
        _, page = node.call("POST", f"/{index}/_search", body)
        for hit in page["hits"]["hits"]:
            key = tuple(str(hit["_source"].get(name, "")) for name in FIELDS)
            found[key] = found.get(key, 0) + 1
            after = hit["sort"]
        if len(page["hits"]["hits"]) < 1000:
            break
    return sorted(found.items(), key=lambda item: (-item[1], item[0]))[:limit]


def measure(setup, node, paths):
    """(요약, 규칙마다의 결과). 인덱스는 어떻게 끝나든 지운다."""
    rules = {title: (level, query) for title, level, query in setup.detection_queries(node)}
    if not rules:
        sys.exit("탐지기에 규칙이 없습니다. ./scripts/opensearch-start.sh 를 먼저 실행하세요.")
    index = f"artex-rule-noise-{secrets.token_hex(6)}"
    node.call("PUT", f"/{index}", {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0, "refresh_interval": "-1",
                     "default_pipeline": setup.WEB_PIPELINE},
        "mappings": setup.web_mappings()})
    try:
        total = load(node, index, paths)
        count = lambda query: node.call("POST", f"/{index}/_count", {"query": query})[1]["count"]  # noqa: E731
        parsed = {"term": {"event.dataset": setup.WEB_DATASET}}
        _, times = node.call("POST", f"/{index}/_search", {"size": 0, "query": parsed, "aggs": {
            "from": {"min": {"field": "@timestamp"}}, "to": {"max": {"field": "@timestamp"}},
            "sources": {"cardinality": {"field": "source_ip"}}}})
        times = times["aggregations"]
        summary = {"lines": total, "requests": count(parsed), "sources": times["sources"]["value"],
                   "from": times["from"].get("value_as_string", ""), "to": times["to"].get("value_as_string", "")}
        results = []
        for title, (level, query) in rules.items():
            only = {"bool": {"filter": [parsed, matches(query)]}}
            results.append({"rule": title, "level": level, "hits": count(only), "requests": requests(node, index, only, None)})
        any_rule = {"bool": {"filter": [parsed], "minimum_should_match": 1, "should": [matches(q) for _, q in rules.values()]}}
        summary["hits"] = count(any_rule)
        return summary, results
    finally:
        node.call("DELETE", f"/{index}", ok=(200, 404))


def per_10k(part, whole):
    return f"{part * 10000 / whole:.1f}" if whole else "-"


def show(summary, results):
    print(f"읽은 줄 {summary['lines']:,} · 웹 요청으로 알아본 줄 {summary['requests']:,} · 출발지 IP {summary['sources']:,}개")
    if summary["requests"]:
        print(f"기간 {summary['from']} ~ {summary['to']}")
    if summary["requests"] < summary["lines"]:
        print(f"  ! {summary['lines'] - summary['requests']:,}줄은 형식을 알아보지 못해 검사하지 않았습니다.")
    print(f"규칙에 하나라도 걸린 요청 {summary['hits']:,}건 (요청 1만 건에 {per_10k(summary['hits'], summary['requests'])}건)\n")
    for result in sorted(results, key=lambda r: -r["hits"]):
        print(f"{result['hits']:>8,}건  1만 건에 {per_10k(result['hits'], summary['requests']):>6}건  [{result['level']}] {result['rule']}")
        for (method, path, query, _, status), count in result["requests"][:SHOWN]:
            print(f"            {count:>6,}  {status}  {method} {(path + ('?' + query if query else ''))[:140]}")


def cell(value):
    """표 계산 프로그램이 로그의 글을 수식으로 실행하지 않게 한다."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def write_csv(path, results):
    with open(path, "w", encoding="utf-8-sig", newline="") as file:
        table = csv.writer(file)
        table.writerow(COLUMNS)
        for result in results:
            for (method, address, query, agent, status), count in result["requests"]:
                table.writerow([result["rule"], result["level"], *map(cell, (method, address, query, agent, status)), count, ""])


def judged(path):
    """판정을 적은 표를 규칙마다 센다: {규칙: {오탐: 건수, 공격: 건수, "": 건수}}."""
    counted = {}
    with open(path, encoding="utf-8-sig", newline="") as file:
        for number, row in enumerate(csv.DictReader(file), 2):
            verdict = (row.get("판정") or "").strip()
            if verdict not in (FALSE_POSITIVE, ATTACK, ""):
                sys.exit(f"{path} {number}번째 줄의 판정은 {FALSE_POSITIVE} 또는 {ATTACK} 이어야 합니다: {verdict}")
            rule = counted.setdefault(row["규칙"], {FALSE_POSITIVE: 0, ATTACK: 0, "": 0})
            rule[verdict] += int(row["건수"])
    return counted


def show_judged(counted):
    total = {name: sum(rule[name] for rule in counted.values()) for name in (FALSE_POSITIVE, ATTACK, "")}
    for title, rule in [*sorted(counted.items(), key=lambda item: -item[1][FALSE_POSITIVE]), ("모두", total)]:
        known = rule[FALSE_POSITIVE] + rule[ATTACK]
        rate = f"{rule[FALSE_POSITIVE] * 100 / known:.0f}%" if known else "-"
        left = f" · 판정 안 함 {rule['']:,}" if rule[""] else ""
        print(f"걸린 것 가운데 오탐 {rate:>4}  (오탐 {rule[FALSE_POSITIVE]:,} · 공격 {rule[ATTACK]:,}{left})  {title}")


def main():
    parser = argparse.ArgumentParser(description="평소 접속 로그에 탐지 규칙이 얼마나 걸리는지 잰다")
    parser.add_argument("logs", nargs="*", type=Path, help="접속 로그 파일(.gz 도 됩니다)")
    parser.add_argument("--csv", type=Path, help="걸린 요청을 판정할 표로 저장할 파일")
    parser.add_argument("--judged", type=Path, help="판정을 적은 표로 오탐률을 계산한다")
    parser.add_argument("--secrets", type=Path, default=ROOT / ".local-runtime" / "practice-opensearch")
    parser.add_argument("--port", type=int, default=9201)
    args = parser.parse_args()
    if args.judged:
        show_judged(judged(args.judged))
        return
    if not args.logs:
        parser.error("접속 로그 파일을 적으세요.")
    for path in args.logs:
        if not path.is_file():
            parser.error(f"파일이 없습니다: {path}")
    if not (args.secrets / "compose.env").is_file():
        sys.exit("OpenSearch 가 준비되어 있지 않습니다. ./scripts/opensearch-start.sh 를 먼저 실행하세요.")
    setup = setup_module()
    password = setup.env_file(args.secrets / "compose.env")["PRACTICE_OS_ADMIN_PASSWORD"]
    node = setup.Node("127.0.0.1", args.port, args.secrets / "tls", "admin", password)
    node.timeout = 300
    summary, results = measure(setup, node, args.logs)
    show(summary, results)
    if args.csv:
        write_csv(args.csv, results)
        print(f"\n걸린 요청을 {args.csv} 에 저장했습니다. 판정 칸에 {FALSE_POSITIVE} 또는 {ATTACK} 이라고 적고 --judged 로 계산하세요.")


if __name__ == "__main__":
    main()
