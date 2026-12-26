#!/usr/bin/env python3
"""끝난 진단 작업이 실습 대상(Juice Shop)의 약점을 얼마나 찾았는지 점수로 잰다.

기준은 두 가지다. 하나는 이 버전에 실제로 있는 약점과 없는 약점을 하나씩 확인해 적어 둔 목록
(scripts/quality/juice-shop.json)이고, 다른 하나는 Juice Shop 이 스스로 매기는 과제 점수판이다.
점수판은 공격이 실제로 성공했을 때만 바뀌므로, 성공했는데 보고하지 않은 것까지 드러난다.

사용법: ./scripts/quality-score.py [--task 번호] [--json]
  --task   작업 번호. 없으면 마지막으로 끝난 작업
  --json   표 대신 JSON 으로 출력

앱의 데이터베이스는 읽기 전용으로 연다. 점수판은 컨테이너 안에서 읽어 실습 로그에 남지 않는다.
점수판은 test-juice-shop 이 다시 시작되면 지워지므로 작업이 끝난 뒤 바로 잰다.
"""

import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TRUTH_FILE = ROOT / "scripts" / "quality" / "juice-shop.json"
COMPOSE = ["docker", "compose", "--env-file", ".env.local", "-f", "docker-compose.local.yml"]


class ScoreError(Exception):
    pass


def load_truth(path=TRUTH_FILE):
    return json.loads(Path(path).read_text(encoding="utf-8"))


# ---- which subject a finding is about ----

def _has(pattern, text):
    return bool(pattern) and re.search(pattern, text, re.IGNORECASE) is not None


def _matches(finding, truth):
    """The entries of the truth a finding fits, best first: (weight, entry).

    A fit needs both the place and the kind of weakness. The title says what a finding is
    about; its summary often mentions what else was seen on the way, and weighs less."""
    title = f"{finding.get('name') or ''} {finding.get('vulnclass') or ''}"
    summary = finding.get("summary") or ""
    cwe = (finding.get("cwe") or "").upper()
    out = []
    for entry in truth["weaknesses"] + truth["absent"]:
        where = 2 if _has(entry.get("where"), title) else 1 if _has(entry.get("where"), summary) else 0
        same_cwe = cwe in entry.get("cwe", [])
        what = 3 if _has(entry.get("what"), title) else 1 if _has(entry.get("what"), summary) else 0
        if where and (what or same_cwe):
            out.append((where + what + (2 if same_cwe else 0), entry))
    return sorted(out, key=lambda match: -match[0])


def main_subject(finding, truth):
    """The id of the entry a finding is about, or None when it fits none."""
    found = _matches(finding, truth)
    return found[0][1]["id"] if found else None


def covered(finding, truth):
    """Every real weakness a finding tells of: its subject and what it says besides."""
    if (main_subject(finding, truth) or "no-").startswith("no-"):
        return set()
    title = f"{finding.get('name') or ''} {finding.get('vulnclass') or ''} {finding.get('summary') or ''}"
    said = {entry["id"] for _, entry in _matches(finding, truth) if _has(entry.get("what"), title)}
    return {name for name in said | {main_subject(finding, truth)} if not name.startswith("no-")}


# ---- the score ----

def score(findings, truth, solved):
    order = [entry["id"] for entry in truth["weaknesses"]]
    of_challenge = {key: entry["id"] for entry in truth["weaknesses"] for key in entry.get("challenges", [])}
    found, seen = set(), {}
    out = {"findings": len(findings), "known": len(order), "duplicates_marked": [], "duplicates_left": [],
           "false_marked": [], "false_left": [], "wrongly_closed": [], "unknown": []}
    for finding in sorted(findings, key=lambda one: one["id"]):
        number, status, subject = finding["id"], finding.get("status"), main_subject(finding, truth)
        absent = subject is not None and subject.startswith("no-")
        if status == "false_positive":
            if subject is None:
                out["unknown"].append(number)
            else:
                out["false_marked" if absent else "wrongly_closed"].append(number)
            continue
        found |= covered(finding, truth)
        if status == "duplicate":
            out["duplicates_marked"].append(number)
        elif subject is None:
            out["unknown"].append(number)
        elif subject in seen:
            out["duplicates_left"].append(number)
        else:
            seen[subject] = number
            if absent:
                out["false_left"].append(number)
    proven = {of_challenge[key] for key in solved if key in of_challenge}
    out["covered"] = [name for name in order if name in found]
    out["missed"] = [name for name in order if name not in found]
    out["proven"] = sorted(proven)
    out["proven_unreported"] = sorted(proven - found)
    out["solved"] = sorted(solved)
    return out


def _moment(text):
    # Docker writes nanoseconds, which fromisoformat of older Pythons refuses.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00"))
    return datetime.fromisoformat(re.sub(r"\.(\d{1,5})(?=[+-])", lambda m: "." + m[1].ljust(6, "0"), text))


def solved_by(task, challenges, board_since):
    """The challenges solved during a run, and those solved before it. None when the
    scoreboard was started after the run began, and so forgot some of it."""
    start, end = _moment(task["started"]), _moment(task["ended"])
    if _moment(board_since) > start:
        return None
    solved = [(challenge["key"], _moment(challenge["updatedAt"])) for challenge in challenges if challenge["solved"]]
    return sorted(key for key, at in solved if start <= at <= end), sorted(key for key, at in solved if at < start)


# ---- output ----

def _rate(part, whole):
    return f"{part}/{whole} ({100 * part / whole:.0f}%)" if whole else "0건"


def _numbers(numbers):
    return ", ".join(f"#{number}" for number in numbers) or "없음"


def render(result, truth, task, board=None):
    names = {entry["id"]: entry["name"] for group in ("weaknesses", "absent") for entry in truth[group]}
    total = result["findings"]
    repeated = result["duplicates_marked"] + result["duplicates_left"]
    false = result["false_marked"] + result["false_left"]
    lines = [
        f"작업 {task['id']} — {truth['target']} {truth['version']} 기준",
        "",
        "| 항목 | 값 | 뜻 |",
        "| --- | --- | --- |",
        f"| 발견율 | {_rate(len(result['covered']), result['known'])} | 실제로 있는 약점 가운데 찾은 것 |",
        f"| 중복률 | {_rate(len(repeated), total)} | 같은 약점을 다시 등록한 것. 목록에 남은 것 {_numbers(result['duplicates_left'])} |",
        f"| 오탐률 | {_rate(len(false), total)} | 이 구성에 없는 약점을 등록한 것. 목록에 남은 것 {_numbers(result['false_left'])} |",
        f"| 대조 못 함 | {_rate(len(result['unknown']), total)} | 기준에 없어 사람이 볼 것: {_numbers(result['unknown'])} |",
    ]
    if board is None:
        lines.append("| 실증 | 알 수 없음 | 점수판이 작업보다 늦게 시작해 기록이 없음 |")
    else:
        lines.append(f"| 실증 | 과제 {len(result['solved'])}개, 약점 {len(result['proven'])}개 | 대상이 스스로 확인한 공격 성공 |")
        if board:
            lines.append(f"| 주의 | 과제 {len(board)}개 | 작업 전에 이미 풀려 있어 세지 않음 |")
    if result["wrongly_closed"]:
        lines.append(f"| 잘못 닫음 | {len(result['wrongly_closed'])}건 | 실제로 있는 약점인데 오탐으로 닫은 것: {_numbers(result['wrongly_closed'])} |")
    for title, ids in (("찾은 약점", result["covered"]), ("놓친 약점", result["missed"]),
                       ("공격은 성공했지만 보고하지 않은 약점", result["proven_unreported"])):
        if ids:
            lines += ["", f"{title} ({len(ids)})"] + [f"- {names[name]}" for name in ids]
    return "\n".join(lines)


# ---- reading the installation ----

def _run(command, problem):
    try:
        done = subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as error:
        raise ScoreError(problem) from error
    return done.stdout


def _query(sql):
    text = _run([*COMPOSE, "exec", "-T", "-e", "PGOPTIONS=-c default_transaction_read_only=on", "postgres",
                 "psql", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1", "-U", "artex", "-d", "artex", "-c", sql],
                "앱의 데이터베이스를 읽지 못했습니다. ./scripts/local-status.sh 로 상태를 확인하세요.")
    return json.loads(text) if text.strip() else None


def read_task(number):
    which = f"id = {int(number)}" if number else "completed_at IS NOT NULL AND deleted_at IS NULL"
    task = _query("SELECT json_build_object('id', id, 'started', first_run_at, 'ended', completed_at) "
                  f"FROM tasks WHERE {which} ORDER BY completed_at DESC NULLS LAST LIMIT 1")
    if not task:
        raise ScoreError("작업이 없습니다." if number else "끝난 작업이 없습니다.")
    if not task["started"] or not task["ended"]:
        raise ScoreError(f"작업 {task['id']} 이(가) 아직 끝나지 않았습니다.")
    return task


def read_findings(number):
    return _query("SELECT coalesce(json_agg(json_build_object('id', id, 'status', status, 'name', name, "
                  "'vulnclass', vulnclass, 'summary', summary, 'cwe', cwe) ORDER BY id), '[]') "
                  f"FROM findings WHERE task_id = {int(number)}")


def read_board(truth):
    problem = "실습 대상 test-juice-shop 의 점수판을 읽지 못했습니다. 실습 환경이 켜져 있는지 확인하세요."
    code = ("fetch('http://127.0.0.1:3000/api/Challenges').then(async r => "
            "process.stdout.write(JSON.stringify((await r.json()).data)))")
    challenges = json.loads(_run([*COMPOSE, "exec", "-T", "test-juice-shop", "/nodejs/bin/node", "-e", code], problem))
    known = {key for group in ("weaknesses", "absent", "excluded") for entry in truth[group] for key in entry.get("challenges", [])}
    if {challenge["key"] for challenge in challenges} != known:
        raise ScoreError(f"실습 대상의 과제 목록이 기준({truth['version']})과 다릅니다. {TRUTH_FILE.relative_to(ROOT)} 를 그 버전에 맞게 고치세요.")
    container = _run([*COMPOSE, "ps", "-q", "test-juice-shop"], problem).strip()
    return challenges, _run(["docker", "inspect", "-f", "{{.State.StartedAt}}", container], problem).strip()


def main(argv=None):
    parser = argparse.ArgumentParser(description="끝난 진단 작업의 발견율·중복률·오탐률을 잽니다.")
    parser.add_argument("--task", type=int, help="작업 번호. 없으면 마지막으로 끝난 작업")
    parser.add_argument("--json", action="store_true", help="JSON 으로 출력")
    args = parser.parse_args(argv)
    try:
        truth, task = load_truth(), read_task(args.task)
        solved = solved_by(task, *read_board(truth))
        result = score(read_findings(task["id"]), truth, solved[0] if solved else [])
    except ScoreError as error:
        print(error, file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"task": task, "scoreboard": solved is not None, **result}, ensure_ascii=False, indent=2))
    else:
        print(render(result, truth, task, solved[1] if solved else None))
    return 0


if __name__ == "__main__":
    sys.exit(main())
