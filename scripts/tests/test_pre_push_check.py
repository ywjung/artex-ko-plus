"""pre-push-check.sh 가 CI(ci.yml)의 go·web·repo 검사를 빠짐없이 돌리는지 확인한다.
CI 에만 검사를 더하면 로컬에서는 통과하고 올린 뒤에 실패하기 때문이다."""

from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "pre-push-check.sh"
# 검사가 아니라 준비나 뒷정리인 단계
SETUP = {"브라우저 설치", "화면 시험 기록"}


def ci_steps():
    """ci.yml 의 작업마다 이름 붙은 단계. YAML 해석기는 표준 라이브러리에 없어 들여쓰기로 읽는다."""
    jobs, job = {}, None
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for line in text.split("\njobs:\n", 1)[1].splitlines():
        if match := re.fullmatch(r"  (\w+):", line):
            job = jobs.setdefault(match[1], [])
        elif match := re.fullmatch(r"      - name: (.+)", line):
            job.append(match[1].strip())
    return jobs


class PrePushCheckTest(unittest.TestCase):
    def test_runs_every_ci_check(self):
        jobs = ci_steps()
        # publish 는 검사가 아니라 통과한 커밋의 이미지를 올리는 작업이다.
        self.assertEqual(set(jobs), {"go", "web", "repo", "advisory", "publish"}, "CI 작업이 바뀌었으면 스크립트도 맞춘다")
        checks = ", ".join(re.findall(r"check '([^']+)'", SCRIPT.read_text(encoding="utf-8"))).split(", ")
        for job in ("go", "web", "repo"):
            self.assertGreaterEqual(len(jobs[job]), 3, job)
            missing = [name for name in jobs[job] if name not in SETUP and name not in checks]
            self.assertEqual(missing, [], f"{job} 작업의 이 검사가 pre-push-check.sh 에 없음")

    def test_rejects_an_unknown_job(self):
        run = subprocess.run([SCRIPT, "all"], capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 2)
        self.assertIn("[go] [web] [repo]", run.stderr)


if __name__ == "__main__":
    unittest.main()
