"""latest 를 옮겨도 되는지(scripts/stack-test-passed.py). 고장 난 커밋 뒤에 문서만 고친 커밋이 와도 막아야 한다.

git 은 진짜를 쓰고 gh 는 가짜를 쓴다. 가짜는 부를 때마다 준비해 둔 목록을 차례로 답한다.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

GH = """#!/bin/sh
n=$(ls "$STATE" | grep -c asked); touch "$STATE/asked$n"
[ -e "$STATE/answer$n" ] || n=$((n - 1))
cat "$STATE/answer$n"
"""


class StackTestPassedTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        for folder in ("bin", "state", "repo"):
            (self.tmp / folder).mkdir()
        (self.tmp / "bin/gh").write_text(GH)
        (self.tmp / "bin/gh").chmod(0o755)
        self.git("init", "-q", "-b", "main")
        self.first, self.second, self.third = (self.commit() for _ in range(3))

    def git(self, *args):
        config = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        return subprocess.run(
            ["git", *config, *args], cwd=self.tmp / "repo", check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self):
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def check(self, commit, *answers):
        """answers: gh 를 부를 때마다의 답. 답 하나는 새것부터 늘어놓은 (커밋, 상태, 결과[, 이벤트])."""
        for n, runs in enumerate(answers):
            listed = [
                {"headSha": sha, "status": status, "conclusion": conclusion, "event": (event or ["push"])[0], "url": "https://run"}
                for sha, status, conclusion, *event in runs
            ]
            (self.tmp / f"state/answer{n}").write_text(json.dumps(listed))
        env = {**os.environ, "PATH": f"{self.tmp}/bin:{os.environ['PATH']}", "STATE": f"{self.tmp}/state", "STACK_TEST_POLL": "0"}
        return subprocess.run(
            [sys.executable, ROOT / "scripts/stack-test-passed.py", commit],
            cwd=self.tmp / "repo", env=env, capture_output=True, text=True, timeout=30,
        )

    def test_the_last_run_up_to_the_commit_decides(self):
        good, bad = "success", "failure"
        cases = {
            "its own run": (self.second, [(self.second, "completed", good), (self.first, "completed", bad)], 0),
            "an earlier run": (self.third, [(self.first, "completed", good)], 0),
            "broken before a commit without a run": (self.third, [(self.second, "completed", bad), (self.first, "completed", good)], 1),
            "a later commit is broken": (self.second, [(self.third, "completed", bad), (self.second, "completed", good)], 0),
            "stopped before it finished": (self.second, [(self.second, "completed", "cancelled"), (self.first, "completed", good)], 1),
            "someone else's main": (self.second, [(self.second, "completed", good, "pull_request"), (self.first, "completed", bad)], 1),
            "never ran": (self.second, [], 1),
            "only unknown commits": (self.second, [("0" * 40, "completed", good)], 1),
        }
        for name, (commit, runs, want) in cases.items():
            with self.subTest(name):
                run = self.check(commit, runs)
                self.assertEqual((run.returncode, run.stderr), (want, ""), run.stdout)
                self.assertEqual("::error::" in run.stdout, want == 1)
                for asked in (self.tmp / "state").iterdir():
                    asked.unlink()

    def test_waits_for_a_run_that_has_not_finished(self):
        for conclusion, want in (("success", 0), ("failure", 1)):
            with self.subTest(conclusion):
                run = self.check(
                    self.second,
                    [(self.second, "queued", "")],
                    [(self.second, "in_progress", "")],
                    [(self.second, "completed", conclusion)],
                )
                self.assertEqual((run.returncode, run.stderr), (want, ""), run.stdout)
                self.assertEqual(run.stdout.count("기다립니다"), 2)
                for asked in (self.tmp / "state").iterdir():
                    asked.unlink()


if __name__ == "__main__":
    unittest.main()
