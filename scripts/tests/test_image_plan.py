"""공개 이미지를 무엇으로 만들고 어떤 이름을 붙일지(scripts/image-plan.sh).

git 은 진짜를 쓴다. curl 은 가짜로, 지금 공개된 latest 의 커밋과 OS 패키지를 받은 주를 환경 변수에서 읽어 답한다.
이번 주는 ARTEX_OS_WEEK 로 정한다.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

CURL = """#!/bin/sh
[ -n "$LATEST" ] || exit 6
case "$*" in
  *ghcr.io/token*) printf '{"token":"t0ken"}' ;;
  *) printf '{"annotations": {\\n "io.github.ywjung.artex.os-packages": "%s",\\n "org.opencontainers.image.revision": "%s"\\n}}' "$LATEST_OS" "$LATEST" ;;
esac
"""


class ImagePlanTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        for folder in ("bin", "repo/scripts"):
            (self.tmp / folder).mkdir(parents=True)
        curl = self.tmp / "bin/curl"
        curl.write_text(CURL)
        curl.chmod(0o755)
        for name in ("image-plan.sh", "local-env.sh", "prebuilt-image.sh"):
            shutil.copy(ROOT / "scripts" / name, self.repo / "scripts")
        self.git("init", "-q")
        self.old, self.good, self.new = self.commit(), self.commit(), self.commit()

    def git(self, *args):
        config = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        return subprocess.run(
            ["git", *config, *args], cwd=self.repo, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self):
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def plan(self, *args, latest="", os_week="", week="2026-53"):
        env = {"PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}", "HOME": str(self.tmp)}
        env.update(LATEST=latest, LATEST_OS=os_week, ARTEX_OS_WEEK=week)
        return subprocess.run(
            ["sh", "scripts/image-plan.sh", *args], cwd=self.repo, env=env, capture_output=True, text=True, timeout=30
        )

    def built(self, *args, **latest):
        run = self.plan("build", *args, **latest)
        self.assertEqual(run.returncode, 0, run.stderr)
        plan = dict(line.split("=", 1) for line in run.stdout.splitlines())
        self.assertEqual(set(plan), {"commit", "os"})
        return plan["commit"], plan["os"]

    def test_a_new_commit_reuses_the_packages_of_this_week(self):
        for published, wanted in (
            ("2026-53", "2026-53"),
            ("2026-53.2", "2026-53.2"),  # 이번 주에 한 번 더 받은 것
            ("2026-52.3", "2026-53"),  # 지난주 것
            ("", "2026-53"),  # 언제 받았는지 적혀 있지 않은 예전 이미지
        ):
            with self.subTest(published=published):
                self.assertEqual(self.built("push", self.new, latest=self.good, os_week=published), (self.new, wanted))
        # 저장소에 닿지 못해도 새 커밋의 이미지는 만든다.
        self.assertEqual(self.built("push", self.new), (self.new, "2026-53"))

    def test_every_week_the_last_good_commit_gets_new_packages(self):
        self.assertEqual(self.built("schedule", latest=self.good, os_week="2026-52"), (self.good, "2026-53"))
        self.assertEqual(self.built("schedule", latest=self.good), (self.good, "2026-53"))
        # 이번 주에 올라온 커밋이 이미 받았으면 또 만들지 않는다. 받는 사람이 500 MB 를 다시 내려받게 된다.
        for published in ("2026-53", "2026-53.2"):
            self.assertEqual(self.built("schedule", latest=self.good, os_week=published)[0], "")

    def test_by_hand_it_is_always_made_again(self):
        for published, wanted in (("2026-52", "2026-53"), ("2026-53", "2026-53.2"), ("2026-53.9", "2026-53.10")):
            with self.subTest(published=published):
                self.assertEqual(
                    self.built("workflow_dispatch", latest=self.good, os_week=published), (self.good, wanted)
                )

    def test_nothing_is_rebuilt_without_knowing_the_last_good_commit(self):
        for ask in (["build", "schedule"], ["build", "workflow_dispatch"], ["names", self.new]):
            with self.subTest(ask):
                run = self.plan(*ask)
                self.assertEqual((run.returncode, run.stdout), (1, ""))
                self.assertIn("읽지 못했습니다", run.stderr)

    def test_latest_never_goes_back(self):
        for commit, latest, names in (
            (self.new, self.good, [self.new, "latest"]),
            (self.good, self.good, [self.good, "latest"]),  # OS 패키지만 새로 받은 것
            (self.good, self.new, [self.good]),  # 다시 만드는 동안 새 커밋이 통과했다
            (self.old, self.new, [self.old]),
        ):
            with self.subTest(commit=commit, latest=latest):
                run = self.plan("names", commit, latest=latest)
                self.assertEqual((run.returncode, run.stdout.split()), (0, names))

    def test_an_unknown_request_does_nothing(self):
        for ask in ([], ["build"], ["build", "pull_request", self.new], ["names"]):
            with self.subTest(ask):
                run = self.plan(*ask, latest=self.good)
                self.assertEqual((run.returncode, run.stdout), (2, ""))


if __name__ == "__main__":
    unittest.main()
