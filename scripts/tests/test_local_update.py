"""새 버전으로 올리기(scripts/local-update.sh). 검사를 통과한 커밋까지만 받아야 한다.

git 은 진짜를 쓴다. 원격 저장소와 설치 폴더를 만들어 커밋을 주고받는다. curl 은 가짜로, 공개 저장소의 latest 가
가리키는 커밋과 그 이미지의 OS 패키지를 받은 주를 파일에서 읽어 답한다. docker 도 가짜로, 이 기기의 이미지에 적힌
같은 두 값을 답한다. 백업하고 띄우는 스크립트는 불렸는지만 적는다.
"""

import datetime
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

CURL = """#!/bin/sh
for url; do :; done
echo "$url" >> "$STATE/asked"
case "$url" in
  http://127.0.0.1:*/api/health) printf '{"ok":true,"version":"new"}' ;;
  https://ghcr.io/token*repository:ywjung/artex-ko-plus:pull) [ -e "$STATE/verified" ] && printf '{"token":"t0ken"}' ;;
  https://ghcr.io/v2/ywjung/artex-ko-plus/manifests/latest)
    case "$*" in *'Bearer t0ken'*) ;; *) exit 22 ;; esac
    printf '{\\n  "manifests": [{"digest": "sha256:00"}],\\n  "annotations": {\\n    "io.github.ywjung.artex.os-packages": "%s",\\n    "org.opencontainers.image.revision": "%s",\\n    "x": "y"\\n  }\\n}' "$(cat "$STATE/os" 2>/dev/null)" "$(cat "$STATE/verified")" ;;
  *) exit 22 ;;
esac
"""

DOCKER = """#!/bin/sh
case "$1 $2 $4" in
  'version '*) [ ! -e "$STATE/docker off" ] || { echo 'Cannot connect to the Docker daemon at x.' >&2; exit 1; } ;;
  'image inspect '*image.revision*) sed -n 1p "$STATE/image" 2>/dev/null ;;
  'image inspect '*artex.os-packages*) sed -n 2p "$STATE/image" 2>/dev/null ;;
  *) exit 9 ;;
esac
"""

WEEK = datetime.datetime.now(datetime.timezone.utc).strftime("%G-%V")


class LocalUpdateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.state = self.tmp / "state"
        self.source = self.tmp / "source"
        self.app = self.tmp / "app"
        for folder in ("bin", "state", "source/scripts"):
            (self.tmp / folder).mkdir(parents=True)
        self.program(self.tmp / "bin/curl", CURL)
        self.program(self.tmp / "bin/docker", DOCKER)
        for name in ("local-update.sh", "local-env.sh", "prebuilt-image.sh"):
            shutil.copy(ROOT / "scripts" / name, self.source / "scripts")
        called = 'echo "%s $(git rev-parse HEAD) ${ARTEX_PREBUILT:-} ${ARTEX_OS_WEEK:-}" >> "$STATE/called"\n'
        self.program(self.source / "scripts/local-backup.sh", "#!/bin/sh\n" + called % "local-backup.sh")
        # 새로 나온 이미지를 받으라고 하면 받는다.
        self.program(
            self.source / "scripts/local-start.sh",
            "#!/bin/sh\n" + called % "local-start.sh" + '[ ! -e "$STATE/down" ] || exit 1\n'
            '[ "${ARTEX_PREBUILT:-}" != new ] || [ -e "$STATE/broken" ] || '
            'printf "%s\\n%s\\n" "$(cat "$STATE/verified")" "$(cat "$STATE/os")" > "$STATE/image"\n',
        )
        (self.source / ".gitignore").write_text(".env.local\n")
        self.git(self.source, "init", "-q", "-b", "main")
        self.installed = self.commit("installed")
        self.git(self.tmp, "clone", "-q", str(self.source), str(self.app))
        (self.app / ".env.local").write_text("POSTGRES_PASSWORD=x\n")

    def program(self, path, text):
        path.write_text(text)
        path.chmod(0o755)

    def git(self, folder, *args):
        config = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        return subprocess.run(
            ["git", *config, *args], cwd=folder, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, subject):
        (self.source / "version").write_text(subject)
        self.git(self.source, "add", ".")
        self.git(self.source, "commit", "-q", "-m", subject)
        return self.git(self.source, "rev-parse", "HEAD")

    def verify(self, commit):
        (self.state / "verified").write_text(commit)

    def image(self, commit, os_week):
        (self.state / "image").write_text(f"{commit}\n{os_week}\n")

    def update(self, *args, **more):
        env = {"PATH": f"{self.tmp}/bin:{os.environ['PATH']}", "HOME": str(self.tmp), "STATE": str(self.state), **more}
        return subprocess.run(
            ["sh", "scripts/local-update.sh", *args], cwd=self.app, env=env, capture_output=True, text=True, timeout=30
        )

    def called(self):
        file = self.state / "called"
        return [line.split() for line in file.read_text().splitlines()] if file.exists() else []

    def assertUntouched(self, commit=None):
        self.assertEqual(self.git(self.app, "rev-parse", "HEAD"), commit or self.installed)
        self.assertEqual(self.called(), [])

    def test_stops_at_the_last_commit_that_passed(self):
        good = self.commit("passed the checks")
        self.commit("still being checked")
        self.verify(good)
        run = self.update()
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertEqual(self.git(self.app, "rev-parse", "HEAD"), good)
        # 예전 버전에서 백업하고, 새 소스로 띄운다. 빌드하게 되면 OS 패키지도 이번 주의 것을 받게 한다.
        self.assertEqual(self.called(), [["local-backup.sh", self.installed], ["local-start.sh", good, WEEK]])
        self.assertIn("passed the checks", run.stdout)
        self.assertNotIn("still being checked", run.stdout)
        self.assertIn("새 커밋 1개는 검사가 아직", run.stdout)
        self.assertIn("올렸습니다. 지금 버전: new", run.stdout)

    def test_nothing_changes_while_no_new_commit_has_passed(self):
        self.verify(self.installed)
        self.commit("broken")
        self.commit("broken too")
        run = self.update()
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertUntouched()
        self.assertIn("새 커밋 2개는 검사가 아직", run.stdout)
        self.assertIn("https://github.com/ywjung/artex-ko-plus/actions", run.stdout)
        self.assertIn("검사를 통과한 버전 가운데서는 이미 최신입니다", run.stdout)

    def test_takes_everything_when_asked(self):
        self.verify(self.installed)
        newest = self.commit("not checked")
        run = self.update("--unverified", "--no-backup")
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertEqual(self.called(), [["local-start.sh", newest, WEEK]])
        self.assertNotIn("검사가 아직", run.stdout)

    def test_does_not_guess_when_it_cannot_tell(self):
        self.commit("new")
        for case, stderr in (("no answer", "알아내지 못했습니다"), ("another history", "통과했는지 알 수 없습니다")):
            if case == "another history":
                self.verify("0" * 40)
            with self.subTest(case):
                run = self.update()
                self.assertEqual(run.returncode, 1)
                self.assertIn(stderr, run.stderr)
                self.assertIn("--unverified", run.stderr)
                self.assertUntouched()

    def test_never_goes_back_to_an_older_version(self):
        self.verify(self.installed)
        ahead = self.commit("installed before it was checked")
        self.git(self.app, "pull", "-q")
        self.commit("newer")
        run = self.update()
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertUntouched(ahead)

    def test_up_to_date_and_rebuilding(self):
        self.verify(self.installed)
        run = self.update()
        self.assertIn("이미 최신입니다", run.stdout)
        self.assertUntouched()
        self.assertEqual(self.update("--rebuild", "--no-backup").returncode, 0)
        self.assertEqual(self.called(), [["local-start.sh", self.installed, "0", WEEK]])

    def test_a_refreshed_image_is_an_update_too(self):
        self.verify(self.installed)
        self.image(self.installed, "2026-52")
        (self.state / "os").write_text("2026-52")
        self.assertIn("이미 최신입니다", self.update().stdout)
        self.assertUntouched()

        (self.state / "os").write_text("2026-53.2")
        run = self.update()
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertIn("소스는 이미 최신입니다", run.stdout)
        self.assertIn("올렸습니다. 지금 버전: new", run.stdout)
        self.assertNotIn("git reset --hard", run.stdout)
        self.assertEqual([call[:3] for call in self.called()], [
            ["local-backup.sh", self.installed, "new"], ["local-start.sh", self.installed, "new"],
        ])  # fmt: skip
        self.assertIn("이미 최신입니다", self.update().stdout)

        # 받지 못했으면 올렸다고 하지 않는다.
        (self.state / "os").write_text("2027-01")
        (self.state / "broken").touch()
        run = self.update("--no-backup")
        self.assertEqual(run.returncode, 1)
        self.assertIn("받지 못해 바꾸지 않았습니다", run.stderr)
        self.assertNotIn("올렸습니다", run.stdout)

    def test_the_refreshed_image_of_another_version_is_left_alone(self):
        self.verify(self.installed)
        (self.state / "os").write_text("2026-53")
        ahead = self.commit("installed before it was checked")
        self.git(self.app, "pull", "-q")
        self.image(ahead, "2026-52")
        self.assertIn("이미 최신입니다", self.update().stdout)
        self.assertUntouched(ahead)

    def test_says_so_when_it_cannot_look_for_a_refreshed_image(self):
        run = self.update()
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertIn("이미 최신입니다", run.stdout)
        self.assertIn("ghcr.io 에 닿지 못해", run.stdout)
        self.assertUntouched()

    def test_an_installation_built_from_source_hears_about_old_packages(self):
        self.verify(self.installed)
        (self.state / "os").write_text("2026-53")
        for week, said in (("2026-51", True), ("", True), (WEEK, False), (f"{WEEK}.2", False)):
            with self.subTest(week):
                self.image("", week)
                run = self.update(ARTEX_PREBUILT="0")
                self.assertEqual((run.returncode, run.stderr), (0, ""))
                self.assertEqual("보안 수정은 --rebuild 로 받습니다" in run.stdout, said)
                self.assertUntouched()

    def test_a_failed_start_tells_the_way_back(self):
        (self.state / "down").touch()
        self.verify(self.installed)
        run = self.update("--rebuild", "--no-backup")
        self.assertEqual(run.returncode, 1)
        self.assertNotIn("git reset", run.stderr)  # 돌아갈 예전 커밋이 없다
        self.verify(self.commit("new"))
        run = self.update("--no-backup")
        self.assertEqual(run.returncode, 1)
        self.assertIn(f"git reset --hard {self.installed}", run.stderr)

    def test_own_changes_stop_it(self):
        self.verify(self.commit("new"))
        (self.app / "version").write_text("edited here")
        run = self.update("--no-backup")
        self.assertEqual(run.returncode, 1)
        self.assertIn("아무것도 바꾸지 않았습니다", run.stderr)
        self.assertUntouched()
        self.assertEqual((self.app / "version").read_text(), "edited here")

    def test_only_the_source(self):
        good = self.commit("passed the checks")
        self.commit("still being checked")
        self.verify(good)
        (self.state / "docker off").touch()  # Docker 없이 컴파일해 쓰는 설치
        run = self.update()
        self.assertEqual((run.returncode, run.stdout), (1, ""))
        self.assertIn("Docker 가 꺼져 있습니다", run.stderr)
        (self.app / ".env.local").unlink()
        self.assertEqual(self.update().returncode, 1)
        run = self.update("--source-only")
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertUntouched(good)


if __name__ == "__main__":
    unittest.main()
