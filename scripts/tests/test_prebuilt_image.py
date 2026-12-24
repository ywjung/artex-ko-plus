"""이 커밋으로 만들어 둔 이미지를 받아 쓰는 규칙(scripts/prebuilt-image.sh).

git 은 진짜를 쓰고 docker 는 가짜를 쓴다. 가짜는 저장소에 올라온 이미지와 이 기기의 이미지를 파일로 갖는다.
파일 이름이 이미지 이름이고, 내용이 그 이미지를 만든 커밋이다.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
LOCAL = "app:dev"
REPOSITORY = "ghcr.io/ywjung/artex-ko-plus"

DOCKER = """#!/bin/sh
echo "$*" >> "$STATE/calls"
file() { printf '%s/%s' "$1" "$(printf '%s' "$2" | tr '/:' '__')"; }
case "$1 $2" in
  'image inspect') cat "$(file "$STATE/local" "$5")" 2>/dev/null ;;
  'image rm') rm "$(file "$STATE/local" "$3")" ;;
  'manifest inspect') [ -e "$(file "$STATE/registry" "$3")" ] ;;
  pull*) [ ! -e "$STATE/broken" ] && cp "$(file "$STATE/registry" "$2")" "$(file "$STATE/local" "$2")" ;;
  tag*) cp "$(file "$STATE/local" "$2")" "$(file "$STATE/local" "$3")" ;;
  *) exit 9 ;;
esac
"""


class PrebuiltImageTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        self.state = self.tmp / "state"
        for folder in ("bin", "state/local", "state/registry", "repo/scripts"):
            (self.tmp / folder).mkdir(parents=True)
        docker = self.tmp / "bin/docker"
        docker.write_text(DOCKER)
        docker.chmod(0o755)
        shutil.copy(ROOT / "scripts/prebuilt-image.sh", self.repo / "scripts")
        (self.repo / ".gitignore").write_text(".env.local\n")
        self.git("init", "-q")
        self.git("add", ".")
        self.commit = self.commit_all()

    def git(self, *args):
        config = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        return subprocess.run(
            ["git", *config, *args], cwd=self.repo, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit_all(self):
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def publish(self, commit, made_from=None):
        name = f"{REPOSITORY}:{commit}".replace("/", "_").replace(":", "_")
        (self.state / "registry" / name).write_text(made_from or commit)

    def use(self, cwd=None, **env):
        """(받아 쓰는지, 빌드하는 까닭) 과 docker 를 부른 기록."""
        full = {k: v for k, v in os.environ.items() if not k.startswith("ARTEX_")}
        full.update(PATH=f"{self.tmp / 'bin'}:{full['PATH']}", STATE=str(self.state), **env)
        (self.state / "calls").write_text("")
        done = subprocess.run(
            ["sh", "-c", f'set -eu; . "{self.repo}/scripts/prebuilt-image.sh"; '
             f'if prebuilt_use {LOCAL}; then echo USED; else echo "BUILD $prebuilt_why"; fi'],
            cwd=cwd or self.repo, env=full, text=True, capture_output=True, timeout=60,
        )  # fmt: skip
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.splitlines()[-1], (self.state / "calls").read_text().splitlines()

    def local(self):
        return {path.name: path.read_text() for path in (self.state / "local").iterdir()}

    def test_the_image_of_this_very_commit_is_used(self):
        self.publish(self.commit)
        (self.repo / ".env.local").write_text("POSTGRES_PASSWORD=x\n")  # 무시하는 파일은 소스가 아니다
        said, _ = self.use()
        self.assertEqual(said, "USED")
        # 이 스택의 이름 하나만 남는다.
        self.assertEqual(self.local(), {"app_dev": self.commit})
        # 다시 띄울 때는 인터넷을 쓰지 않는다.
        said, calls = self.use()
        self.assertEqual(said, "USED")
        self.assertEqual([call for call in calls if call.startswith(("pull", "manifest"))], [])

    def test_a_new_commit_replaces_the_old_image(self):
        self.publish(self.commit)
        self.use()
        newer = self.commit_all()
        self.assertTrue(self.use()[0].startswith("BUILD"))  # 아직 올라오지 않았다
        self.publish(newer)
        self.assertEqual(self.use()[0], "USED")
        self.assertEqual(self.local(), {"app_dev": newer})

    def test_changed_source_is_built_here(self):
        self.publish(self.commit)
        for name in (".gitignore", "new.go"):  # 고친 파일과 새 파일
            with self.subTest(file=name):
                path = self.repo / name
                before = path.read_text() if path.exists() else None
                path.write_text(".env.local\n# x\n")
                said, calls = self.use()
                self.assertIn("커밋하지 않은 파일", said)
                self.assertEqual(calls, [])
                path.write_text(before) if before is not None else path.unlink()
        self.assertEqual(self.use()[0], "USED")

    def test_building_can_be_chosen(self):
        self.publish(self.commit)
        said, calls = self.use(ARTEX_PREBUILT="0")
        self.assertIn("ARTEX_PREBUILT=0", said)
        self.assertEqual(calls, [])

    def test_offline_bundle_and_plain_folders_never_ask_the_registry(self):
        (self.repo / "offline").mkdir()
        (self.repo / "offline/images.txt").write_text("a\n")
        self.assertIn("오프라인", self.use()[0])
        plain = self.tmp / "plain"
        plain.mkdir()
        self.assertIn("git 으로 받은 소스가 아니라", self.use(cwd=plain)[0])
        # 다른 저장소 안에 풀어 둔 소스를 그 저장소의 커밋으로 착각하지 않는다.
        self.assertIn("git 으로 받은 소스가 아니라", self.use(cwd=self.repo / "scripts")[0])

    def test_failed_or_wrong_download_falls_back_to_building(self):
        self.publish(self.commit, made_from="0" * 40)
        self.assertIn("이 커밋으로 만든 것이 아니라", self.use()[0])
        self.assertEqual(self.local(), {})
        self.publish(self.commit)
        (self.state / "broken").touch()
        self.assertIn("받지 못해", self.use()[0])
        self.assertEqual(self.local(), {})


if __name__ == "__main__":
    unittest.main()
