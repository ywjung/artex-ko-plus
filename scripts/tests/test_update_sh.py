"""update.sh 는 install.sh 가 설치한 것을 갱신한다. 새 소스는 어느 쪽이든 scripts/local-update.sh 가 받는다."""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class UpdateScriptTest(unittest.TestCase):
    def update(self, answers, folders=()):
        """update.sh 를 돌리고, 부른 명령을 차례로 돌려준다."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            for folder in ("scripts", "bin", *folders):
                (tmp / folder).mkdir(parents=True)
            shutil.copy(ROOT / "update.sh", tmp)
            log = tmp / "calls.txt"
            # .env 가 없다. install.sh 로 설치한 폴더에도 없다.
            for name in ("scripts/local-update.sh", "bin/docker", "bin/go", "bin/npm", "bin/git"):
                path = tmp / name
                path.write_text(f'#!/bin/sh\necho "{path.stem} $*" >> "{log}"\n')
                path.chmod(0o755)
            env = {**os.environ, "PATH": f"{tmp / 'bin'}:{os.environ['PATH']}"}
            done = subprocess.run(
                ["bash", str(tmp / "update.sh")], input=answers, text=True, capture_output=True, env=env, timeout=30
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            return log.read_text().splitlines()

    def test_docker_update_hands_over_to_the_local_stack(self):
        self.assertEqual(self.update("1\n"), ["docker compose version", "local-update "])

    def test_local_compile_takes_the_source_the_same_way(self):
        calls = self.update("2\ny\n", (".git", "web/out", "server/webui"))
        self.assertEqual(calls[0], "local-update --source-only")
        self.assertIn("go build -tags embedui -trimpath -o artex ./cmd/artex", calls)
        self.assertNotIn("local-update --source-only", self.update("2\nn\n", (".git", "web/out", "server/webui")))


if __name__ == "__main__":
    unittest.main()
