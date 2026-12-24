"""update.sh 의 Docker 업데이트는 install.sh 가 설치한 로컬 스택을 갱신해야 한다."""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class UpdateScriptTest(unittest.TestCase):
    def test_docker_update_hands_over_to_the_local_stack(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            (tmp / "scripts").mkdir()
            (tmp / "bin").mkdir()
            shutil.copy(ROOT / "update.sh", tmp)
            log = tmp / "calls.txt"
            # .env 도 git 저장소도 없다. install.sh 로 설치한 폴더에 .env 는 없다.
            stubs = {
                "scripts/local-update.sh": f'echo "local-update $*" >> "{log}"',
                "bin/docker": f'echo "docker $*" >> "{log}"',
            }
            for name, body in stubs.items():
                path = tmp / name
                path.write_text(f"#!/bin/sh\n{body}\n")
                path.chmod(0o755)
            env = {**os.environ, "PATH": f"{tmp / 'bin'}:{os.environ['PATH']}"}
            done = subprocess.run(
                ["bash", str(tmp / "update.sh")], input="1\n", text=True, capture_output=True, env=env, timeout=30
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(log.read_text().splitlines(), ["docker compose version", "local-update "])


if __name__ == "__main__":
    unittest.main()
