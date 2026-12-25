"""Docker 가 꺼져 있을 때 스크립트들이 그렇다고 말하는지, 그리고 아무것도 바꾸지 않는지.

꺼진 Docker 는 "컨테이너가 없다"와 똑같이 보인다. 그래서 예전에는 앱을 다시 띄우라고 하거나, 끄지 못한 원격 접속과
OpenSearch 를 껐다고 했다. docker 는 가짜이고, 답은 실제 명령(20.10, 29)이 그 상태에서 내는 문장이다.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
OFF = "failed to connect to the docker API at unix:///x/docker.sock; check if the path is correct and if the daemon is running"
OLD_OFF = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"
DENIED = "permission denied while trying to connect to the docker API at unix:///var/run/docker.sock"
STARTING = "request returned 500 Internal Server Error for API route and version http://x/v1.57/version"

TLS = ("root-ca", "node", "node-key", "admin", "admin-key")

# Docker 가 있어야 하는 스크립트. 사용자가 설치한 곳에서 직접 부르는 것들이다.
SCRIPTS = (
    "local-start.sh",
    "local-stop.sh",
    "local-backup.sh",
    "local-restore.sh backups/aegisloop-20261225-000000 --yes",
    "local-update.sh",
    "local-reset-password.sh",
    "verify-agent.sh",
    "opensearch-start.sh",
    "opensearch-stop.sh",
    "opensearch-stop.sh --delete-data",
    "remote-access-start.sh",
    "remote-access-stop.sh",
    "remote-access-allow.sh 192.0.2.9",
    "make-offline-bundle.sh",
)


class DockerOffTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.app = self.tmp / "app"
        shutil.copytree(ROOT / "scripts", self.app / "scripts", ignore=shutil.ignore_patterns("tests", "__pycache__"))
        for name, text in {
            ".env.local": "POSTGRES_PASSWORD=x\n",
            ".local-runtime/jwt.key": "k",
            ".local-runtime/remote-access.conf": "port=8790\nbind=0.0.0.0\ntls=1\nupstream_port=8789\ncontainer=1\n",
            ".local-runtime/practice-opensearch/enabled": "",
            ".local-runtime/practice-opensearch/compose.env": "PRACTICE_OS_ADMIN_PASSWORD=x\n",
            ".local-runtime/practice-opensearch/internal_users.yml": "x",
            **{f".local-runtime/practice-opensearch/tls/{name}.pem": "x" for name in TLS},
            "data/kept": "1",
        }.items():
            (self.app / name).parent.mkdir(parents=True, exist_ok=True)
            (self.app / name).write_text(text)
        self.make_backup()
        (self.tmp / "bin").mkdir()
        self.stub("curl", "exit 7")  # 앱도 원격 저장소도 답하지 않는다
        self.stub("docker", 'case "$1 $2" in "context show") echo default ;; "compose version") ;; *) echo "$SAYS" >&2; exit 1 ;; esac')
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        for args in (["init", "-q"], ["add", "scripts"], ["commit", "-q", "-m", "x"]):
            subprocess.run([*git, *args], cwd=self.app, check=True, capture_output=True)

    def make_backup(self):
        made = self.app / "backups/aegisloop-20261225-000000"
        made.mkdir(parents=True)
        sums = []
        (made / "db.dump").write_text("dump")
        for name, member in (("data", "data"), ("secrets", ".local-runtime")):
            subprocess.run(["tar", "-czf", made / f"{name}.tar.gz", member], cwd=self.app, check=True)
        for name in ("db.dump", "data.tar.gz", "secrets.tar.gz"):
            done = subprocess.run(["cksum", "-a", "sha256", made / name], capture_output=True, text=True)
            if done.returncode != 0 or "=" not in done.stdout:
                done = subprocess.run(["sha256sum", "--tag", made / name], check=True, capture_output=True, text=True)
            sums.append(f"sha256 {done.stdout.split('=')[-1].strip()} {name}\n")
        (made / "manifest.txt").write_text("created=2026-12-25T00:00:00Z\n" + "".join(sums))

    def stub(self, name, body):
        file = self.tmp / "bin" / name
        file.write_text(f"#!/bin/sh\n{body}\n")
        file.chmod(0o755)

    def run_script(self, line, says=OFF, system="Linux 6.8"):
        self.stub("uname", f'case "$*" in -sr) echo "{system}" ;; *) echo "{system.split()[0]}" ;; esac')
        script, *args = line.split()
        env = {"PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}", "HOME": str(self.tmp), "SAYS": says}
        return subprocess.run(
            ["sh", f"scripts/{script}", *args],
            cwd=self.app, env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
        )  # fmt: skip

    def files(self):
        return {
            str(p.relative_to(self.app)): p.read_bytes()
            for p in self.app.rglob("*")
            if p.is_file() and ".git/" not in f"{p.relative_to(self.app)}"
        }

    def test_every_script_names_docker_and_changes_nothing(self):
        before = self.files()
        for line in SCRIPTS:
            with self.subTest(line):
                done = self.run_script(line)
                said = done.stdout + done.stderr
                self.assertEqual(done.returncode, 1, said)
                self.assertIn("Docker 가 꺼져 있습니다. sudo systemctl enable --now docker", done.stderr)
                self.assertNotIn("local-start.sh", said)
                self.assertEqual(self.files(), before)

    def test_what_is_only_paused_comes_back(self):
        self.assertIn("Docker 를 켜면 다시 올라옵니다", self.run_script("local-stop.sh").stderr)
        self.assertNotIn("올라옵니다", self.run_script("local-stop.sh", says=DENIED).stderr)
        self.assertIn("포워더를 끄지 못했습니다", self.run_script("remote-access-stop.sh").stderr)
        # 호스트에서 돌던 포워더는 Docker 없이도 끈다.
        (self.app / ".local-runtime/remote-access.conf").write_text("port=8790\ncontainer=0\n")
        done = self.run_script("remote-access-stop.sh")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse((self.app / ".local-runtime/remote-access.conf").exists())

    def test_the_status_report_has_one_cause(self):
        done = self.run_script("local-status.sh")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertEqual([line for line in done.stdout.splitlines() if line.startswith("  ! ")],
                         ["  ! Docker 가 꺼져 있습니다. sudo systemctl enable --now docker 로 켠 뒤 다시 실행하세요."])  # fmt: skip
        self.assertNotIn("local-start.sh", done.stdout)
        self.assertNotIn("[컨테이너]", done.stdout)
        # Docker 없이도 알 수 있는 것은 그대로 보여 준다.
        for title in ("[앱]", "[원격 접속]", "[백업]", "[디스크]"):
            self.assertIn(title, done.stdout)

    def test_the_advice_fits_the_state(self):
        for says, system, want in (
            (OFF, "Darwin 27.3", "Start Docker Desktop when you sign in"),
            (OLD_OFF, "Linux 5.15-microsoft-standard-WSL2", "Docker Desktop"),
            (OLD_OFF, "Linux 6.8", "sudo systemctl enable --now docker"),
            (DENIED, "Linux 6.8", "sudo usermod -aG docker"),
            (STARTING, "Darwin 27.3", f"방금 켰으면 잠시 뒤에 다시 실행하세요. Docker 의 답: {STARTING}"),
        ):
            with self.subTest(says=says, system=system):
                self.assertIn(want, self.run_script("local-backup.sh", says, system).stderr)
                self.assertIn(want, self.run_script("local-status.sh", says, system).stdout)
                self.assertIn(want, self.run_script("preflight.sh", says, system).stdout)


if __name__ == "__main__":
    unittest.main()
