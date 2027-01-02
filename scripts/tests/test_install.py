"""다른 서버에 설치하는 길: install.sh, 포트와 이름을 읽는 local-env.sh, 오프라인 묶음의 compose 파일.

docker·git·sudo 같은 명령과 저장소의 다른 스크립트는 부른 것만 적는 가짜로 바꾼다. 실제로 띄우는 것은
통합 시험(scripts/stack-smoke.sh)이 본다.
"""

import hashlib
import importlib.util
import os
import pathlib
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True

STARTED = """
printf 'POSTGRES_PASSWORD=x\\n' > .env.local
echo "local-start summary=${ARTEX_START_SUMMARY:-1}" >> "$CALLS"
"""


class Checkout(unittest.TestCase):
    """받은 소스 폴더 하나와, PATH 앞에 놓인 가짜 명령들."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.calls = self.tmp / "calls.txt"
        self.make_repo(self.repo)
        self.stub("docker", 'case "$1" in info) exit 0 ;; compose) exit 0 ;; esac')
        self.stub("curl", 'printf \'{"initialized":true}\'')
        self.stub("sudo", 'echo "sudo $*" >> "$CALLS"; exec "$@"')
        self.stub("uname", "echo Linux")

    def make_repo(self, repo):
        (repo / "scripts").mkdir(parents=True)
        shutil.copy(ROOT / "install.sh", repo)
        shutil.copy(ROOT / "scripts/local-env.sh", repo / "scripts")
        for name in (
            "preflight",
            "local-restore",
            "opensearch-start",
            "remote-access-start",
            "remote-access-allow",
            "local-backup-schedule",
            "local-reset-password",
        ):
            env = ' port=${ARTEX_REMOTE_PORT:-} names=${ARTEX_REMOTE_HOSTNAMES:-}' if name == "remote-access-start" else ""
            self.write(repo / f"scripts/{name}.sh", f'echo "{name} $*{env}" >> "$CALLS"')
        self.write(repo / "scripts/local-start.sh", STARTED)

    @staticmethod
    def write(path, body):
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)

    def stub(self, name, body):
        self.write(self.bin / name, body)

    def run_install(self, *args, text="", cwd=None, script=None, **env):
        full = {k: v for k, v in os.environ.items() if not k.startswith(("ARTEX_", "SSH_"))}
        full.update(PATH=f"{self.bin}:{full['PATH']}", CALLS=str(self.calls), **env)
        command = ["bash", str(script or self.repo / "install.sh"), *args]
        return subprocess.run(command, input=text, text=True, capture_output=True, env=full, cwd=cwd, timeout=60)

    def called(self):
        return [line.strip() for line in self.calls.read_text().splitlines()] if self.calls.exists() else []


class InstallTest(Checkout):
    def test_server_opens_remote_access_allows_and_schedules_backup(self):
        done = self.run_install(
            "--server", "--allow", "10.20.30.15", "--allow", "10.20.40.0/24", "--name", "aegis.corp.example",
            "--port", "9443", "--yes",
        )  # fmt: skip
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            self.called(),
            [
                "preflight --remote",
                "local-start summary=0",
                "remote-access-start  port=9443 names=aegis.corp.example",
                "remote-access-allow 10.20.30.15 --note 설치할 때 등록",
                "remote-access-allow 10.20.40.0/24 --note 설치할 때 등록",
                "local-backup-schedule",
            ],
        )
        self.assertIn("설치를 마쳤습니다", done.stdout)
        self.assertNotIn("접속할 PC 허용하기", done.stdout)

    def test_answers_choose_the_mode(self):
        # 1) 혼자 쓰기: 원격 접속도 자동 백업도 건드리지 않는다.
        done = self.run_install(text="1\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.called(), ["preflight", "local-start summary=0"])
        # 2) 서버: 허용할 주소와 자동 백업을 물어본다.
        self.calls.unlink()
        done = self.run_install(text="2\n10.0.0.7 10.0.0.8\nn\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            [line.split(" --note")[0] for line in self.called()[2:]],
            ["remote-access-start  port= names=", "remote-access-allow 10.0.0.7", "remote-access-allow 10.0.0.8"],
        )

    def test_ssh_client_can_be_allowed_by_name_only_over_ssh(self):
        done = self.run_install("--server", "--allow", "ssh", "--yes", SSH_CLIENT="192.0.2.9 50000 22")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("remote-access-allow 192.0.2.9 --note 설치할 때 등록", self.called())
        self.calls.unlink()
        done = self.run_install("--server", "--allow", "ssh", "--yes")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.called(), [])
        # --yes 만으로는 아무 주소도 허용하지 않는다. 남은 일로 알려 준다.
        done = self.run_install("--server", "--yes", SSH_CLIENT="192.0.2.9 50000 22")
        self.assertEqual([line for line in self.called() if "allow" in line], [])
        self.assertIn("접속할 PC 허용하기", done.stdout)

    def test_restore_moves_an_installation(self):
        backup = self.tmp / "aegisloop-20261225-103000"
        backup.mkdir()
        done = self.run_install("--restore", backup.name, "--no-backup", cwd=self.tmp)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("백업 폴더가 아닙니다", done.stderr)
        self.assertEqual(self.called(), [])

        (backup / "manifest.txt").write_text("created=now\n")
        (self.repo / ".local-runtime").mkdir()
        (self.repo / ".local-runtime/remote-access.conf").write_text("port=9443\n")
        done = self.run_install("--restore", backup.name, "--no-backup", cwd=self.tmp)
        self.assertEqual(done.returncode, 0, done.stderr)
        # 상대 경로는 실행한 곳을 기준으로 읽는다. 켜 둔 원격 접속은 이 기기의 주소로 다시 연다.
        self.assertEqual(
            self.called(), ["preflight", f"local-restore {backup} --yes", "remote-access-start  port= names="]
        )

    def test_failed_preflight_installs_nothing(self):
        self.write(self.repo / "scripts/preflight.sh", "exit 1")
        done = self.run_install("--local", "--yes")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.called(), [])

    def test_bad_options_stop_before_doing_anything(self):
        for args in (["--local", "--server"], ["--port", "x", "--server"], ["--allow"], ["--what"],
                     ["--local", "--allow", "10.0.0.1"]):  # fmt: skip
            with self.subTest(args=args):
                done = self.run_install(*args)
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(self.called(), [])

    def test_user_without_docker_permission_continues_in_the_docker_group(self):
        # sudo 로는 되고 이 사용자로는 안 되다가, docker 그룹으로 다시 실행하면 된다.
        self.stub("docker", '[ "$1" != info ] || [ -n "${AS_ROOT:-}${IN_GROUP:-}" ]')
        self.stub("sudo", 'echo "sudo $*" >> "$CALLS"; AS_ROOT=1; export AS_ROOT; case $1 in docker) exec "$@" ;; esac')
        self.stub("sg", 'echo "sg $1" >> "$CALLS"; IN_GROUP=1; export IN_GROUP; exec sh -c "$3"')
        self.stub("id", 'case "$1" in -u) echo 1000 ;; -un) echo tester ;; -nG) echo tester ;; esac')
        done = self.run_install("--server", "--allow", "10.0.0.7", "--opensearch", "--yes")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            self.called()[:5],
            [
                "sudo docker info",
                "sudo usermod -aG docker tester",
                "sg docker",
                "preflight --remote --opensearch",
                "local-start summary=0",
            ],
        )
        self.assertIn("remote-access-allow 10.0.0.7 --note 설치할 때 등록", self.called())
        self.assertIn("local-backup-schedule --with-opensearch", self.called())


class BootstrapTest(Checkout):
    """저장소를 받지 않은 서버에서 install.sh 하나만 받아 실행할 때."""

    def setUp(self):
        super().setUp()
        self.server = self.tmp / "server"
        self.server.mkdir()
        self.source = self.tmp / "source"
        self.make_repo(self.source)
        shutil.copy(ROOT / "scripts/prebuilt-image.sh", self.source / "scripts")
        self.versions = [self.commit(name) for name in ("old", "passed", "not checked yet")]
        # 받는 것만 가짜다. 정해 둔 주소로 가는지 적고, 만들어 둔 저장소에서 받는다.
        real = shutil.which("git")
        self.stub("git", f'[ "$1" = clone ] || exec {real} "$@"; echo "git $1 $3" >> "$CALLS"; '
                         f'exec {real} clone --quiet "$SOURCE" "$4"')  # fmt: skip

    def commit(self, name):
        (self.source / "version").write_text(name)
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", name]):
            subprocess.run([*git, *args], cwd=self.source, check=True, capture_output=True)
        done = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.source, check=True, capture_output=True, text=True)
        return done.stdout.strip()

    def verified(self, commit):
        self.stub("curl", f"""case "$*" in
  *ghcr.io/token*) printf '{{"token":"t0ken"}}' ;;
  *ghcr.io/v2/*) printf '{{"annotations":{{"org.opencontainers.image.revision":"{commit}"}}}}' ;;
  *) printf '{{"initialized":true}}' ;;
esac""")

    def pipe(self, *args):
        # curl … | bash -s -- <옵션> 과 같다. 스크립트가 표준 입력으로 들어온다. 새 세션이라 터미널이 없다.
        env = {k: v for k, v in os.environ.items() if not k.startswith(("ARTEX_", "SSH_"))}
        env.update(PATH=f"{self.bin}:{env['PATH']}", CALLS=str(self.calls), SOURCE=str(self.source))
        return subprocess.run(
            ["bash", "-s", "--", *args], input=(ROOT / "install.sh").read_text(), text=True, capture_output=True,
            env=env, cwd=self.server, timeout=60, start_new_session=True,
        )  # fmt: skip

    def test_one_line_install_fetches_the_source_and_goes_on(self):
        done = self.pipe("--server", "--allow", "10.0.0.7", "--yes")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.called()[0], "git clone https://github.com/ywjung/artex-ko-plus.git")
        self.assertIn("remote-access-allow 10.0.0.7 --note 설치할 때 등록", self.called())
        self.assertTrue((self.server / "artex-ko-plus/.env.local").exists())
        # 다시 실행하면 받아 둔 폴더를 쓴다.
        self.calls.unlink()
        done = self.pipe("--local", "--yes")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.called()[0], "preflight")

    def test_a_new_install_starts_at_the_last_version_that_passed(self):
        app = self.server / "artex-ko-plus/version"
        self.verified(self.versions[1])
        done = self.pipe("--local", "--yes")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(app.read_text(), "passed")
        self.assertIn(f"마지막 버전({self.versions[1][:7]})", done.stdout)
        # 알 수 없으면 받은 그대로 쓴다: 저장소에 닿지 못하거나, 다른 저장소에서 받았을 때.
        for case in ("no answer", "another repository"):
            with self.subTest(case):
                shutil.rmtree(self.server / "artex-ko-plus")
                self.stub("curl", "exit 6") if case == "no answer" else self.verified("0" * 40)
                done = self.pipe("--local", "--yes")
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(app.read_text(), "not checked yet")
                self.assertNotIn("마지막 버전", done.stdout)

    def test_without_a_terminal_nothing_is_assumed(self):
        done = self.pipe("--local")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("--yes", done.stderr)
        self.assertEqual([line for line in self.called() if not line.startswith("git")], [])

    def test_another_folder_with_the_same_name_is_left_alone(self):
        (self.server / "artex-ko-plus").mkdir()
        done = self.pipe("--local", "--yes")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.called(), [])


class LocalEnvTest(Checkout):
    def shell(self, body, **env):
        full = {k: v for k, v in os.environ.items() if not k.startswith("ARTEX_")}
        full.update(PATH=f"{self.bin}:{full['PATH']}", CALLS=str(self.calls), **env)
        return subprocess.run(
            ["sh", "-c", f"set -eu; . scripts/local-env.sh; {body}"],
            text=True, capture_output=True, env=full, cwd=self.repo, timeout=60,
        )  # fmt: skip

    def test_values_are_read_like_compose_does(self):
        (self.repo / ".env.local").write_text(
            "POSTGRES_PASSWORD=x\n"
            "ARTEX_PROJECT_NAME='team-a'\n"
            "ARTEX_LOCAL_PORT=8887   # 앱\n"
            'ARTEX_PRACTICE_PORT="3001"\n'
            "ARTEX_PRACTICE_PORT=3002\n"
            "ARTEX_REMOTE_BIND=$(touch pwned)\n"
            "ARTEX_REMOTE_PORT=9443\n"
        )
        done = self.shell(
            'local_env_load; echo "$ARTEX_PROJECT_NAME $ARTEX_LOCAL_PORT $ARTEX_PRACTICE_PORT'
            ' ${ARTEX_REMOTE_BIND:-none} $ARTEX_REMOTE_PORT ${POSTGRES_PASSWORD:-none}"',
            ARTEX_REMOTE_PORT="9999",
        )
        self.assertEqual(done.stdout.strip(), "team-a 8887 3002 none 9999 none", done.stderr)
        self.assertFalse((self.repo / "pwned").exists())

    def test_first_installation_remembers_the_given_values(self):
        (self.repo / ".env.local").write_text("POSTGRES_PASSWORD=x\n")
        done = self.shell(
            "local_env_remember", ARTEX_PROJECT_NAME="team-b", ARTEX_LOCAL_PORT="8887", ARTEX_REMOTE_BIND="a b"
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            (self.repo / ".env.local").read_text(),
            "POSTGRES_PASSWORD=x\nARTEX_PROJECT_NAME=team-b\nARTEX_LOCAL_PORT=8887\n",
        )

    def test_a_moved_installation_keeps_the_given_values(self):
        # 백업의 .env.local 에 다른 이름이 있어도, 옮길 때 셸에서 준 값이 다음 실행에도 쓰인다.
        env = self.repo / ".env.local"
        env.write_text("ARTEX_PROJECT_NAME=old\nARTEX_LOCAL_PORT=8887\nPOSTGRES_PASSWORD=x")
        done = self.shell("local_env_remember", ARTEX_PROJECT_NAME="new", ARTEX_LOCAL_PORT="8887")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            env.read_text(),
            "ARTEX_PROJECT_NAME=old\nARTEX_LOCAL_PORT=8887\nPOSTGRES_PASSWORD=x\nARTEX_PROJECT_NAME=new\n",
        )
        done = self.shell('local_env_load; echo "$ARTEX_PROJECT_NAME $ARTEX_LOCAL_PORT"')
        self.assertEqual(done.stdout.strip(), "new 8887", done.stderr)

    def test_busy_port_moves_only_on_a_new_installation(self):
        port = busy_port(self)
        env = self.repo / ".env.local"
        # 기본 포트를 시험용 포트로 바꿔 본다. 이 기기에서 실제로 무엇이 떠 있는지와 상관없게 한다.
        ports = f"local_env_ports='ARTEX_LOCAL_PORT|{port}|앱|always'; "

        env.write_text("POSTGRES_PASSWORD=x")  # 줄바꿈 없이 끝나도 앞줄에 붙지 않는다
        done = self.shell(ports + 'local_env_check_ports fix; echo "now=$ARTEX_LOCAL_PORT"')
        self.assertEqual(done.returncode, 0, done.stderr)
        first, second = env.read_text().splitlines()
        self.assertEqual(first, "POSTGRES_PASSWORD=x")
        moved = int(second.removeprefix("ARTEX_LOCAL_PORT="))
        self.assertGreater(moved, port)
        self.assertIn(f"now={moved}", done.stdout)

        # 쓰던 설치에서는 바꾸지 않고 무엇을 적으면 되는지 알린다.
        env.write_text("POSTGRES_PASSWORD=x\n")
        done = self.shell(ports + "local_env_check_ports check")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("ARTEX_LOCAL_PORT=", done.stderr)
        self.assertEqual(env.read_text(), "POSTGRES_PASSWORD=x\n")

        # 셸에서 정해 준 포트가 겹치면 말없이 다른 것을 고르지 않는다.
        done = self.shell(ports + "local_env_check_ports fix", ARTEX_LOCAL_PORT=str(port))
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(env.read_text(), "POSTGRES_PASSWORD=x\n")

        # 이 스택의 컨테이너가 열어 둔 포트는 겹친 것이 아니다.
        self.stub("docker", f'case "$*" in *label=*project=team-a*publish={port}*) echo abc ;; esac')
        done = self.shell(ports + "local_env_check_ports check", ARTEX_PROJECT_NAME="team-a")
        self.assertEqual(done.returncode, 0, done.stderr)


def busy_port(test):
    server = socket.socket()
    test.addCleanup(server.close)
    server.bind(("127.0.0.1", 0))
    server.listen()
    return server.getsockname()[1]


class RestoreTest(unittest.TestCase):
    """새로 받은 소스에 백업을 되돌리는 길. 이 기기의 Docker 에 같은 이름으로 설치한 데이터가 남아 있으면 그 데이터를
    아는 폴더가 따로 있거나 지워진 것이다. 백업해 두지 않은 채 바꾸지 않는다."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.app = self.tmp / "app"
        self.calls = self.tmp / "calls.txt"
        shutil.copytree(ROOT / "scripts", self.app / "scripts", ignore=shutil.ignore_patterns("tests", "__pycache__"))
        Checkout.write(
            self.app / "scripts/local-start.sh", 'echo "local-start ${ARTEX_PROJECT_NAME:-artex-local}" >> "$CALLS"'
        )
        (self.tmp / "bin").mkdir()
        Checkout.write(
            self.tmp / "bin/docker",
            'echo "docker $*" >> "$CALLS"\n'
            'case "$1 $2" in "volume inspect") case " $VOLUMES " in *" $3 "*) ;; *) exit 1 ;; esac ;; esac',
        )

    def make_backup(self, env="POSTGRES_PASSWORD=x\n"):
        old, made = self.tmp / "old", pathlib.Path(tempfile.mkdtemp(prefix="aegisloop-", dir=self.tmp))
        # 원격 접속과 OpenSearch 를 켜 쓰던 설치다. 이 두 파일이 있으면 다음에 시작할 때 둘을 함께 띄운다.
        kept = {".local-runtime/remote-access.conf": "container=1\n", ".local-runtime/practice-opensearch/enabled": ""}
        for name, text in {".env.local": env, ".local-runtime/jwt.key": "k", "data/kept": "1", **kept}.items():
            (old / name).parent.mkdir(parents=True, exist_ok=True)
            (old / name).write_text(text)
        (made / "db.dump").write_text("dump")
        for name, members in (("data", ["data"]), ("secrets", [".env.local", ".local-runtime"])):
            subprocess.run(["tar", "-czf", made / f"{name}.tar.gz", *members], cwd=old, check=True)
        sums = [
            f"sha256 {hashlib.sha256((made / name).read_bytes()).hexdigest()} {name}\n"
            for name in ("db.dump", "data.tar.gz", "secrets.tar.gz")
        ]
        (made / "manifest.txt").write_text("created=2026-12-25T00:00:00Z\n" + "".join(sums))
        return made

    def run_script(self, name, *args, volumes=(), **env):
        full = {k: v for k, v in os.environ.items() if not k.startswith("ARTEX_")}
        full.update(PATH=f"{self.tmp / 'bin'}:{full['PATH']}", CALLS=str(self.calls), VOLUMES=" ".join(volumes), **env)
        command = [str(self.app / "scripts" / name), *args]
        return subprocess.run(command, text=True, capture_output=True, env=full, timeout=60)

    def restore(self, backup, volumes=(), **env):
        return self.run_script("local-restore.sh", str(backup), "--yes", volumes=volumes, **env)

    def called(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def assert_nothing_unpacked(self):
        """멈춘 뒤에는 백업에서 나온 것이 남지 않는다. 남으면 이름을 바꿔 새로 설치한 것이 백업의 원격 접속 설정을 물려받는다."""
        for name in (".env.local", ".local-runtime/jwt.key", ".local-runtime/remote-access.conf", ".local-runtime/practice-opensearch"):
            self.assertFalse((self.app / name).exists(), name)

    def test_data_of_another_installation_is_left_alone(self):
        for env, volume in (
            ("", "artex-local_pgdata"),
            ("", "artex-local_practice-os-data"),
            ("ARTEX_PROJECT_NAME=mine\n", "mine_pgdata"),
        ):
            with self.subTest(volume):
                backup = self.make_backup(f"POSTGRES_PASSWORD=x\n{env}")
                self.calls.unlink(missing_ok=True)
                mine = self.app / ".local-runtime/remote-access-tls/cert.pem"
                mine.parent.mkdir(parents=True, exist_ok=True)
                mine.write_text("mine")
                done = self.restore(backup, [volume, "other_pgdata"])
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn(volume, done.stderr)
                self.assertNotIn("other_pgdata", done.stderr)
                # 한 줄 설치(curl … | bash)로 왔어도 그대로 따라 할 수 있게, 받은 폴더와 거기서 칠 명령을 알려 준다.
                self.assertIn(str(self.app), done.stderr)
                # 되돌리던 것이므로 안내한 명령도 되돌린다. 옵션 없이 권하면 빈 설치가 새로 생긴다.
                self.assertRegex(done.stderr, rf"ARTEX_PROJECT_NAME=(artex-local|mine)-2 \./install\.sh --restore {backup}\n")
                changing = [c for c in self.called() if not c.startswith(("docker version", "docker volume inspect"))]
                self.assertEqual(changing, [])
                # 이름을 바꿔 처음부터 다시 실행할 수 있다.
                self.assert_nothing_unpacked()
                self.assertEqual(mine.read_text(), "mine")

    def test_a_busy_port_leaves_nothing_behind(self):
        backup = self.make_backup()
        done = self.restore(backup, ARTEX_LOCAL_PORT=str(busy_port(self)))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn(f"./install.sh --restore {backup}", done.stderr)
        self.assert_nothing_unpacked()

    def test_following_the_messages_ends_somewhere(self):
        """이름과 포트가 모두 겹치면 두 번 멈춘다. 안내한 명령을 그대로 따라 하면 앞에서 준 값이 남아 있어야 한다."""
        port = busy_port(self)
        backup = self.make_backup(f"POSTGRES_PASSWORD=x\nARTEX_LOCAL_PORT={port}\n")
        given = {}
        for _ in range(4):
            done = self.restore(backup, ["artex-local_pgdata", "artex-local-2_pgdata"], **given)
            if done.returncode == 0:
                break
            command = shlex.split(next(line for line in reversed(done.stderr.splitlines()) if "./install.sh" in line).split("실행하세요:")[-1])
            at = command.index("./install.sh")
            self.assertEqual(command[at:], ["./install.sh", "--restore", str(backup)], done.stderr)
            names = [value.split("=")[0] for value in command[:at]]
            self.assertEqual(len(names), len(set(names)), f"같은 값을 두 번 적었다: {command}")
            given = dict(value.split("=", 1) for value in command[:at])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(given["ARTEX_PROJECT_NAME"], "artex-local-2-2")
        self.assertNotEqual(given["ARTEX_LOCAL_PORT"], str(port))

    def test_the_command_to_repeat_can_be_pasted(self):
        backup = self.make_backup().rename(self.tmp / "kim's backups")
        done = self.restore(backup, ["artex-local_pgdata"])
        command = next(line for line in done.stderr.splitlines() if "./install.sh" in line)
        self.assertEqual(shlex.split(command), ["ARTEX_PROJECT_NAME=artex-local-2", "./install.sh", "--restore", str(backup)])

    def test_a_new_installation_does_not_start_on_old_data(self):
        shutil.copy(ROOT / "scripts/local-start.sh", self.app / "scripts")
        done = self.run_script("local-start.sh", volumes=["artex-local_pgdata"])
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("artex-local_pgdata", done.stderr)
        self.assertIn("ARTEX_PROJECT_NAME=artex-local-2 ./install.sh\n", done.stderr)
        self.assertEqual([c for c in self.called() if c.startswith("docker compose") and " up " in c], [])
        self.assertFalse((self.app / ".env.local").exists())

    def test_a_new_name_goes_on(self):
        done = self.restore(self.make_backup(), ["artex-local_pgdata"], ARTEX_PROJECT_NAME="mine-2")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("local-start mine-2", self.called())
        self.assertIn("ARTEX_PROJECT_NAME=mine-2", (self.app / ".env.local").read_text())
        self.assertEqual((self.app / ".local-runtime/jwt.key").read_text(), "k")
        self.assertEqual((self.app / ".local-runtime/remote-access.conf").read_text(), "container=1\n")
        self.assertEqual((self.app / "data/kept").read_text(), "1")

    def test_a_clean_machine_goes_on(self):
        done = self.restore(self.make_backup())
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("local-start artex-local", self.called())


class ProjectNameTest(unittest.TestCase):
    def test_scripts_that_use_a_name_or_port_read_env_local(self):
        # 이름이나 포트를 셸 변수로 쓰면서 .env.local 을 읽지 않으면, 이름을 바꾼 설치에서 다른 볼륨을 백업한다.
        names = ("ARTEX_PROJECT_NAME", "ARTEX_LOCAL_PORT", "ARTEX_PRACTICE_OS_PORT", "ARTEX_REMOTE_PORT")
        exempt = {"stack-smoke.sh", "local-test.sh", "local-env.sh", "practice-env.sh", "remote-access-env.sh"}
        for path in sorted((ROOT / "scripts").glob("*.sh")):
            text = "\n".join(line for line in path.read_text().splitlines() if not line.lstrip().startswith("#"))
            if path.name not in exempt and any("${" + name in text for name in names):
                with self.subTest(script=path.name):
                    self.assertIn("local_env_load", text)


class OfflineComposeTest(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("offline_compose", ROOT / "scripts/offline-compose.py")
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.source = (ROOT / "docker-compose.local.yml").read_text()

    def test_nothing_is_built_or_pulled_on_the_server(self):
        text, images = self.module.rewrite(self.source, "20261225-abc1234", True)
        refs = [line.split(": ", 1)[1] for line in text.splitlines() if line.startswith("    image:")]
        self.assertEqual(set(refs), {target for _, _, target in images})
        self.assertTrue(all(ref.startswith("aegisloop-offline/") and "@" not in ref for ref in refs), refs)
        self.assertEqual(text.count("    pull_policy: never\n"), len(refs))
        self.assertNotIn("    build:", text)
        self.assertNotIn("dockerfile:", text)
        self.assertEqual(
            sorted(source for kind, source, _ in images if kind == "build"),
            ["Dockerfile.local", "Dockerfile.remote-access"],
        )
        # 나머지는 그대로다: 고친 줄을 빼면 원래 파일과 같다.
        kept = [line for line in text.splitlines() if not line.startswith(("    image:", "    pull_policy:"))]
        original = [line for line in self.source.splitlines() if line in set(kept)]
        self.assertEqual(kept, original)

    def test_opensearch_is_packed_only_when_asked(self):
        _, without = self.module.rewrite(self.source, "v1", False)
        self.assertEqual([target for _, _, target in without if "opensearch" in target or "fluent" in target], [])
        _, with_it = self.module.rewrite(self.source, "v1", True)
        self.assertEqual(len(with_it) - len(without), 3)

    def test_digest_is_picked_for_the_platform(self):
        index = {"manifests": [
            {"digest": "sha256:a", "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": "sha256:b", "platform": {"os": "linux", "architecture": "amd64"}},
        ]}  # fmt: skip
        self.assertEqual(self.module.platform_digest(index, "linux/amd64"), "sha256:b")
        with self.assertRaises(ValueError):
            self.module.platform_digest({"manifests": []}, "linux/amd64")


if __name__ == "__main__":
    unittest.main()
