"""스택을 띄우는 스크립트(scripts/local-start.sh)가 앱 이미지를 어떤 OS 패키지로 빌드하는지.

docker 와 curl 은 가짜다. docker 는 부른 것과 그때의 ARTEX_OS_WEEK 를 적고, 이 기기의 앱 이미지에 적힌 주를 답한다.
실제로 띄우는 것은 통합 시험(scripts/stack-smoke.sh)이 본다.
"""

import datetime
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WEEK = datetime.datetime.now(datetime.timezone.utc).strftime("%G-%V")

DOCKER = """#!/bin/sh
printf '%s|%s\\n' "${ARTEX_OS_WEEK-}" "$*" >> "$STATE/calls"
case "$*" in
  'image inspect --format {{.Id}} '*) [ -e "$STATE/image" ] && echo sha256:1 ;;
  'image inspect '*artex.os-packages*) cat "$STATE/image" ;;
  'image inspect '* | 'network inspect '* | 'volume inspect '*) exit 1 ;;
  *' port artex 8787') echo 127.0.0.1:8787 ;;
esac
"""


class LocalStartTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        for folder in ("bin", "app/scripts"):
            (self.tmp / folder).mkdir(parents=True)
        for name in ("local-start", "local-env", "remote-access-env", "practice-env", "prebuilt-image"):
            shutil.copy(ROOT / f"scripts/{name}.sh", self.tmp / "app/scripts")
        for name, body in (("docker", DOCKER), ("curl", "#!/bin/sh\n"), ("lsof", "#!/bin/sh\nexit 1\n")):
            (self.tmp / "bin" / name).write_text(body)
            (self.tmp / "bin" / name).chmod(0o755)

    def week_of_the_build(self, image=None, **given):
        state = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        if image is not None:
            (state / "image").write_text(image)
        # 포트를 비워 두지 않은 기기에서도 돌게 아무도 쓰지 않는 번호를 준다.
        ports = {f"ARTEX_LOCAL_{name}": str(number) for name, number in (("PORT", 47871), ("PROXY_PORT", 47872))}
        env = {"PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}", "HOME": str(self.tmp), "STATE": str(state)}
        env.update(ARTEX_PREBUILT="0", ARTEX_PRACTICE="0", ARTEX_START_SUMMARY="0", **ports, **given)
        run = subprocess.run(
            ["sh", "scripts/local-start.sh"], cwd=self.tmp / "app", env=env, capture_output=True, text=True, timeout=60
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        calls = [line.split("|", 1) for line in (state / "calls").read_text().splitlines()]
        weeks = [week for week, call in calls if " up -d --build " in f"{call} "]
        self.assertEqual(len(weeks), 1, calls)
        return weeks[0]

    def test_packages_are_renewed_only_by_an_update(self):
        self.assertEqual(self.week_of_the_build(), WEEK)  # 처음 설치
        # 다시 띄우거나 고친 소스로 빌드할 때는 지금 이미지가 받아 둔 것을 쓴다. 빌드 캐시가 그대로 맞는다.
        self.assertEqual(self.week_of_the_build(image="2026-40"), "2026-40")
        self.assertEqual(self.week_of_the_build(image=""), "")  # 이름표가 없던 예전 이미지
        # 업데이트가 주를 정해 주면 그것을 쓴다.
        self.assertEqual(self.week_of_the_build(image="2026-40", ARTEX_OS_WEEK="2026-53"), "2026-53")

    def test_containers_can_read_a_checkout_made_for_one_user(self):
        # umask 077 로 받은 소스다. 다른 사용자로 도는 OpenSearch·Dashboards 컨테이너가 이 설정 파일을 읽는다.
        config = self.tmp / "app/lab/practice-opensearch/opensearch.yml"
        config.parent.mkdir(parents=True)
        config.write_text("x")
        config.chmod(0o600)
        config.parent.chmod(0o700)
        self.week_of_the_build()
        self.assertEqual([oct(path.stat().st_mode & 0o777) for path in (config.parent, config)], ["0o755", "0o644"])


if __name__ == "__main__":
    unittest.main()
