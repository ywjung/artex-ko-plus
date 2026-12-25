"""이미지에 넣는 라이선스 모음(scripts/collect-licenses.sh). 원문이 빠진 부품이 있으면 이미지를 만들지 못하게 한다.

go 와 npm 은 가짜를 쓴다. 가짜는 부품 목록만 답하고, 부품의 폴더는 시험이 만든다.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
LICENSES = ROOT / "scripts" / "licenses"

GO = """#!/bin/sh
case "$1 $2" in
  'env GOROOT') echo "$PARTS/goroot/libexec" ;;
  'env GOVERSION') echo go9.9 ;;
  list*) [ ! -e "$PARTS/broken" ] && cat "$PARTS/modules" ;;
  *) exit 9 ;;
esac
"""
NPM = """#!/bin/sh
[ ! -e "$PARTS/broken" ] && echo "$PARTS" && find "$PARTS/node_modules" -name package.json | sed 's#/package.json$##'
"""


class CollectLicensesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        for name, text in (("go", GO), ("npm", NPM)):
            program = self.tmp / "bin" / name
            program.parent.mkdir(exist_ok=True)
            program.write_text(text)
            program.chmod(0o755)
        shutil.copytree(LICENSES, self.tmp / "scripts/licenses")
        shutil.copy(ROOT / "scripts/collect-licenses.sh", self.tmp / "scripts")
        (self.tmp / "scripts/licenses/packages.txt").write_text(
            "# 설명\n@scope/known|MIT|Copyright (c) 2020 Known\nrelicensed|MIT|Copyright (c) 2020 Relicensed\n"
        )

    def part(self, name, files, license="MIT"):
        folder = self.tmp / "node_modules" / name
        folder.mkdir(parents=True)
        (folder / "package.json").write_text(json.dumps({"name": name, "license": license}, indent=2))
        for file, text in files.items():
            (folder / file).write_text(text)
        return folder

    def collect(self, kind):
        env = {"PATH": f"{self.tmp}/bin:{os.environ['PATH']}", "PARTS": str(self.tmp)}
        run = subprocess.run(
            ["sh", "scripts/collect-licenses.sh", kind, "out/all.txt"],
            cwd=self.tmp, env=env, capture_output=True, text=True, timeout=30,
        )
        out = self.tmp / "out/all.txt"
        return run, out.read_text() if out.exists() else ""

    def test_fills_in_the_text_a_part_was_published_without(self):
        self.part("own", {"LICENSE.md": "the text of own", "NOTICE": "the notice of own"})
        self.part("@scope/known", {})
        run, text = self.collect("web")
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        for want in ("==== own — LICENSE.md ====", "the text of own", "==== own — NOTICE ====", "the notice of own"):
            self.assertIn(want, text)
        known = text.split("==== @scope/known — MIT ====")[1].split("====")[0]
        self.assertIn("Copyright (c) 2020 Known", known)
        self.assertIn((LICENSES / "MIT.txt").read_text(), known)

    def test_stops_and_names_every_part_without_a_text(self):
        self.part("own", {"LICENSE": "the text of own"})
        self.part("unknown", {})
        self.part("only-notice", {"NOTICE": "a notice is not a license"})
        self.part("relicensed", {}, license="ISC")  # 적어 둔 라이선스와 지금 밝힌 것이 다르다
        run, _ = self.collect("web")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(
            sorted(re.findall(r"^  (.+)$", run.stderr, re.M)), ["only-notice (MIT)", "relicensed (ISC)", "unknown (MIT)"]
        )

    def test_go_parts_include_the_standard_library(self):
        folder = self.tmp / "mod"
        folder.mkdir()
        (self.tmp / "modules").write_text(f"\nexample.com/one@v1.0.0|{folder}\n\n")
        run, _ = self.collect("go")
        self.assertEqual(run.returncode, 1)
        for name in ("go9.9", "example.com/one@v1.0.0"):
            self.assertIn(name, run.stderr)
        (self.tmp / "goroot").mkdir()
        (self.tmp / "goroot/LICENSE").write_text("the text of go")
        (folder / "COPYING").write_text("the text of one")
        run, text = self.collect("go")
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertIn("==== go9.9 — LICENSE ====\n\nthe text of go", text)
        self.assertIn("==== example.com/one@v1.0.0 — COPYING ====\n\nthe text of one", text)

    def test_an_unread_list_is_not_an_empty_one(self):
        (self.tmp / "goroot").mkdir()
        (self.tmp / "goroot/LICENSE").write_text("the text of go")
        (self.tmp / "modules").write_text("\n\n")
        for case in ("empty", "broken"):
            if case == "broken":
                (self.tmp / "broken").touch()
            for kind in ("go", "web"):
                (self.tmp / "node_modules").mkdir(exist_ok=True)
                run, _ = self.collect(kind)
                self.assertNotEqual(run.returncode, 0, f"{case} {kind}")

    def test_the_table_matches_what_the_web_app_uses(self):
        parts = json.loads((ROOT / "web/package-lock.json").read_text())["packages"]
        lines = [line for line in (LICENSES / "packages.txt").read_text().splitlines() if not line.startswith("#")]
        names = [line.split("|")[0] for line in lines]
        self.assertEqual(names, sorted(set(names)), "이름순으로 한 번씩만 적는다")
        for line in lines:
            name, license, copyright = line.split("|")
            used = {part.get("license") for path, part in parts.items() if path.endswith(f"node_modules/{name}")}
            self.assertIn(license, used, f"{name}: 이제 쓰지 않거나 라이선스가 바뀐 부품")
            self.assertTrue((LICENSES / f"{license}.txt").is_file(), license)
            self.assertRegex(copyright, r"^(Copyright |\(no copyright line published\) https://)", name)


if __name__ == "__main__":
    unittest.main()
