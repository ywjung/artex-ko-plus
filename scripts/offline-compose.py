#!/usr/bin/env python3
"""오프라인 묶음(make-offline-bundle.sh)에 넣을 compose 파일을 만든다. 손으로 부를 일은 없다.

  offline-compose.py --version V [--opensearch] FILE   FILE 을 고치고, 담을 이미지를 「종류|원본|이름」으로 찍는다
  offline-compose.py --digest linux/amd64 < 목록        레지스트리의 이미지 목록에서 그 CPU 용의 digest 를 찍는다

고친 compose 파일에는 build 가 없고 모든 이미지가 pull_policy: never 라, 서버에서 빌드하거나 받지 않는다.
"""

import argparse
import json
import re
import sys

PREFIX = "aegisloop-offline/"
SERVICE = re.compile(r"^  ([a-z0-9-]+):\s*$")
DEFAULTED = re.compile(r"^\$\{[A-Z_]+:-([^}]+)\}$")


def split_services(lines):
    """services: 아래를 (이름 또는 None, 줄들) 로 나눈다."""
    blocks, name, current, inside = [], None, [], False
    for line in lines:
        if re.match(r"^\S", line) and not line.startswith("#"):
            inside = line.startswith("services:")
            found = None
            start = True
        else:
            found = SERVICE.match(line) if inside else None
            start = bool(found)
        if start:
            blocks.append((name, current))
            name, current = (found.group(1) if found else None), []
        current.append(line)
    blocks.append((name, current))
    return blocks


def rewrite(text, version, opensearch):
    """고친 compose 파일과 담을 이미지 목록을 돌려준다."""
    images, seen, out = [], set(), []
    built = {}
    blocks = split_services(text.splitlines(keepends=True))
    for name, lines in blocks:
        image = next((m.group(1) for line in lines if (m := re.match(r"^    image:\s*(\S+)", line))), None)
        dockerfile = next((m.group(1) for line in lines if (m := re.match(r"^      dockerfile:\s*(\S+)", line))), None)
        if name and image and dockerfile:
            built[image] = dockerfile
    for name, lines in blocks:
        image = next((m.group(1) for line in lines if (m := re.match(r"^    image:\s*(\S+)", line))), None)
        if name is None:
            out.extend(lines)
            continue
        if image is None:
            raise ValueError(f"{name}: image 가 없습니다")
        default = DEFAULTED.match(image)
        plain = default.group(1) if default else image
        if image in built:
            target = PREFIX + plain.rsplit(":", 1)[0] + ":" + version
            entry = ("build", built[image], target)
        else:
            tagged = plain.split("@", 1)[0]
            if ":" not in tagged.rsplit("/", 1)[-1]:
                raise ValueError(f"{name}: 이미지에 버전이 없습니다: {image}")
            target = PREFIX + tagged
            entry = ("pull", plain, target)
        wanted = opensearch or not any('profiles: ["opensearch"]' in line for line in lines)
        if wanted and target not in seen:
            seen.add(target)
            images.append(entry)
        in_build = False
        for line in lines:
            if re.match(r"^    build:\s*$", line):
                in_build = True
                continue
            if in_build and re.match(r"^ {5,}\S", line):
                continue
            in_build = False
            if re.match(r"^    pull_policy:", line):
                continue
            if re.match(r"^    image:", line):
                out.append(f"    image: {target}\n    pull_policy: never\n")
                continue
            out.append(line)
    return "".join(out), images


def platform_digest(index, platform):
    os_name, arch = platform.split("/", 1)
    for item in index.get("manifests", []):
        found = item.get("platform", {})
        if (found.get("os"), found.get("architecture")) == (os_name, arch):
            return item["digest"]
    raise ValueError(f"이 이미지에는 {platform} 용이 없습니다")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version")
    parser.add_argument("--opensearch", action="store_true")
    parser.add_argument("--digest", metavar="PLATFORM")
    parser.add_argument("file", nargs="?")
    args = parser.parse_args()
    if args.digest:
        print(platform_digest(json.load(sys.stdin), args.digest))
        return
    if not args.version or not args.file:
        parser.error("--version 과 파일이 필요합니다")
    with open(args.file, encoding="utf-8") as source:
        text, images = rewrite(source.read(), args.version, args.opensearch)
    with open(args.file, "w", encoding="utf-8") as target:
        target.write(text)
    for entry in images:
        print("|".join(entry))


if __name__ == "__main__":
    try:
        main()
    except ValueError as err:
        sys.exit(f"offline-compose: {err}")
