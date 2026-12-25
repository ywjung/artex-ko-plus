#!/usr/bin/env python3
"""이 커밋까지의 스택 통합 시험(stack.yml)이 통과했는지 본다. 통과했으면 0, 아니면 1 로 끝난다.

공개 이미지의 latest 를 옮기기 전에 publish-image.yml 이 부른다. 스택 시험은 관련 파일이 바뀐 커밋에서만 돈다.
그래서 이 커밋의 시험이 아니라, 이 커밋까지의 이력에서 마지막으로 돈 시험을 본다. 그 시험이 실패했다면 뒤에 문서만
고친 커밋이 와도 고장은 그대로 들어 있다. 아직 돌고 있으면 끝날 때까지 기다린다.

    python3 scripts/stack-test-passed.py <커밋>     (이력을 모두 받은 저장소에서. gh 를 쓴다)
"""

import json
import os
import subprocess
import sys
import time


def last_run(commit):
    listed = subprocess.run(
        ["gh", "run", "list", "--workflow", "stack.yml", "--branch", "main", "--limit", "100",
         "--json", "headSha,event,status,conclusion,url"],
        check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    for run in json.loads(listed):
        # 다른 사람이 자기 저장소의 main 에서 보낸 PR 도 main 으로 나온다. 이 저장소에서 돈 것만 센다.
        if run["event"] not in ("push", "workflow_dispatch"):
            continue
        ancestor = ["git", "merge-base", "--is-ancestor", run["headSha"], commit]
        if subprocess.run(ancestor, stderr=subprocess.DEVNULL).returncode == 0:
            return run
    return None


def main(commit):
    while True:
        run = last_run(commit)
        if run is None:
            print("::error::이 커밋까지 돈 스택 통합 시험이 없어 통과했는지 알 수 없습니다. Actions 에서 한 번 돌려 주세요.")
            return 1
        if run["status"] == "completed":
            break
        print(f"스택 통합 시험이 끝나기를 기다립니다: {run['url']}", flush=True)
        time.sleep(float(os.environ.get("STACK_TEST_POLL", "30")))
    if run["conclusion"] != "success":
        print(f"::error::마지막 스택 통합 시험이 통과하지 못했습니다({run['conclusion']}): {run['url']}")
        return 1
    print(f"스택 통합 시험 통과({run['headSha'][:7]}): {run['url']}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("사용법: stack-test-passed.py <커밋>")
    sys.exit(main(sys.argv[1]))
