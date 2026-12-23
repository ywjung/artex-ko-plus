#!/bin/sh
# 에이전트 명령이 앱의 비밀값에 닿지 못하는지 앱 이미지 안에서 시험한다(agentuser 패키지).
# 사용법: ./scripts/agent-user-test.sh [이미지]   (기본: artex-ko-local:dev, Go 가 있어야 한다)
# 새 컨테이너에서 돌고 끝나면 지운다. 떠 있는 앱과 데이터는 건드리지 않는다.
set -eu
cd "$(dirname "$0")/.."
image=${1:-${ARTEX_LOCAL_IMAGE:-artex-ko-local:dev}}
work=$(mktemp -d "${TMPDIR:-/tmp}/artex-agent-user.XXXXXX")
trap 'rm -rf "$work"' EXIT
arch=$(docker image inspect --format '{{.Architecture}}' "$image")
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go test -c -o "$work/agentuser.test" ./agentuser
docker run --rm --init -v "$work:/test:ro" -e ARTEX_AGENT_USER_TEST=1 --entrypoint /test/agentuser.test "$image" -test.v
