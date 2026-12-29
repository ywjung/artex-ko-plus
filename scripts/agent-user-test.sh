#!/bin/sh
# 에이전트 명령이 앱의 비밀값에 닿지 못하고(agentuser 패키지) 막힌 주소로 연결하지 못하는지(netguard 패키지)
# 앱 이미지 안에서 시험한다.
# 사용법: ./scripts/agent-user-test.sh [이미지]   (기본: artex-ko-local:dev, Go 가 있어야 한다)
# 새 컨테이너에서 돌고 끝나면 지운다. 떠 있는 앱과 데이터는 건드리지 않는다.
set -eu
cd "$(dirname "$0")/.."
image=${1:-${ARTEX_LOCAL_IMAGE:-artex-ko-local:dev}}
work=$(mktemp -d "${TMPDIR:-/tmp}/artex-agent-user.XXXXXX")
trap 'rm -rf "$work"' EXIT
arch=$(docker image inspect --format '{{.Architecture}}' "$image")
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go test -c -o "$work/" ./agentuser ./netguard
docker run --rm --init -v "$work:/test:ro" -e ARTEX_AGENT_USER_TEST=1 --entrypoint /test/agentuser.test "$image" -test.v
# 규칙은 이 컨테이너의 네트워크에만 걸린다. 이름 서버는 시험이 컨테이너 안에 띄운 것을 쓴다. 검색 도메인이 있는
# 서버(클라우드가 그렇다)에서는 거부된 이름을 도메인을 붙여 다시 묻으므로 그 조건도 넣는다.
docker run --rm --init --cap-add NET_ADMIN --dns 127.0.0.253 --dns-search search.test -v "$work:/test:ro" -e ARTEX_AGENT_USER_TEST=1 --entrypoint /test/netguard.test "$image" -test.v
