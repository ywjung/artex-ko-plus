#!/bin/sh
# 예전 이름. 지금 이름은 scripts/opensearch-start.sh 이고, 이 파일은 그쪽으로 넘기기만 한다.
exec "$(dirname -- "$0")/opensearch-start.sh" "$@"
