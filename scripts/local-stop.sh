#!/bin/sh
# AegisLoop 스택(앱, DB, 실습 환경, 원격 접속 포워더)을 멈춘다. 데이터와 설정은 그대로 남는다.
# 다시 띄울 때는 ./scripts/local-start.sh 를 실행한다. 원격 접속 포워더와 OpenSearch 는 켜 뒀으면 함께 다시 뜬다.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
. scripts/local-env.sh

if [ ! -s .env.local ]; then
  printf '설치된 적이 없습니다(.env.local 없음). 멈출 것이 없습니다.\n' >&2
  exit 1
fi
if ! docker_ready; then
  printf '%s\n' "$docker_why" >&2
  if [ "$docker_off" = true ]; then
    printf '지금은 앱도 멈춰 있지만 Docker 를 켜면 다시 올라옵니다. 계속 멈춰 두려면 그때 이 스크립트를 다시 실행하세요.\n' >&2
  fi
  exit 1
fi
# 프로필을 주지 않으면 원격 접속 포워더와 OpenSearch 가 멈추지 않고 남는다.
docker compose --env-file .env.local -f docker-compose.local.yml --profile remote-access --profile opensearch stop
printf 'AegisLoop 를 멈췄습니다. 다시 띄우려면 ./scripts/local-start.sh 를 실행하세요.\n'
