#!/usr/bin/env bash
#
# 실습 SIEM 탐지 규칙 검사(test_siem_rules.py)를 컨테이너 안에서 돌린다. 호스트에는 아무것도 설치하지
# 않고 저장소에도 아무것도 쓰지 않는다. CI(.github/workflows/ci.yml)도 이 스크립트를 그대로 부른다.
#
# 컨테이너에는 검사에 필요한 것만 읽기 전용으로 넣는다: 규칙·예시 이벤트·검사(lab/practice-opensearch)와
# 인덱스 매핑·샘플 데이터를 가진 scripts/opensearch-setup.py. 설치 폴더의 비밀 정보(.local-runtime 등)는
# 넣지 않는다.
#
# 사용법: lab/practice-opensearch/tests/run.sh
# 환경 변수: PYTHON_IMAGE    (기본 python:3.12-slim)
#            PYSIGMA_VERSION (기본 2.0.0, detections/tests 와 같은 기준 버전)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
PYTHON_IMAGE="${PYTHON_IMAGE:-python:3.12-slim}"
PYSIGMA_VERSION="${PYSIGMA_VERSION:-2.0.0}"

docker run --rm \
  -v "$REPO/lab/practice-opensearch:/repo/lab/practice-opensearch:ro" \
  -v "$REPO/scripts/opensearch-setup.py:/repo/scripts/opensearch-setup.py:ro" \
  -v "$REPO/scripts/practice-audit-proxy.mjs:/repo/scripts/practice-audit-proxy.mjs:ro" \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e PYSIGMA_VERSION="$PYSIGMA_VERSION" \
  "$PYTHON_IMAGE" sh -c '
    pip install --quiet --disable-pip-version-check --root-user-action=ignore "pysigma==$PYSIGMA_VERSION" &&
    python3 -m unittest discover -s /repo/lab/practice-opensearch/tests -p "test_*.py" -v'
