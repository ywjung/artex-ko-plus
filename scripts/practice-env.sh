# 실습 환경(Juice Shop, 감사 프록시, OpenSearch)을 compose 로 띄울 때 쓰는 값과 함수.
# local-start.sh, opensearch-*.sh, 백업·복원·상태 스크립트가 불러 쓴다(실행하지 않는다).
#
# 이름에 대해: 처음에는 전부 "실습(practice)" 환경이었다. 지금은 OpenSearch·로그 수집기·Dashboards 를
# 실제로 쓰는 구성 요소로 보고 서비스와 스크립트의 이름에서 practice 를 뗐다. 아래 이름들은 데이터나
# 저장된 설정이 그 이름을 가리키고 있어 그대로 둔다. 바꾸면 쓰던 설치와 예전 백업이 맞지 않게 된다.
#   .local-runtime/practice-opensearch/        비밀값과 인증서 (백업 안의 경로)
#   볼륨 practice-os-data, practice-os-shipper-state
#   네트워크 이름 practice-opensearch            저장해 둔 로그 연결의 주소
#   인덱스 practice-*, 환경 변수 ARTEX_PRACTICE_*·PRACTICE_OS_*
#
# 실습 환경은 docker-compose.local.yml 의 서비스다. Juice Shop 과 감사 프록시는 기본으로 뜨고,
# OpenSearch 는 프로필로 묶여 있어 켜 둔 표시(enabled 파일)가 있을 때만 스택과 함께 뜬다.
practice_secrets=.local-runtime/practice-opensearch
practice_tls=$practice_secrets/tls
practice_logs=evidence-local/juice-shop-defense/logs
practice_web_logs=evidence-local/web-logs
practice_blocklist=data/practice-blocklist
practice_rules=data/practice-rules/rules.json

# 감사 프록시가 기록 폴더에 쓸 수 있게 폴더를 만들고, 컨테이너를 지금 사용자로 실행하게 한다.
# 컨테이너에 파일 하나씩 붙여 쓰는 스크립트·설정·인증서의 내용 표시도 함께 내보낸다. compose 는 이 값을
# 컨테이너의 label 로 두므로, 파일 내용이 바뀌면 다음에 띄울 때 그 컨테이너만 새로 만든다. (이 값이 없으면
# 파일을 고치거나 새로 받아도 컨테이너는 예전 내용을 쥔 채로 계속 돈다.)
# compose 로 컨테이너를 띄우는 스크립트는 모두 이 함수를 먼저 부른다. 그래야 같은 값으로 띄운다.
practice_prepare() {
  mkdir -p "$practice_logs" "$practice_web_logs"
  chmod 700 evidence-local/juice-shop-defense "$practice_logs" "$practice_web_logs"
  # 앱이 승인한 출발지 차단 목록을 쓰고 감사 프록시가 읽는 폴더. 프록시는 다른 사용자로 돌 수 있어 누구나
  # 읽을 수 있게 두고, 바깥의 data(700)가 이 기기의 다른 사용자를 막는다. 먼저 만들어 두지 않으면 docker 가
  # root 소유로 만든다.
  mkdir -p "$practice_blocklist"
  chmod 755 "$practice_blocklist"
  practice_opensearch_modes
  PRACTICE_UID=$(id -u)
  PRACTICE_GID=$(id -g)
  PRACTICE_PROXY_SUM=$(practice_sum scripts/practice-audit-proxy.mjs)
  PRACTICE_OS_SUM=$(practice_sum lab/practice-opensearch/opensearch.yml "$practice_tls/node.pem")
  PRACTICE_SHIPPER_SUM=$(practice_sum lab/practice-opensearch/fluent-bit.conf lab/practice-opensearch/parsers.conf lab/practice-opensearch/skip-shipped.lua "$practice_tls/root-ca.pem")
  PRACTICE_DASHBOARDS_SUM=$(practice_sum lab/practice-opensearch/dashboards.yml "$practice_tls/root-ca.pem")
  export PRACTICE_UID PRACTICE_GID PRACTICE_PROXY_SUM PRACTICE_OS_SUM PRACTICE_SHIPPER_SUM PRACTICE_DASHBOARDS_SUM
}

# OpenSearch·로그 수집기·Dashboards 컨테이너(uid 1000)가 읽는 파일은 누구나 읽을 수 있어야 한다.
# 바깥 폴더(700)가 이 기기의 다른 사용자를 막는다. 백업에서 풀어 놓은 파일은 복원 스크립트의 umask(077)
# 때문에 600 이 되는데, Linux 에서는 그러면 컨테이너가 인증서를 읽지 못해 OpenSearch 가 뜨자마자 죽는다
# (macOS 의 Docker Desktop 은 파일 권한을 가려 줘서 드러나지 않는다). 띄우기 전에 늘 맞춰 둔다.
practice_opensearch_modes() {
  # 설정 파일도 그렇다. 소유자만 읽게 받아 둔 소스(umask 077)에서도 떠야 한다.
  chmod -R a+rX lab/practice-opensearch 2>/dev/null || true
  for practice_file in "$practice_tls/root-ca.pem" "$practice_tls/node.pem" "$practice_tls/node-key.pem" \
    "$practice_secrets/internal_users.yml"; do
    if [ -f "$practice_file" ]; then
      chmod 644 "$practice_file"
    fi
  done
  for practice_file in "$practice_secrets" "$practice_tls"; do
    if [ -d "$practice_file" ]; then
      chmod 700 "$practice_file"
    fi
  done
  unset practice_file
}

practice_sum() {
  cat "$@" 2>/dev/null | cksum | tr -s ' \t' '-'
}

# OpenSearch 를 띄우는 데 필요한 파일(이 기기에서 만든 인증서와 첫 기동용 계정 파일)이 다 있는지.
practice_opensearch_identity_ready() {
  [ -s "$practice_tls/root-ca.pem" ] && [ -s "$practice_tls/node.pem" ] && [ -s "$practice_tls/node-key.pem" ] &&
    [ -s "$practice_tls/admin.pem" ] && [ -s "$practice_tls/admin-key.pem" ] && [ -s "$practice_secrets/internal_users.yml" ]
}

# OpenSearch 를 켜 둔 상태인지. 비밀값과 인증서 파일이 없으면 compose 가 띄울 수 없으므로 함께 본다.
practice_opensearch_enabled() {
  [ -f "$practice_secrets/enabled" ] && [ -s "$practice_secrets/compose.env" ] && practice_opensearch_identity_ready
}

# 켜 두었지만 예전 구성(누구나 개인 키를 아는 OpenSearch 데모 인증서)으로 떠 있는 상태인지.
# 이때 스택은 OpenSearch 를 건드리지 않는다. opensearch-start.sh 를 실행하면 자체 인증서로 바꾼다.
practice_opensearch_outdated() {
  [ -f "$practice_secrets/enabled" ] && [ -s "$practice_secrets/compose.env" ] && ! practice_opensearch_identity_ready
}

practice_opensearch_image() {
  docker compose --env-file .env.local -f docker-compose.local.yml --profile opensearch config --images |
    grep -E '(^|/)opensearchproject/opensearch[:@]' | head -n 1
}

# OpenSearch 가 쓸 인증서를 이 기기에서 만든다: 루트 CA, 노드 인증서, 관리용 클라이언트 인증서.
# 데모 인증서는 개인 키가 공개되어 있어, 포트에 닿기만 하면 누구나 최고 관리자가 될 수 있다.
# CA 의 개인 키는 서명을 마친 뒤 지운다. 인증서를 다시 만들려면 tls 폴더를 지우고 다시 실행한다.
practice_opensearch_tls() {
  command -v openssl >/dev/null 2>&1 || {
    printf 'openssl 이 없어 OpenSearch 인증서를 만들 수 없습니다. 설치한 뒤 다시 실행하세요.\n' >&2
    return 1
  }
  practice_tls_new=$practice_tls.new
  rm -rf "$practice_tls_new"
  mkdir -p "$practice_tls_new"
  chmod 700 "$practice_tls_new"
  practice_tls_abs=$(cd "$practice_tls_new" && pwd)
  # 이름(CN)은 설정 파일로 준다. LibreSSL(macOS)은 prompt = no 일 때 -subj 를 따르지 않는다.
  # 노드·관리 인증서에는 SKI·AKI 를 넣는다. Python 3.13 부터 ssl.create_default_context() 가 켜는
  # 엄격 검사(VERIFY_X509_STRICT)는 AKI 가 없는 인증서를 거부한다(stack-smoke.sh 가 그렇게 접속한다).
  practice_tls_config() {
    cat > "$practice_tls_abs/openssl.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = $1
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[v3_node]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:practice-opensearch, DNS:opensearch, DNS:localhost, IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[v3_admin]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
  }
  (
    days=${ARTEX_PRACTICE_OS_CERT_DAYS:-3650}
    practice_tls_config artex-practice-ca
    cd "$practice_tls_new" || exit 1
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days "$days" -config openssl.cnf -extensions v3_ca \
      -keyout ca-key.pem -out root-ca.pem 2>/dev/null || exit 1
    for pair in node:practice-opensearch admin:artex-practice-admin; do
      name=${pair%%:*}
      practice_tls_config "${pair#*:}"
      openssl req -new -newkey rsa:2048 -nodes -sha256 -config openssl.cnf \
        -keyout "$name-key.raw" -out "$name.csr" 2>/dev/null || exit 1
      openssl x509 -req -in "$name.csr" -CA root-ca.pem -CAkey ca-key.pem -CAcreateserial -sha256 -days "$days" \
        -extfile openssl.cnf -extensions "v3_$name" -out "$name.pem" 2>/dev/null || exit 1
      # OpenSearch 는 PKCS#8 형식의 키만 읽는다.
      openssl pkcs8 -topk8 -nocrypt -in "$name-key.raw" -out "$name-key.pem" || exit 1
      [ "$(openssl x509 -in "$name.pem" -noout -subject | sed 's/.*CN *= *//')" = "${pair#*:}" ] || exit 1
    done
    rm -f ca-key.pem root-ca.srl ./*.raw ./*.csr openssl.cnf
    # 컨테이너(uid 1000)가 읽는 세 파일은 누구나 읽게 둔다. 바깥 폴더(700)가 이 기기의 다른 사용자를 막는다.
    chmod 644 root-ca.pem node.pem node-key.pem
    chmod 600 admin.pem admin-key.pem
  ) || {
    rm -rf "$practice_tls_new"
    printf 'OpenSearch 인증서를 만들지 못했습니다.\n' >&2
    return 1
  }
  rm -rf "$practice_tls"
  mv "$practice_tls_new" "$practice_tls"
}

# 데이터가 없는 OpenSearch 가 처음 뜰 때 만들 계정 파일. 관리자(admin)와 Dashboards 서버 계정(kibanaserver)만
# 넣는다. 데모 구성의 기본 계정(kibanaro, logstash, readall 등)은 만들지 않는다. 비밀번호는 해시로만 들어간다.
# 이미 데이터가 있는 OpenSearch 는 이 파일을 읽지 않는다(계정은 데이터 안에 있다).
practice_opensearch_users_file() {
  practice_image=$(practice_opensearch_image)
  [ -n "$practice_image" ] || { printf 'OpenSearch 이미지 이름을 찾지 못했습니다.\n' >&2; return 1; }
  practice_hash() {
    PRACTICE_HASH_INPUT=$(sed -n "s/^$1=//p" "$practice_secrets/compose.env") \
      docker run --rm --network none -e PRACTICE_HASH_INPUT \
      --entrypoint /usr/share/opensearch/plugins/opensearch-security/tools/hash.sh "$practice_image" \
      -env PRACTICE_HASH_INPUT 2>/dev/null | grep '^\$2' | tail -n 1
  }
  practice_admin_hash=$(practice_hash PRACTICE_OS_ADMIN_PASSWORD)
  practice_dash_hash=$(practice_hash PRACTICE_OS_DASHBOARDS_PASSWORD)
  if [ -z "$practice_admin_hash" ] || [ -z "$practice_dash_hash" ]; then
    printf 'OpenSearch 계정의 비밀번호 해시를 만들지 못했습니다.\n' >&2
    return 1
  fi
  {
    printf '_meta:\n  type: "internalusers"\n  config_version: 2\n'
    printf 'admin:\n  hash: "%s"\n  reserved: true\n  backend_roles: ["admin"]\n  description: "practice admin"\n' "$practice_admin_hash"
    printf 'kibanaserver:\n  hash: "%s"\n  reserved: true\n  description: "practice Dashboards server account"\n' "$practice_dash_hash"
  } > "$practice_secrets/internal_users.yml"
  chmod 644 "$practice_secrets/internal_users.yml" # 해시만 있다. 컨테이너(uid 1000)가 읽는다.
  unset practice_admin_hash practice_dash_hash
}

# 위 두 가지를 없을 때만 만든다. 인증서를 새로 만들었으면 practice_tls_created=true 로 알린다.
practice_opensearch_identity() {
  practice_tls_created=false
  if ! [ -s "$practice_tls/node.pem" ] || ! [ -s "$practice_tls/node-key.pem" ] || ! [ -s "$practice_tls/root-ca.pem" ] ||
    ! [ -s "$practice_tls/admin.pem" ] || ! [ -s "$practice_tls/admin-key.pem" ]; then
    practice_opensearch_tls || return 1
    practice_tls_created=true
  fi
  [ -s "$practice_secrets/internal_users.yml" ] || practice_opensearch_users_file || return 1
}

# 예전에는 실습 환경이 스택과 따로 된 compose 프로젝트였다. 그때 OpenSearch 프로젝트의 이름.
# 기본 스택(artex-local)일 때만 찾는다. 다른 이름으로 띄운 스택이 기본 스택의 데이터를 가져가지 않게 한다.
practice_opensearch_legacy_project() {
  if [ -n "${PRACTICE_OS_LEGACY_PROJECT+x}" ]; then
    printf '%s' "$PRACTICE_OS_LEGACY_PROJECT"
  elif [ "${ARTEX_PROJECT_NAME:-artex-local}" = artex-local ]; then
    printf 'artex-practice-opensearch'
  fi
}

practice_project_containers() {
  docker ps -aq --filter "label=com.docker.compose.project=$1"
}

# 예전 방식의 Juice Shop 과 감사 프록시를 치운다. 같은 포트와 이름을 쓰므로 남아 있으면 새 서비스가 뜨지 못한다.
# 컨테이너에 남는 데이터는 없다(Juice Shop 은 뜰 때마다 초기 상태다). 요청 기록(evidence-local)은 그대로다.
# OpenSearch 는 데이터가 있으므로 여기서 건드리지 않고 opensearch-start.sh 가 옮긴다.
practice_retire_legacy() {
  [ "${ARTEX_PROJECT_NAME:-artex-local}" = artex-local ] || return 0
  practice_retired=false
  for practice_old in artex-practice-observer artex-practice; do
    practice_ids=$(practice_project_containers "$practice_old")
    [ -n "$practice_ids" ] || continue
    # shellcheck disable=SC2086 # 컨테이너 ID 여러 개를 낱말로 나눠 넘긴다.
    docker rm -f $practice_ids >/dev/null
    practice_retired=true
  done
  for practice_net in artex-practice-observe artex-practice_default; do
    docker network inspect "$practice_net" >/dev/null 2>&1 || continue
    docker network disconnect "$practice_net" artex-local-artex-1 >/dev/null 2>&1 || true
    docker network rm "$practice_net" >/dev/null 2>&1 || true
    practice_retired=true
  done
  if [ "$practice_retired" = true ]; then
    printf '예전 방식으로 떠 있던 실습 대상(Juice Shop, 감사 프록시)을 정리했습니다. 이제 스택과 함께 뜹니다.\n'
  fi
}

# 서비스 이름을 바꾸기 전의 이름(practice-*)으로 떠 있는 컨테이너를 치운다. 같은 포트를 쓰므로 남아 있으면
# 새 이름의 서비스가 뜨지 못한다. 데이터는 볼륨에 있어 그대로 이어진다.
practice_retire_renamed() {
  practice_renamed=false
  for practice_old in practice-juice-shop practice-observer practice-dashboards practice-log-shipper practice-opensearch; do
    practice_ids=$(docker ps -aq --filter "label=com.docker.compose.project=${ARTEX_PROJECT_NAME:-artex-local}" \
      --filter "label=com.docker.compose.service=$practice_old")
    [ -n "$practice_ids" ] || continue
    # shellcheck disable=SC2086 # 컨테이너 ID 여러 개를 낱말로 나눠 넘긴다.
    docker rm -f $practice_ids >/dev/null
    practice_renamed=true
  done
  if [ "$practice_renamed" = true ]; then
    printf '예전 이름(practice-*)의 컨테이너를 정리했습니다. 새 이름으로 다시 뜹니다.\n'
  fi
}
