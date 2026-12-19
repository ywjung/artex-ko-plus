# 원격 접속 포워더를 켜 둔 설정을 읽는다. local-start.sh 와 remote-access-*.sh 가 불러 쓴다(실행하지 않는다).
#
# 포워더를 컨테이너로 켜 두면 docker-compose.local.yml 의 remote-access 서비스로 뜬다. 이 서비스는
# 프로필로 묶여 있어, compose 를 부르는 쪽이 프로필과 아래 값들을 매번 같게 줘야 컨테이너가 유지된다.
remote_access_state=.local-runtime/remote-access.conf

remote_access_saved() {
  # 설정 파일에서 값 하나를 읽는다. 숫자·점·콜론만 받아, 파일이 바뀌었더라도 명령으로 실행되지 않게 한다.
  sed -n "s/^$1=\\([0-9A-Fa-f.:]*\\)\$/\\1/p" "$remote_access_state" 2>/dev/null | head -n 1
}

# 포워더를 컨테이너로 켜 둔 상태인지.
remote_access_container_enabled() {
  [ "$(remote_access_saved container)" = 1 ]
}

# compose 가 remote-access 서비스에 쓰는 값을 내보낸다. 인자: 포트, 받을 주소, TLS(1|0).
remote_access_export() {
  ARTEX_REMOTE_PORT=$1
  ARTEX_REMOTE_BIND=$2
  ARTEX_REMOTE_TLS_MOUNT=/tls
  [ "$3" = 1 ] || ARTEX_REMOTE_TLS_MOUNT=
  # 인증서(소유자만 읽을 수 있다)를 읽도록 컨테이너를 지금 사용자로 실행한다.
  ARTEX_REMOTE_UID=$(id -u)
  ARTEX_REMOTE_GID=$(id -g)
  export ARTEX_REMOTE_PORT ARTEX_REMOTE_BIND ARTEX_REMOTE_TLS_MOUNT ARTEX_REMOTE_UID ARTEX_REMOTE_GID
}

# 켜 둔 설정 그대로 내보낸다.
remote_access_export_saved() {
  remote_access_export "$(remote_access_saved port)" "$(remote_access_saved bind)" "$(remote_access_saved tls)"
}
