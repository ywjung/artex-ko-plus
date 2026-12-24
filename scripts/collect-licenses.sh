#!/bin/sh
# 앱에 함께 들어가는 오픈소스의 저작권 표시와 라이선스 원문을 파일 하나로 모은다. 이미지를 만들 때 실행된다.
# 대부분의 라이선스(MIT, BSD, Apache-2.0)가 실행 파일을 나눠 줄 때 이 원문을 함께 줄 것을 요구한다.
#
#   collect-licenses.sh go  <파일>    실행 파일에 링크되는 Go 모듈(저장소 폴더에서)
#   collect-licenses.sh web <파일>    화면에 들어가는 npm 패키지(web 폴더에서)
set -eu
kind=${1:?go 나 web}
out=${2:?저장할 파일}
case "$kind" in
  go) list=$(go list -deps -tags embedui -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}|{{.Dir}}{{end}}{{end}}' ./cmd/artex | sort -u) ;;
  web) list=$(npm ls --omit=dev --all --parseable | sed '1d' | sort -u | sed 's#.*/node_modules/\(.*\)#\1|&#') ;;
  *) printf '알 수 없는 종류: %s\n' "$kind" >&2; exit 2 ;;
esac
mkdir -p "$(dirname "$out")"
: >"$out"
count=0
# 이 파일들의 경로에는 공백이 없다(모듈 캐시와 node_modules).
for line in $list; do
  name=${line%%|*}
  dir=${line#*|}
  for file in "$dir"/LICEN[SC]E* "$dir"/licen[sc]e* "$dir"/COPYING* "$dir"/NOTICE*; do
    [ -f "$file" ] || continue
    printf '==== %s — %s ====\n\n' "$name" "${file##*/}" >>"$out"
    cat "$file" >>"$out"
    printf '\n\n' >>"$out"
    count=$((count + 1))
  done
done
if [ "$count" -eq 0 ]; then
  printf '라이선스 원문을 하나도 찾지 못했습니다(%s).\n' "$kind" >&2
  exit 1
fi
printf '%s: 라이선스 원문 %s개\n' "$kind" "$count"
