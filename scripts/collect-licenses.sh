#!/bin/sh
# 앱에 함께 들어가는 오픈소스의 저작권 표시와 라이선스 원문을 파일 하나로 모은다. 이미지를 만들 때 실행된다.
# 대부분의 라이선스(MIT, BSD, Apache-2.0)가 실행 파일을 나눠 줄 때 이 원문을 함께 줄 것을 요구한다.
# 원문 없이 배포되는 부품은 licenses/packages.txt 에 적은 것으로 채운다. 거기에도 없으면 실패한다.
#
#   collect-licenses.sh go  <파일>    실행 파일에 링크되는 Go 표준 라이브러리와 모듈(저장소 폴더에서)
#   collect-licenses.sh web <파일>    화면에 들어가는 npm 패키지(web 폴더에서)
set -eu
kind=${1:?go 나 web}
out=${2:?저장할 파일}
known=$(dirname "$0")/licenses
std=
case "$kind" in
  go)
    # -e: 화면을 아직 빌드하지 않아 넣을 파일이 없어도 부품 목록은 나온다.
    list=$(go list -e -deps -tags embedui -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}|{{.Dir}}{{end}}{{end}}' ./cmd/artex)
    list=$(printf '%s\n' "$list" | sort -u)
    # 표준 라이브러리는 모듈이 아니라서 목록에 없다. Homebrew 의 Go 는 원문을 GOROOT 바로 위에 둔다.
    goroot=$(go env GOROOT)
    [ -f "$goroot/LICENSE" ] || goroot=${goroot%/*}
    std="$(go env GOVERSION)|$goroot"
    ;;
  web)
    list=$(npm ls --omit=dev --all --parseable)
    # sharp 와 @img 는 Next 서버가 그림을 바꿀 때 쓴다. 정적 파일로 만든 화면에는 들어가지 않는다.
    list=$(printf '%s\n' "$list" | sed '1d' | sort -u | sed 's#.*/node_modules/\(.*\)#\1|&#' | grep -v -e '^sharp|' -e '^@img/')
    ;;
  *) printf '알 수 없는 종류: %s\n' "$kind" >&2; exit 2 ;;
esac
[ -n "$list" ] || { printf '부품 목록이 비어 있습니다(%s).\n' "$kind" >&2; exit 1; }

# add 부품 제목 파일 [저작권 표시] : 원문 하나를 이어 붙인다.
add() {
  printf '==== %s — %s ====\n\n' "$1" "$2" >>"$out"
  [ -z "${4:-}" ] || printf '%s\n\n' "$4" >>"$out"
  cat "$3" >>"$out"
  printf '\n\n' >>"$out"
  count=$((count + 1))
}

mkdir -p "$(dirname "$out")"
: >"$out"
count=0
missing=
# 이 파일들의 경로에는 공백이 없다(모듈 캐시와 node_modules).
for line in $std $list; do
  name=${line%%|*}
  dir=${line#*|}
  found=
  for file in "$dir"/[Ll][Ii][Cc][Ee][Nn][CcSs][Ee]* "$dir"/[Cc][Oo][Pp][Yy][Ii][Nn][Gg]* "$dir"/[Nn][Oo][Tt][Ii][Cc][Ee]*; do
    [ -f "$file" ] || continue
    add "$name" "${file##*/}" "$file"
    case "${file##*/}" in [Nn]*) ;; *) found=1 ;; esac # NOTICE 는 라이선스 원문이 아니다
  done
  [ -z "$found" ] || continue
  declared=$(sed -n 's/^ *"license": *"\([^"]*\)".*/\1/p' "$dir/package.json" 2>/dev/null | head -n 1)
  entry=$(awk -F'|' -v name="$name" '$1 == name { print $2 "|" $3 }' "$known/packages.txt")
  if [ -n "$declared" ] && [ "${entry%%|*}" = "$declared" ] && [ -f "$known/$declared.txt" ]; then
    add "$name" "$declared" "$known/$declared.txt" "${entry#*|}"
  else
    missing="$missing
  $name (${declared:-밝힌 라이선스 없음})"
  fi
done
if [ -n "$missing" ]; then
  printf '라이선스 원문이 없는 부품이 있습니다(%s). scripts/licenses/packages.txt 에 적거나 다른 부품으로 바꾸세요:%s\n' "$kind" "$missing" >&2
  exit 1
fi
printf '%s: 라이선스 원문 %s개\n' "$kind" "$count"
