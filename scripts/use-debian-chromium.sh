#!/bin/sh
# Playwright 가 Debian 의 Chromium 을 쓰게 한다. 앱 이미지를 만들 때 실행된다(Dockerfile.local).
#
# `playwright install chromium` 이 받는 것은 이름과 달리 Google Chrome 이다(Chrome for Testing, Widevine 포함).
# Google 약관은 이것을 다시 나눠 주는 것을 허락하지 않으므로, 공개 저장소에 올리는 이미지에 넣을 수 없다.
# Debian 의 Chromium 은 오픈소스이고 보안 갱신도 apt 로 받는다. Playwright 가 찾는 자리에 연결만 만들어 둔다.
# 버전이 맞지 않아 뜨지 않으면 바로 뒤의 check-browser-tools.cjs 가 빌드를 멈춘다.
set -eu
linked=0
places=$(playwright install --dry-run chromium | awk '
  /Install location:/ { place = $3 }
  /Download url:/ { count = split($3, part, "/"); sub(/\.zip$/, "", part[count]); print place "|" part[count] }')
for line in $places; do
  place=${line%%|*}
  folder=${line#*|}
  case "$folder" in
    chrome-headless-shell-*) name=chrome-headless-shell browser=/usr/bin/chromium-headless-shell ;;
    chrome-*) name=chrome browser=/usr/bin/chromium ;;
    *) continue ;;
  esac
  [ -x "$browser" ]
  mkdir -p "$place/$folder"
  ln -s "$browser" "$place/$folder/$name"
  touch "$place/INSTALLATION_COMPLETE" "$place/DEPENDENCIES_VALIDATED"
  linked=$((linked + 1))
done
if [ "$linked" -ne 2 ]; then
  printf 'Playwright 가 브라우저를 찾는 자리를 알아내지 못했습니다:\n%s\n' "$places" >&2
  exit 1
fi
