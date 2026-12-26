package server

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"regexp"
	"strings"
)

// 화면 파일에 붙이는 콘텐츠 보안 정책. 화면 시험의 서버(web/e2e/serve.mjs)도 같은 파일을 읽는다.
//
//go:embed webui_csp.txt
var webuiCSP string

var reInlineScript = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)

// pageCSP 는 page 의 정책이다. 정적 내보내기는 스크립트 일부를 페이지 안에 적으므로 그 내용의 해시를 허용한다.
// 그 밖에 끼어든 스크립트는 해시가 맞지 않아 실행되지 않는다.
func pageCSP(page []byte) string {
	allowed := "'self'"
	seen := map[string]bool{}
	for _, m := range reInlineScript.FindAllSubmatch(page, -1) {
		if strings.Contains(strings.ToLower(string(m[1])), "src=") {
			continue
		}
		sum := sha256.Sum256(m[2])
		if source := " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !seen[source] {
			seen[source] = true
			allowed += source
		}
	}
	return strings.ReplaceAll(strings.Join(strings.Fields(webuiCSP), " "), "{scripts}", allowed)
}
