package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func staticTestSite() *staticSite {
	big := strings.Repeat("console.log('aegisloop');\n", 200)
	return newStaticSite(fstest.MapFS{
		"index.html":               {Data: []byte("<html>home</html>")},
		"help/index.html":          {Data: []byte("<html>" + strings.Repeat("help ", 400) + "</html>")},
		"login.html":               {Data: []byte("<html>login</html>")},
		"_next/static/chunks/a.js": {Data: []byte(big)},
		"help-docs/guide.md":       {Data: []byte("# guide\n" + strings.Repeat("text ", 400))},
		"help-docs/shot.jpg":       {Data: bytes.Repeat([]byte{0xff, 0xd8, 0x00, 0x11}, 600)},
		"favicon.ico":              {Data: []byte{0, 0, 1, 0}},
	})
}

func staticGet(t *testing.T, site *staticSite, target string, header map[string]string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for key, value := range header {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	site.ServeHTTP(rec, req)
	return rec.Result()
}

func TestStaticSiteResolvesExportLayout(t *testing.T) {
	site := staticTestSite()
	cases := []struct {
		target string
		status int
		want   string
	}{
		{"/", 200, "home"},
		{"/help/", 200, "help "},
		{"/help", 200, "help "},
		{"/login", 200, "login"},
		// An unknown route is left to client-side routing.
		{"/function/tasks/detail/", 200, "home"},
		// An unknown file must not come back as an HTML page.
		{"/help-docs/missing.md", 404, ""},
		{"/_next/static/chunks/missing.js", 404, ""},
		{"/../../etc/passwd", 200, "home"},
	}
	for _, tc := range cases {
		res := staticGet(t, site, tc.target, nil)
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != tc.status {
			t.Errorf("%s: status %d, want %d", tc.target, res.StatusCode, tc.status)
		}
		if tc.want != "" && !strings.Contains(string(body), tc.want) {
			t.Errorf("%s: body %.40q does not contain %q", tc.target, body, tc.want)
		}
	}
}

func TestStaticSiteCachePolicy(t *testing.T) {
	site := staticTestSite()
	for target, want := range map[string]string{
		"/_next/static/chunks/a.js": "public, max-age=31536000, immutable",
		"/help/":                    "no-cache",
		"/help-docs/guide.md":       "no-cache",
		"/help-docs/shot.jpg":       "no-cache",
	} {
		res := staticGet(t, site, target, nil)
		if got := res.Header.Get("Cache-Control"); got != want {
			t.Errorf("%s: Cache-Control %q, want %q", target, got, want)
		}
		if res.Header.Get("ETag") == "" {
			t.Errorf("%s: no ETag", target)
		}
	}
}

func TestStaticSiteRevalidatesWithETag(t *testing.T) {
	site := staticTestSite()
	first := staticGet(t, site, "/help/", nil)
	etag := first.Header.Get("ETag")
	second := staticGet(t, site, "/help/", map[string]string{"If-None-Match": etag})
	if second.StatusCode != http.StatusNotModified {
		t.Fatalf("status %d, want 304", second.StatusCode)
	}
	if body, _ := io.ReadAll(second.Body); len(body) != 0 {
		t.Fatalf("304 carried a body of %d bytes", len(body))
	}
}

func TestStaticSiteGzip(t *testing.T) {
	site := staticTestSite()
	plain := staticGet(t, site, "/_next/static/chunks/a.js", nil)
	plainBody, _ := io.ReadAll(plain.Body)
	if plain.Header.Get("Content-Encoding") != "" {
		t.Fatalf("compressed without Accept-Encoding")
	}

	zipped := staticGet(t, site, "/_next/static/chunks/a.js", map[string]string{"Accept-Encoding": "br, gzip"})
	if zipped.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding %q, want gzip", zipped.Header.Get("Content-Encoding"))
	}
	if !strings.Contains(zipped.Header.Get("Vary"), "Accept-Encoding") {
		t.Fatalf("Vary %q lacks Accept-Encoding", zipped.Header.Get("Vary"))
	}
	if zipped.Header.Get("ETag") == plain.Header.Get("ETag") {
		t.Fatalf("compressed and plain responses share an ETag")
	}
	if ctype := zipped.Header.Get("Content-Type"); !strings.Contains(ctype, "javascript") {
		t.Fatalf("Content-Type %q", ctype)
	}
	zipBody, _ := io.ReadAll(zipped.Body)
	if len(zipBody) >= len(plainBody) {
		t.Fatalf("gzip body %d bytes is not smaller than %d", len(zipBody), len(plainBody))
	}
	reader, err := gzip.NewReader(bytes.NewReader(zipBody))
	if err != nil {
		t.Fatal(err)
	}
	unzipped, _ := io.ReadAll(reader)
	if !bytes.Equal(unzipped, plainBody) {
		t.Fatalf("gzip body does not decode to the file")
	}

	// Not compressed: images, tiny files, refused gzip, byte ranges.
	for target, header := range map[string]map[string]string{
		"/help-docs/shot.jpg":       {"Accept-Encoding": "gzip"},
		"/":                         {"Accept-Encoding": "gzip"},
		"/help/":                    {"Accept-Encoding": "gzip;q=0"},
		"/_next/static/chunks/a.js": {"Accept-Encoding": "gzip", "Range": "bytes=0-9"},
	} {
		res := staticGet(t, site, target, header)
		if res.Header.Get("Content-Encoding") != "" {
			t.Errorf("%s %v: unexpectedly compressed", target, header)
		}
	}
	ranged := staticGet(t, site, "/_next/static/chunks/a.js", map[string]string{"Accept-Encoding": "gzip", "Range": "bytes=0-9"})
	if body, _ := io.ReadAll(ranged.Body); ranged.StatusCode != http.StatusPartialContent || string(body) != "console.lo" {
		t.Fatalf("range: status %d body %q", ranged.StatusCode, body)
	}
}

// 화면은 빌드에 든 스크립트만 실행하고, 다른 사이트에서는 아무것도 불러오지 않는다. 진단 대상이 보낸 글이
// 화면에 스크립트나 외부 그림을 끼워 넣어도 브라우저가 막는다.
func TestStaticSiteAllowsOnlyItsOwnScripts(t *testing.T) {
	const inline = "self.x=[1];\nself.y=2"
	site := newStaticSite(fstest.MapFS{
		"index.html": {Data: []byte(`<html><script src="/_next/a.js" async=""></script><script id="_R_">` + inline + `</script></html>`)},
		"a.js":       {Data: []byte("1")},
	})
	sum := sha256.Sum256([]byte(inline))
	csp := staticGet(t, site, "/any/route/", nil).Header.Get("Content-Security-Policy")
	directives := map[string]string{}
	for _, d := range strings.Split(csp, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(d), " ")
		directives[name] = value
	}
	for name, want := range map[string]string{
		"default-src": "'self'",
		"script-src":  "'self' 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'",
		"img-src":     "'self' data: blob:",
		"connect-src": "'self'",
		"object-src":  "'none'",
		"base-uri":    "'none'",
	} {
		if directives[name] != want {
			t.Errorf("%s = %q, want %q", name, directives[name], want)
		}
	}
	if got := staticGet(t, site, "/a.js", nil).Header.Get("Content-Security-Policy"); got != "" {
		t.Errorf("a script file carries a policy: %q", got)
	}
}
