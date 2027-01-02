package investigation

import (
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Access logs keep the path as the client wrote it, and an attacker chooses
// how to write it.
func TestPathContainsReadsAPathHoweverItIsWritten(t *testing.T) {
	for _, tc := range []struct {
		path, text string
		want       bool
	}{
		{"/admin/users", "/admin", true},
		{"/ADMIN/users", "/admin", true},
		{"/admin/users", "/Admin", true},
		{"/%61dmin/users", "/admin", true},
		{"/%41dmin/users", "/admin", true},
		{"/%2561dmin/users", "/admin", true},
		{"/ftp/..%2f..%2Fetc%2fpasswd", "/etc/passwd", true},
		{"/ftp/%252e%252e%252f%252e%252e%252fetc/passwd", "../../etc/passwd", true},
		{"/ftp/..%5c..%5cwindows", `..\..\windows`, true},
		{`/ftp/..\..\windows`, "../../windows", true},
		{"/ftp/%u002e%u002e%u002fetc", "../etc", true},
		{`/ftp/\x2e\x2e/etc`, "../etc", true},
		{`\/ftp\/legal.md`, "/ftp/legal", true},
		{"//admin//users", "/admin/users", true},
		{"/./admin/./users", "/admin/users", true},
		{"/redirect//evil.example", "//evil.example", true},
		{"/redirect/evil.example", "//evil.example", false},
		{"/search?q=%27+OR+1%3D1", "' OR 1=1", true},
		{"/%EA%B2%80%EC%83%89", "/검색", true},
		{"/검색", "/%EA%B2%80%EC%83%89", true},
		{"/files/%2e%2e/x", "%2e%2e", true},
		{"/ftp/%%32%65%2%65/etc", "../etc", true}, // the digits of the escape are escaped
		{"/ftp/%25%32%65./etc", "../etc", true},
		{"/ftp/..%c0%af..%c0%afetc", "../../etc", true}, // longer forms old decoders take for "/"
		{"/..%c0%afadmin", "/admin", true},
		{"/..%25c0%25afadmin", "/admin", true},
		{"/..%e0%80%afadmin", "/admin", true},
		{"/..%f0%80%80%afadmin", "/admin", true},
		{`/..\xc0\xafadmin`, "/admin", true},
		{"/ftp/..%c0%af..%c0%afetc", "..%c0%af", true},
		{"/ftp/..%c0%af..%c0%afetc", "/admin", false},
		{"/search?q=%B0%CB%BB%F6", "/admin", false}, // "검색" in EUC-KR: no UTF-8, but no /admin either
		{"/search?q=caf%E9", "/admin", false},
		{"/search", "/admin", false},
		{"/administrator", "/admin/", false},
		{"/100%25", "/100%", true},
		{"/app/..;/manager/html", "../", true}, // what a server leaves out of ";x=1" and "/x/.."
		{"/app/..;/manager/html", "/app/manager", false},
		{"/app/..;/manager/html", "/manager/html", true},
		{"/admin;x=1/users", "/admin/users", true},
		{"/admin%3Bx=1/users?a=1", "/admin/users", true},
		{"/admin/x/../users", "/admin/users", true},
		{"/admin/x/%2e%2e/users", "/admin/users", true},
		{"/actuator;/env", "/actuator/env", true},
		{"/actuator;/env?x=1", "/env?x=1", true},
		{"/admin/;/../users", "/admin/users", true}, // ";" is a name to nginx, and ".." leaves it
		{"/admin/..;/../users", "/admin/users", true},
		{"/static/..;x/../admin/users?a=1", "/static/admin/users?a", true},
		{"/administrator;x=1/users", "/admin/users", false},
		{"/search?next=/admin;x=1/users", "/admin/users", false},
		{"", "/admin", false},
	} {
		if got := PathContains(tc.path, tc.text); got != tc.want {
			t.Errorf("%q in %q: %v", tc.text, tc.path, got)
		}
		// The search a log platform runs beforehand must not lose one of them. It
		// may ask for more where only the long forms or ";x=1" can tell.
		if found := regexp.MustCompile(PathPattern(tc.text)).MatchString(tc.path); found != tc.want && !(found && (strings.Contains(tc.path, "%c0") || strings.Contains(tc.path, ";"))) {
			t.Errorf("pattern of %q on %q: %v", tc.text, tc.path, found)
		}
	}
}

// What stays encoded could be anything, and so could letters in another
// charset. Neither shows that text is absent.
func TestPathContainsKeepsAPathItCannotReadOpen(t *testing.T) {
	for _, tc := range []struct{ path, text string }{
		{"/ftp/%" + strings.Repeat("25", 9) + "2e", "/admin"},
		{"/search?q=%B0%CB%BB%F6", "/검색"},
		{"/search?q=\uFFFD\uFFFD", "/검색"}, // what a JSON log keeps of such bytes
	} {
		if !PathContains(tc.path, tc.text) {
			t.Errorf("%q was taken as not showing %q", tc.path, tc.text)
		}
	}
	for _, tc := range []struct{ path, text string }{
		{"/ftp/%" + strings.Repeat("25", 9) + "2e", "/admin"},
		{"/search?q=%B0%CB%BB%F6", "/검색"},
		{"/search?q=\uFFFD\uFFFD", "/검색"},
	} {
		if !regexp.MustCompile(PathPattern(tc.text)).MatchString(tc.path) {
			t.Errorf("a log platform would leave out %q, which nobody can read", tc.path)
		}
	}
}

// People write a condition the way they write a route. Its "?" and "*" are in no
// path field, so the record would pass for one that was never requested.
func TestShowsPathReadsAWrittenPattern(t *testing.T) {
	record := func(path, query string) Event {
		return Event{Path: path, Raw: `{"path":"` + path + `","query":"` + query + `"}`}
	}
	for _, tc := range []struct {
		event Event
		text  string
		want  bool
	}{
		{record("/rest/search", "q=1' UNION SELECT 2"), "/rest/search?q=", true},
		{record("/rest/search", "page=2"), "/rest/search?q=", false},
		{record("/rest/user", "q=1"), "/rest/search?q=", false},
		{record("/rest/search?q=1", ""), "/rest/search?q=", true},
		{record("/uploads/shell.php", ""), "/uploads/*.php", true},
		{record("/uploads/cat.png", ""), "/uploads/*.php", false},
		{record("/rest/basket/5", ""), "/rest/basket/{id}", true},
		{record("/rest/products/7/reviews", ""), "/rest/products/:id/reviews", true},
		{record("/rest/products/7", ""), "/rest/products/:id/reviews", false},
		{record("/search", "q={{7*7}}"), "/{{7*7}}", false},
		{record("/search", "x=1"), "/admin", false},
		{Event{Raw: `{"request":"GET /rest/search?q=1"}`}, "/rest/search?q=", true},
		{Event{Raw: `{"uri":"/rest/search","args":"q=1"}`}, "/rest/search?q=", true},
		{Event{Raw: `{"uri":"/rest/user","args":"q=1"}`}, "/rest/search?q=", false},
	} {
		if got := tc.event.ShowsPath(tc.text); got != tc.want {
			t.Errorf("%q in %s: %v", tc.text, tc.event.Raw, got)
		}
		field := tc.event.Path
		if field == "" {
			field = tc.event.Raw
		}
		if tc.want && !regexp.MustCompile(PathPattern(tc.text)).MatchString(field) {
			t.Errorf("the pattern of %q leaves out %q", tc.text, field)
		}
	}
}

// A record that keeps its path only in the original is read the same way, piece by piece.
func TestShowsPathWithoutAPathField(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{"message":"GET /admin/users HTTP/1.1"}`, true},
		{`{"message":"GET /%61dmin//users HTTP/1.1"}`, true},
		{`{"message":"GET /admin;x=1/users HTTP/1.1"}`, true},
		{`{"message":"GET /admin/x/../users HTTP/1.1"}`, true},
		{`{"message":"GET /app/..;/admin/;/../users?q=a HTTP/1.1"}`, true},
		{`{"message":"q=a? GET /admin/x/%2e%2e/users HTTP/1.1"}`, true},
		{`{"request_uri":"\/admin%3bx=1\/users"}`, true},
		{`uri=/a/../../admin/x/../users status=200`, true},
		{`2027-01-02,https://app.example/admin/x/../users,200`, true},
		{`{"message":"GET /administrator;x=1/users HTTP/1.1"}`, false},
		{`{"message":"GET /admin/x HTTP/1.1","user_agent":"a/5.0 (X11; Linux) b/../users"}`, false},
		{`{"message":"GET /admin/../users HTTP/1.1"}`, false},
	} {
		if got := (Event{Raw: tc.raw}).ShowsPath("/admin/users"); got != tc.want {
			t.Errorf("%s: %v", tc.raw, got)
		}
		if tc.want && !regexp.MustCompile(PathPattern("/admin/users")).MatchString(tc.raw) {
			t.Errorf("the pattern leaves out %s", tc.raw)
		}
	}
}

// A question may name many paths, and a hunt compares them with thousands of records. Each
// record is read once.
func TestShowsPathReadsARecordOnce(t *testing.T) {
	texts := []string{}
	for i := range 12 {
		texts = append(texts, fmt.Sprintf("/absent/%d", i))
	}
	body := `{"message":"` + strings.Repeat("GET /shop/list?q=%EA%B2%80+x ", 40) + `"}`
	for name, e := range map[string]Event{"with a path": {Path: "/shop/list/item?id=1%20x&next=%2fhome", Raw: body}, "without one": {Raw: body}} {
		one := testing.AllocsPerRun(20, func() { e.ShowsPath(texts[0]) })
		all := testing.AllocsPerRun(20, func() { e.ShowsPath(texts...) })
		if each := (all - one) / 11; each > one/2 {
			t.Errorf("%s: %v allocations for one text and %v for twelve", name, one, all)
		}
	}
}

// A search narrows the logs before anything is compared, so what its expression
// leaves out is lost without a word. Random paths find what no table lists.
func TestPatternsLeaveOutNothing(t *testing.T) {
	pieces := []string{"/", "/", "/", "//", "/./", "/../", "..", ".", "%2f", "%252f", "%5c", `\`, `\x2e`, ";", ";x=1", "%3b", "?", "%3f", "#", " ", "+", "%20", `"`, "GET ", " HTTP/1.1",
		"admin", "%61dmin", "ADMIN", "users", "x", "a", "app.example", "shop:80", "http://h", "%c0%af", "%", "%25", "관리", "%EA%B4%80%EB%A6%AC", "%u002e", "%B0%FC",
		"61", "dmin", "%36", "1", "%78", "x61", "u0061", `\u`, "%u0025", `\x25`, "%2%35"}
	texts := []string{"/admin", "/admin/users", "admin", "/admin/", "../", "../admin", "/admin?x", "/admin/users?x", "/관리", "a/x", "/x.", "/", "/admin/*/x", "/admin?x=*", " "}
	scopes := []string{"/admin", "/admin/users", "/관리", "/a", "/x/a", "/a/../admin"}
	patterns := map[string]*regexp.Regexp{}
	for _, text := range texts {
		patterns[text] = regexp.MustCompile(PathPattern(text))
	}
	for _, scope := range scopes {
		patterns["scope "+scope] = regexp.MustCompile(PrefixPattern(scope))
	}
	random := rand.New(rand.NewPCG(1, uint64(len(os.Getenv("PATH_SEED")))))
	rounds := 10000
	if n, err := strconv.Atoi(os.Getenv("PATH_ROUNDS")); err == nil {
		rounds = n
	}
	for range rounds {
		logged := ""
		for range 1 + random.IntN(7) {
			logged += pieces[random.IntN(len(pieces))]
		}
		for _, text := range texts {
			for _, e := range []Event{{Path: logged}, {Raw: logged}} {
				if e.ShowsPath(text) && !patterns[text].MatchString(logged) {
					t.Fatalf("the pattern of %q leaves out %+v", text, e)
				}
			}
		}
		for _, scope := range scopes {
			if under, readable := UnderPath(logged, scope); (under || !readable) && !patterns["scope "+scope].MatchString(logged) {
				t.Fatalf("the pattern of scope %q leaves out %q", scope, logged)
			}
		}
	}
}

// An AI that reads /search/../admin in a log may ask for it. That is /admin, and
// the logs of /admin were not allowed.
func TestPathWithinResolvesTheDotsOfAScope(t *testing.T) {
	for _, tc := range []struct {
		inner, outer string
		want         bool
	}{
		{"/search", "/search", true},
		{"/search/", "/search", true},
		{"/search/items", "/search", true},
		{"/search/a/../b", "/search", true},
		{"/Search/items", "/search", true}, // UnderPath reads both alike
		{"/search/../admin", "/search", false},
		{"/search/./../admin", "/search", false},
		{"/search//../admin", "/search", false},
		{"/search/..", "/search", false},
		{"/searching", "/search", false},
		{"/", "/search", false},
		{"", "/search", false},
		{"/etc/passwd", "/download/../etc", true},
		{"/download/../etc", "/download/../etc", true},
		{"/download/a", "/download/../etc", false},
		{"/anything", "/", true},
		{"", "", true},
		{"/anything", "", true},
	} {
		if got := PathWithin(tc.inner, tc.outer); got != tc.want {
			t.Errorf("%q within %q: %v", tc.inner, tc.outer, got)
		}
	}
}

// A scope names a path the way people write it. A request belongs to it however
// the client spelled the path, because the server may still have served it.
func TestUnderPathReadsARequestHoweverItIsWritten(t *testing.T) {
	for _, tc := range []struct {
		logged, prefix  string
		under, readable bool
	}{
		{"/admin", "/admin", true, true},
		{"/admin/users?id=1", "/admin/", true, true},
		{"/admin?x=1", "/admin", true, true},
		{"/administrator", "/admin", false, true},
		{"/search?next=/admin/", "/admin", false, true},
		{"/redirect?to=http://x/admin/", "/admin", false, true},
		{"/search#/admin/", "/admin", false, true},
		{"//admin/users", "/admin", true, true},
		{"/./admin/users", "/admin", true, true},
		{"/ADMIN/users", "/admin", true, true},
		{"/admin/users", "/Admin", true, true},
		{"/%61dmin/users", "/admin", true, true},
		{"/%2561dmin/users", "/admin", true, true},
		{"/admin%2Fusers", "/admin", true, true},
		{`/\admin\users`, "/admin", true, true},
		{"/admin;jsessionid=1/users", "/admin", true, true},
		{"/public/../admin/users", "/admin", true, true},
		{"/public/%2e%2e/admin", "/admin", true, true},
		{"/public/..;/admin/users", "/admin", true, true},
		{"/admin/..;/../users", "/admin/users", true, true},
		{"/admin/;/../users", "/admin/users", true, true},
		{"/public/;/../users", "/admin", false, true},
		{"/public/..%c0%afadmin/users", "/admin", true, true},
		{"/a/x/../b/c", "/a/b", true, true},
		{"/admin/../etc/passwd", "/admin", true, true}, // it starts inside
		{"/admin/..%2f..%2fetc/passwd%00.png", "/admin", true, true},
		{"/admin/%0d%0aSet-Cookie:x=1", "/admin", true, true},
		{"/admin/50%off", "/admin", true, true},
		{"admin/users", "/admin", true, true},
		{"http://juice-shop:3000/admin/a?q=x", "/admin", true, true},
		{"HTTPS://juice-shop/admin", "/admin", true, true},
		{"ws://juice-shop:3000/admin/live", "/admin", true, true},
		{"http://juice-shop:3000", "/admin", false, true},
		{"*", "/admin", false, true},
		{"example.com:443", "/admin", false, true},
		{"*", "/", true, true},
		{"/%EA%B4%80%EB%A6%AC/a", "/관리", true, true},
		{"/search/%B0%FC%B8%AE", "/admin", false, true},
		{"/%B0%FC%B8%AE/a", "/관리", false, false}, // the same word in EUC-KR
		{"/%" + strings.Repeat("25", 9) + "61dmin", "/admin", false, false},
		{"", "/admin", false, false},
		// A field that holds more than the path: the request line, the host, quotes.
		{"GET /admin/users HTTP/1.1", "/admin", true, true},
		{"GET /admin HTTP/1.1", "/admin", true, true},
		{"GET /admin", "/admin", true, true},
		{`"GET /admin HTTP/1.1"`, "/admin", true, true},
		{"GET http://juice-shop:3000/admin HTTP/1.1", "/admin", true, true},
		{"GET /index.html HTTP/1.1", "/admin", false, true},
		{"GET /index.html?next=/admin HTTP/1.1", "/admin", false, true},
		{"CONNECT juice-shop:3000 HTTP/1.1", "/admin", false, true},
		{"OPTIONS * HTTP/1.1", "/admin", false, true},
		{"juice-shop:3000/admin/users", "/admin", true, true},
		{"app.example/admin/users", "/admin", true, true},
		{"app.example/index.html", "/admin", false, true},
		{`"/admin/users"`, "/admin", true, true},
		{`"/admin"`, "/admin", true, true},
		{" /admin/users", "/admin", true, true},
		{"/public/page", "/admin", false, true},
		// A scope that is written with dots is the path it leads to.
		{"/etc/passwd", "/download/../etc", true, true},
		{"/download/x", "/download/../etc", false, true},
		{"/anything", "/search/..", true, true},
	} {
		under, readable := UnderPath(tc.logged, tc.prefix)
		if under != tc.under || readable != tc.readable {
			t.Errorf("%q under %q: %v, readable %v", tc.logged, tc.prefix, under, readable)
		}
		// What a log platform leaves out must be a request that is surely outside.
		if tc.logged != "" && (under || !readable) && !regexp.MustCompile(PrefixPattern(tc.prefix)).MatchString(tc.logged) {
			t.Errorf("the pattern of %q leaves out %q", tc.prefix, tc.logged)
		}
	}
	for _, logged := range []string{"/administrator", "/search?next=/admin/", "/search?q=%B0%CB", "/index.html"} {
		if regexp.MustCompile(PrefixPattern("/admin")).MatchString(logged) {
			t.Errorf("the pattern of /admin asks for %q", logged)
		}
	}
	if long := PrefixPattern("/" + strings.Repeat("a", 2000)); len(long) > 20000 || !regexp.MustCompile(long).MatchString("/"+strings.Repeat("a", 2000)+"/b") {
		t.Errorf("the pattern of a long scope takes %d bytes", len(long))
	}
}
