package investigation

import (
	"regexp"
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
		{"", "/admin", false},
	} {
		if got := PathContains(tc.path, tc.text); got != tc.want {
			t.Errorf("%q in %q: %v", tc.text, tc.path, got)
		}
		// The search a log platform runs beforehand must not lose one of them. It
		// may ask for more where only the long forms can tell.
		if found := regexp.MustCompile(PathPattern(tc.text)).MatchString(tc.path); found != tc.want && !(found && strings.Contains(tc.path, "%c0")) {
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
	if !regexp.MustCompile(PathPattern("/admin")).MatchString("/ftp/%" + strings.Repeat("25", 9) + "2e") {
		t.Error("a log platform would leave out a path that nobody can read")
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
		{"/public/..%c0%afadmin/users", "/admin", true, true},
		{"/a/x/../b/c", "/a/b", true, true},
		{"/admin/../etc/passwd", "/admin", true, true}, // it starts inside
		{"/admin/..%2f..%2fetc/passwd%00.png", "/admin", true, true},
		{"/admin/%0d%0aSet-Cookie:x=1", "/admin", true, true},
		{"/admin/50%off", "/admin", true, true},
		{"admin/users", "/admin", true, true},
		{"http://juice-shop:3000/admin/a?q=x", "/admin", true, true},
		{"HTTPS://juice-shop/admin", "/admin", true, true},
		{"http://juice-shop:3000", "/admin", false, true},
		{"*", "/admin", false, true},
		{"example.com:443", "/admin", false, true},
		{"*", "/", true, true},
		{"/%EA%B4%80%EB%A6%AC/a", "/관리", true, true},
		{"/search/%B0%FC%B8%AE", "/admin", false, true},
		{"/%B0%FC%B8%AE/a", "/관리", false, false}, // the same word in EUC-KR
		{"/%" + strings.Repeat("25", 9) + "61dmin", "/admin", false, false},
		{"", "/admin", false, false},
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
