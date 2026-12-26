package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func sessionOf(res *http.Response) *http.Cookie {
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Name, "artex_session") {
			return c
		}
	}
	return nil
}

// 쿠키는 포트를 가리지 않으므로, 한 컴퓨터에 앱을 둘 띄우면(백업에서 되돌려 본 것 등) 이름이 같은 쿠키는 서로 덮는다.
func TestTwoAppsOnOneHostKeepTheirOwnLogins(t *testing.T) {
	names := map[string]string{}
	for host, want := range map[string]string{
		"localhost:8787": "artex_session_8787", "localhost:8887": "artex_session_8887",
		"[::1]:8787": "artex_session_8787", "siem.example.test": "artex_session",
	} {
		r := httptest.NewRequest("POST", "/api/auth/login", nil)
		r.Host = host
		rec := httptest.NewRecorder()
		setSession(rec, r, "login of "+host)
		c := sessionOf(rec.Result())
		if c == nil || c.Name != want {
			t.Fatalf("%s: %+v, want %s", host, c, want)
		}
		names[c.Name] = c.Value
	}
	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.Host = "localhost:8887"
	for name, value := range names {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	if got := extractToken(r); got != "login of localhost:8887" {
		t.Errorf("the app on 8887 read %q", got)
	}
}

// 로그인은 스크립트가 읽을 수 없는 쿠키로 준다. 화면에 끼어든 스크립트나 같은 호스트의 다른 포트에 뜬
// 페이지(실습 대상 등)가 로그인을 훔치지 못하게 한다.
func TestSignInLeavesACookieNoScriptCanRead(t *testing.T) {
	m := diagnosticManagerFixture(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("long enough"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey) })
	h := (&Server{m: m, jwtKey: []byte(strings.Repeat("k", 32))}).Handler()
	ask := func(method, path, body string, cookie *http.Cookie, header map[string]string) *http.Response {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		for k, v := range header {
			r.Header.Set(k, v)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Result()
	}
	const login = `{"username":"ARTEX","password":"long enough"}`

	plain := sessionOf(ask("POST", "/api/auth/login", login, nil, map[string]string{"Origin": "http://localhost:8787", "Sec-Fetch-Site": "same-origin"}))
	if plain == nil {
		t.Fatal("signing in left no session cookie")
	}
	if !plain.HttpOnly || plain.SameSite != http.SameSiteStrictMode || plain.Path != "/api" || plain.MaxAge != int(jwtTTL.Seconds()) {
		t.Errorf("session cookie %+v", plain)
	}
	if plain.Secure {
		t.Error("a browser on plain HTTP may drop a Secure cookie")
	}
	if c := sessionOf(ask("POST", "/api/auth/login", login, nil, map[string]string{"Origin": "https://siem.example.test:8790", "Sec-Fetch-Site": "same-origin"})); c == nil || !c.Secure {
		t.Errorf("over HTTPS the cookie must be Secure: %+v", c)
	}
	if c := sessionOf(ask("POST", "/api/auth/login", `{"username":"ARTEX","password":"wrong one"}`, nil, nil)); c != nil {
		t.Errorf("a refused login set %+v", c)
	}

	if res := ask("GET", "/api/tasks", "", plain, map[string]string{"Sec-Fetch-Site": "same-origin"}); res.StatusCode != 200 {
		t.Errorf("the cookie does not sign in: %d", res.StatusCode)
	}
	if c := sessionOf(ask("POST", "/api/auth/logout", "", plain, map[string]string{"Sec-Fetch-Site": "same-origin"})); c == nil || c.MaxAge >= 0 || c.Path != "/api" {
		t.Errorf("signing out keeps the cookie: %+v", c)
	}

	// 새 비밀번호의 쿠키는 통하고 옛 쿠키는 통하지 않는다.
	res := ask("POST", "/api/auth/change-password", `{"old_password":"long enough","new_password":"longer still"}`, plain, map[string]string{"Sec-Fetch-Site": "same-origin"})
	next := sessionOf(res)
	if res.StatusCode != 200 || next == nil || next.Value == plain.Value {
		t.Fatalf("changing the password: %d %+v", res.StatusCode, next)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, authTokenGenKey) })
	for want, c := range map[int]*http.Cookie{200: next, 401: plain} {
		if res := ask("GET", "/api/tasks", "", c, nil); res.StatusCode != want {
			t.Errorf("after the change: %d, want %d", res.StatusCode, want)
		}
	}
	if c := sessionOf(ask("POST", "/api/auth/logout-all", "", next, map[string]string{"Sec-Fetch-Site": "same-origin"})); c == nil || c.MaxAge >= 0 {
		t.Errorf("signing out everywhere keeps the cookie: %+v", c)
	}
}

// 쿠키는 포트를 가리지 않는다. localhost:3000 의 실습 대상에서 보낸 요청에도 로그인 쿠키가 실리므로,
// 쿠키로 들어온 요청은 이 앱의 화면이 보낸 것만 받는다.
func TestACookieCountsOnlyFromTheAppsOwnPages(t *testing.T) {
	s := sessionTestServer(&fakeSettings{})
	tok, err := s.issueToken()
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	ask := func(method, target string, header map[string]string) int {
		r := httptest.NewRequest(method, "http://localhost:8787"+target, nil)
		for k, v := range header {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		s.apiGuard(next).ServeHTTP(rec, r)
		return rec.Code
	}
	cookie := "artex_session_8787=" + tok
	for _, tc := range []struct {
		name, method string
		header       map[string]string
		want         int
	}{
		{"own page", "POST", map[string]string{"Cookie": cookie, "Sec-Fetch-Site": "same-origin", "Origin": "http://localhost:8787"}, 200},
		{"typed address", "GET", map[string]string{"Cookie": cookie, "Sec-Fetch-Site": "none"}, 200},
		{"another port", "POST", map[string]string{"Cookie": cookie, "Sec-Fetch-Site": "same-site", "Origin": "http://localhost:3000"}, 403},
		{"another port, read", "GET", map[string]string{"Cookie": cookie, "Sec-Fetch-Site": "same-site"}, 403},
		{"another site", "POST", map[string]string{"Cookie": cookie, "Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, 403},
		{"old browser, own page", "POST", map[string]string{"Cookie": cookie, "Origin": "http://localhost:8787"}, 200},
		{"old browser, another port", "POST", map[string]string{"Cookie": cookie, "Origin": "http://localhost:3000"}, 403},
		{"script with a bearer token", "POST", map[string]string{"Authorization": "Bearer " + tok}, 200},
	} {
		if got := ask(tc.method, "/api/tasks", tc.header); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
	// 쿠키가 없어도 같다. 비밀번호를 아직 정하지 않은 앱에 다른 사이트가 먼저 정해 버릴 수 있다.
	if got := ask("POST", "/api/auth/init", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}); got != 403 {
		t.Errorf("another site choosing the first password: %d", got)
	}
	if got := ask("POST", "/api/auth/login", nil); got != 200 {
		t.Errorf("a command-line tool signing in: %d", got)
	}
	// 주소에 실린 token 은 기록과 방문 기록에 남으므로 받지 않는다. 예전 쿠키도 스크립트가 읽을 수 있던 것이다.
	if got := ask("GET", "/api/tasks?token="+tok, nil); got != 401 {
		t.Errorf("token in the address: %d", got)
	}
	if got := ask("GET", "/api/tasks", map[string]string{"Cookie": "artex_token=" + tok}); got != 401 {
		t.Errorf("the old cookie: %d", got)
	}
}

// 개발할 때처럼 화면을 다른 주소에서 띄우면 그 주소만, 명시했을 때만 받는다.
func TestAnotherOriginIsServedOnlyWhenNamed(t *testing.T) {
	s := sessionTestServer(&fakeSettings{})
	tok, err := s.issueToken()
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	ask := func(origin string) *http.Response {
		r := httptest.NewRequest("GET", "http://localhost:8787/api/logs/stream", nil)
		r.Header.Set("Cookie", "artex_session_8787="+tok)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-site")
		rec := httptest.NewRecorder()
		s.apiGuard(next).ServeHTTP(rec, r)
		return rec.Result()
	}
	const dev = "http://localhost:5173"
	if res := ask(dev); res.StatusCode != 403 || res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("unnamed origin: %d %q", res.StatusCode, res.Header.Get("Access-Control-Allow-Origin"))
	}
	t.Setenv(webOriginEnv, dev)
	if res := ask(dev); res.StatusCode != 200 || res.Header.Get("Access-Control-Allow-Origin") != dev || res.Header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("named origin: %d %v", res.StatusCode, res.Header)
	}
	if res := ask("http://localhost:3000"); res.StatusCode != 403 || res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("another origin: %d %v", res.StatusCode, res.Header)
	}
}
