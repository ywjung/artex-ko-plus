package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
)

type fakeAccessLog struct {
	events []db.AccessEvent
	pruned int
}

func (f *fakeAccessLog) AddAccessEvent(_ context.Context, e db.AccessEvent) error {
	e.ID = int64(len(f.events) + 1)
	f.events = append(f.events, e)
	return nil
}

func (f *fakeAccessLog) ListAccessEvents(_ context.Context, before int64, limit int, prefix string) ([]db.AccessEvent, error) {
	out := []db.AccessEvent{}
	for i := len(f.events) - 1; i >= 0 && len(out) < limit; i-- {
		e := f.events[i]
		if (before <= 0 || e.ID < before) && strings.HasPrefix(e.Action, prefix) {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeAccessLog) PruneAccessEvents(_ context.Context, keep int) error {
	f.pruned++
	return nil
}

func TestAccessLogRecordsChangesWithTheirOrigin(t *testing.T) {
	s, _ := remoteTestServer(t, "192.168.50.7")
	logged := &fakeAccessLog{}
	s.audit.store = logged
	inner := http.NewServeMux()
	inner.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/missing" {
			w.WriteHeader(404)
			return
		}
		w.Write([]byte("ok"))
	})
	h := s.RemoteAccessHandler(s.logAccess(inner))

	remoteRequest(h, "GET", "/api/tasks", "192.168.50.7:40000", "")                 // 읽기는 남기지 않는다
	remoteRequest(h, "POST", "/api/tasks?token=secret", "192.168.50.7:40000", "{}") // 물음표 뒤는 남기지 않는다
	remoteRequest(h, "DELETE", "/api/missing", "127.0.0.1:40000", "")
	remoteRequest(h, "PUT", "/api/remote-access", "192.168.50.7:40000", "{}")      // 이름을 붙여 따로 남긴다
	remoteRequest(h, "POST", "/api/auth/login", "192.168.50.7:40000", "{}")        // 이름을 붙여 따로 남긴다
	remoteRequest(h, "POST", "/api/tasks", "10.9.9.9:40000", "{}")                 // 거부된 주소는 여기까지 오지 않는다
	remoteRequest(s.logAccess(inner), "PATCH", "/api/tasks/3", "172.18.0.1:5", "") // 기본 리스너

	want := []db.AccessEvent{
		{Addr: "192.168.50.7", Via: accessViaRemote, Action: "api", Detail: "POST /api/tasks", Status: 200},
		{Addr: "", Via: accessViaLocal, Action: "api", Detail: "DELETE /api/missing", Status: 404},
		{Addr: "", Via: accessViaLocal, Action: "api", Detail: "PATCH /api/tasks/3", Status: 200},
	}
	if len(logged.events) != len(want) {
		t.Fatalf("기록 수: %d, want %d: %+v", len(logged.events), len(want), logged.events)
	}
	for i, w := range want {
		got := logged.events[i]
		got.ID = 0
		if got != w {
			t.Errorf("기록 %d: %+v, want %+v", i, got, w)
		}
	}
}

// TestAccessLogKeepsAFailureThatBrokeOff: the browser gets no answer from a handler that
// panics, and the log does not say that it went well.
func TestAccessLogKeepsAFailureThatBrokeOff(t *testing.T) {
	s, _ := remoteTestServer(t, "192.168.50.7")
	logged := &fakeAccessLog{}
	s.audit.store = logged
	h := s.logAccess(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("broken") }))
	func() {
		defer func() { _ = recover() }()
		remoteRequest(h, "POST", "/api/tasks", "172.18.0.1:5", "{}")
	}()
	if len(logged.events) != 1 || logged.events[0].Status != http.StatusInternalServerError {
		t.Errorf("logged %+v", logged.events)
	}
}

func TestAccessLogListPagesAndFilters(t *testing.T) {
	s := &Server{m: &Manager{}}
	logged := &fakeAccessLog{}
	s.audit.store = logged
	for _, action := range []string{"auth.login.ok", "api", "access.update", "auth.login.fail", "api"} {
		s.recordAccessFrom("10.0.0.1", accessViaRemote, action, "", 200)
	}
	get := func(query string) (ids []int64, more bool) {
		w := httptest.NewRecorder()
		s.accessLogList(w, httptest.NewRequest("GET", "/api/access-log"+query, nil))
		var out struct {
			Events []db.AccessEvent `json:"events"`
			More   bool             `json:"more"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for _, e := range out.Events {
			ids = append(ids, e.ID)
		}
		return ids, out.More
	}
	if ids, more := get("?limit=2"); len(ids) != 2 || ids[0] != 5 || ids[1] != 4 || !more {
		t.Errorf("첫 쪽: %v more=%v", ids, more)
	}
	if ids, more := get("?limit=2&before=2"); len(ids) != 1 || ids[0] != 1 || more {
		t.Errorf("마지막 쪽: %v more=%v", ids, more)
	}
	if ids, _ := get("?kind=auth"); len(ids) != 2 || ids[0] != 4 || ids[1] != 1 {
		t.Errorf("로그인 기록만: %v", ids)
	}
	if ids, _ := get("?kind=access"); len(ids) != 1 || ids[0] != 3 {
		t.Errorf("허용 목록 기록만: %v", ids)
	}
}

func TestAccessLogPrunesNowAndThen(t *testing.T) {
	s := &Server{m: &Manager{}}
	logged := &fakeAccessLog{}
	s.audit.store = logged
	for range accessLogPruneEvery*2 + 1 {
		s.recordAccessFrom("", accessViaLocal, "api", strings.Repeat("가", accessLogMaxDetail+50), 200)
	}
	if logged.pruned != 2 {
		t.Errorf("정리 횟수: %d, want 2", logged.pruned)
	}
	if got := len([]rune(logged.events[0].Detail)); got != accessLogMaxDetail+1 {
		t.Errorf("긴 글은 잘라야 합니다: %d자", got)
	}
}

func TestStatusWriterKeepsStreamingWorking(t *testing.T) {
	rec := httptest.NewRecorder()
	var w http.ResponseWriter = &statusWriter{ResponseWriter: rec}
	f, ok := w.(http.Flusher)
	if !ok {
		t.Fatal("Flush 를 넘겨야 합니다")
	}
	w.Write([]byte("data: 1\n\n"))
	f.Flush()
	if !rec.Flushed {
		t.Error("Flush 가 닿지 않았습니다")
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		t.Errorf("ResponseController: %v", err)
	}
}

func cliTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	key := "cli-test-only-signing-key-32-bytes!!!!!"
	if err := os.WriteFile(filepath.Join(dir, jwtKeyFilename), []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{}, jwtKey: []byte(key)}
	s.tokenGen.store = &fakeSettings{}
	return s, dir
}

func TestCLITokenWorksOnlyFromLoopbackForRemoteAccess(t *testing.T) {
	s, dir := cliTestServer(t)
	tok, err := SignCLIToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	var sawCLI bool
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, via := accessOrigin(r)
		sawCLI = via == accessViaCLI
		w.WriteHeader(204)
	})
	call := func(h http.Handler, path, from, token string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = from
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	h := s.requireAuth(inner)
	if got := call(h, "/api/remote-access", "127.0.0.1:50000", tok); got != 204 || !sawCLI {
		t.Errorf("루프백의 명령줄 token: %d cli=%v", got, sawCLI)
	}
	if got := call(h, "/api/remote-access", "172.18.0.1:50000", tok); got != 401 {
		t.Errorf("루프백이 아닌 곳: %d, want 401", got)
	}
	if got := call(h, "/api/tasks", "127.0.0.1:50000", tok); got != 401 {
		t.Errorf("허용 목록이 아닌 경로: %d, want 401", got)
	}
	// 작업에서는 CVE 점검 결과를 넣는 것만 된다. 보거나 지우거나 다른 작업 요청을 보내지는 못한다.
	for request, want := range map[string]int{
		"POST /api/tasks/1/cve-checks": 204, "GET /api/tasks/1/cve-checks": 401, "DELETE /api/tasks/1/cve-checks/2": 401,
		// 로그 연결은 목록을 보고 새로 만드는 것만 된다. 있는 것을 고치거나 지우거나 로그를 읽지는 못한다.
		"GET /api/purple/sources": 204, "POST /api/purple/sources": 204, "PUT /api/purple/sources/1": 401,
		"DELETE /api/purple/sources/1": 401, "GET /api/purple/sources/1/overview": 401,
		"POST /api/tasks/1/cve-checks/": 401, "POST /api/tasks/1/control": 401, "POST /api/tasks/1/../2/cve-checks": 401,
	} {
		method, path, _ := strings.Cut(request, " ")
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); w.Code != want {
			t.Errorf("%s: %d, want %d", request, w.Code, want)
		}
	}
	if got := call(h, "/api/tasks/1/cve-checks", "172.18.0.1:50000", tok); got != 401 {
		t.Errorf("루프백이 아닌 곳의 점검: %d, want 401", got)
	}
	// 원격 접속 리스너로는 통하지 않는다. 포워더가 주소를 127.0.0.1 로 알려 와도 마찬가지다.
	if got := call(s.RemoteAccessHandler(h), "/api/remote-access", "127.0.0.1:50000", tok); got != 401 {
		t.Errorf("원격 접속 리스너: %d, want 401", got)
	}
	// 기한을 길게 잡아 서명한 것은 받지 않는다.
	now := time.Now()
	long, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, tokenClaims{RegisteredClaims: jwt.RegisteredClaims{
		Subject: cliTokenSubject, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
	}}).SignedString(s.jwtKey)
	if got := call(h, "/api/remote-access", "127.0.0.1:50000", long); got != 401 {
		t.Errorf("기한이 긴 명령줄 token: %d, want 401", got)
	}
	// 보통의 로그인 token 은 그대로 통한다.
	user, _ := s.issueToken()
	if got := call(h, "/api/tasks", "172.18.0.1:50000", user); got != 204 {
		t.Errorf("로그인 token: %d", got)
	}
	if s.validToken(tok) {
		t.Error("명령줄 token 이 로그인 token 으로 통하면 안 됩니다")
	}
}

func TestSignCLITokenNeedsAnExistingKey(t *testing.T) {
	if _, err := SignCLIToken(t.TempDir()); err == nil {
		t.Error("키 파일이 없으면 실패해야 합니다")
	}
}

func TestCLIResetRefusesOtherCallers(t *testing.T) {
	s, _ := cliTestServer(t)
	user, _ := s.issueToken()
	r := httptest.NewRequest("POST", "/api/auth/cli-reset", strings.NewReader(`{"password":"new-password-1"}`))
	r.RemoteAddr = "127.0.0.1:50000"
	r.Header.Set("Authorization", "Bearer "+user)
	w := httptest.NewRecorder()
	s.authCLIReset(w, r)
	if w.Code != 401 {
		t.Errorf("로그인 token 으로 재설정: %d, want 401", w.Code)
	}
}
