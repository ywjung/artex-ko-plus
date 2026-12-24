package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// 허용 만료 타이머(remote_access.go)도 자기 고루틴에서 저장하므로 잠그고 쓴다.
type fakeSettings struct {
	mu       sync.Mutex
	values   map[string]string
	getErr   error
	setErr   error
	getCalls int
}

func (f *fakeSettings) GetSetting(key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getCalls++
	if f.getErr != nil {
		return "", false, f.getErr
	}
	v, ok := f.values[key]
	return v, ok, nil
}

func (f *fakeSettings) SetSetting(key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setErr != nil {
		return f.setErr
	}
	if f.values == nil {
		f.values = map[string]string{}
	}
	f.values[key] = value
	return nil
}

// saved 는 저장된 값이다. 없으면 빈 문자열.
func (f *fakeSettings) saved(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.values[key]
}

func sessionTestServer(store *fakeSettings) *Server {
	s := &Server{jwtKey: []byte("session-test-only-signing-key-32-bytes!!")}
	s.tokenGen.store = store
	return s
}

func TestRevokeTokensInvalidatesEarlierTokens(t *testing.T) {
	store := &fakeSettings{}
	s := sessionTestServer(store)

	// 세대가 생기기 전에 발급된 token(번호 없음)은 처음에는 통한다.
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.issueToken()
	if err != nil {
		t.Fatal(err)
	}
	if !s.validToken(legacy) || !s.validToken(first) {
		t.Fatal("세대를 올리기 전에는 두 token 모두 통해야 합니다")
	}

	if err := s.revokeTokens(); err != nil {
		t.Fatal(err)
	}
	if s.validToken(legacy) || s.validToken(first) {
		t.Error("세대를 올린 뒤에도 예전 token 이 통합니다")
	}
	second, err := s.issueToken()
	if err != nil {
		t.Fatal(err)
	}
	if !s.validToken(second) {
		t.Error("새로 발급한 token 이 통하지 않습니다")
	}
	if store.saved(authTokenGenKey) != "1" {
		t.Errorf("저장된 세대 = %q, want 1", store.saved(authTokenGenKey))
	}

	// 서버를 다시 띄워도 끊은 token 은 되살아나지 않는다.
	restarted := sessionTestServer(store)
	restarted.jwtKey = s.jwtKey
	if restarted.validToken(first) || !restarted.validToken(second) {
		t.Error("재시작 뒤 세대가 이어지지 않았습니다")
	}
}

func TestTokenGenerationFailsClosedWhenStoreIsUnreadable(t *testing.T) {
	store := &fakeSettings{getErr: errors.New("db down")}
	s := sessionTestServer(store)
	tok, _ := signJWT(s.jwtKey)
	if s.validToken(tok) {
		t.Error("세대를 읽지 못했는데 token 을 받았습니다")
	}
	if _, err := s.issueToken(); err == nil {
		t.Error("세대를 읽지 못했는데 token 을 발급했습니다")
	}
	if err := s.revokeTokens(); err == nil {
		t.Error("세대를 읽지 못했는데 올렸습니다")
	}
	// 저장소가 돌아오면 다시 읽는다.
	store.getErr = nil
	if !s.validToken(tok) {
		t.Error("저장소가 돌아왔는데도 token 을 받지 않습니다")
	}
	// 한 번 읽은 뒤에는 요청마다 저장소를 찾지 않는다.
	calls := store.getCalls
	s.validToken(tok)
	s.validToken(tok)
	if store.getCalls != calls {
		t.Errorf("세대를 매번 다시 읽습니다: %d → %d", calls, store.getCalls)
	}
}

func TestRevokeTokensKeepsGenerationWhenSaveFails(t *testing.T) {
	store := &fakeSettings{}
	s := sessionTestServer(store)
	tok, _ := s.issueToken()
	store.setErr = errors.New("read-only")
	if err := s.revokeTokens(); err == nil {
		t.Fatal("저장에 실패했는데 오류가 없습니다")
	}
	if !s.validToken(tok) {
		t.Error("저장하지 못한 세대가 메모리에만 반영됐습니다")
	}
}

func TestStoredGenerationMustBeANumber(t *testing.T) {
	for _, raw := range []string{"abc", "-1"} {
		s := sessionTestServer(&fakeSettings{values: map[string]string{authTokenGenKey: raw}})
		tok, _ := signJWT(s.jwtKey)
		if s.validToken(tok) {
			t.Errorf("저장된 세대 %q: token 을 받으면 안 됩니다", raw)
		}
	}
}

func TestRequireAuthRejectsRevokedToken(t *testing.T) {
	s := sessionTestServer(&fakeSettings{})
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	call := func(tok string) int {
		r := httptest.NewRequest("GET", "/api/tasks", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	tok, _ := s.issueToken()
	if got := call(tok); got != 204 {
		t.Fatalf("유효한 token: %d", got)
	}
	if err := s.revokeTokens(); err != nil {
		t.Fatal(err)
	}
	if got := call(tok); got != 401 {
		t.Errorf("끊은 token: %d, want 401", got)
	}
}

func TestPasswordPolicy(t *testing.T) {
	for pw, ok := range map[string]bool{
		"":                      false,
		"1234567":               false,
		"12345678":              true,
		"비밀번호여덟글자":              true, // 글자 수로 센다
		strings.Repeat("a", 72): true,
		strings.Repeat("a", 73): false,
		strings.Repeat("가", 24): true,  // 72바이트
		strings.Repeat("가", 25): false, // 75바이트: bcrypt 가 받지 않는다
	} {
		if got := passwordPolicyError(pw) == ""; got != ok {
			t.Errorf("%d자 %d바이트: 통과=%v, want %v", len([]rune(pw)), len(pw), got, ok)
		}
	}
}
