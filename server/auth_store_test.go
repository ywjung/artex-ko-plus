package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 저장된 비밀번호를 읽지 못한 것과 아직 정하지 않은 것은 다르다. 앞의 것은 오류로 답해야 한다.
func TestAuthSaysWhenThePasswordCannotBeRead(t *testing.T) {
	m := diagnosticManagerFixture(t)
	s := &Server{m: m, jwtKey: []byte(strings.Repeat("k", 32))}
	ask := func(h http.HandlerFunc, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		return rec
	}
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"status": ask(s.authStatus, ""),
		"init":   ask(s.authInit, `{"password":"long enough"}`),
		"login":  ask(s.authLogin, `{"username":"ARTEX","password":"long enough"}`),
	} {
		if rec.Code != 500 || !strings.Contains(rec.Body.String(), authErrStoreUnread) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}
