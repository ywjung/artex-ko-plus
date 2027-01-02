package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The address of a model's proxy is wrong: the list of models is not fetched
// without the proxy then, for the key would go out on a way the user did not
// choose, and what to change is said without repeating the password.
func TestListModelsRefusesAnUnreadableProxy(t *testing.T) {
	var asked atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = w.Write([]byte(`{"data":[{"id":"m"}]}`))
	}))
	defer api.Close()
	for _, provider := range []string{"openai", "anthropic", "orcarouter"} {
		for proxy, want := range map[string]string{
			"http://user:s3c^ret@127.0.0.1:1": "읽지 못했습니다",
			"user:s3cret@127.0.0.1:1":         "프로토콜이 없습니다",
			"http://user:s3cret@127.0.0.1:0":  "65535",
		} {
			body, _ := json.Marshal(map[string]any{"provider": provider, "base_url": api.URL, "api_key": "k", "proxy": proxy})
			rec := httptest.NewRecorder()
			(&Server{}).pgListModels(rec, httptest.NewRequest(http.MethodPost, "/api/llm/models", strings.NewReader(string(body))))
			got := decodeErrorField(t, rec.Body.Bytes())
			if !strings.Contains(got, want) || strings.Contains(got, "s3c") {
				t.Errorf("%s through %q: %q, want %q in it", provider, proxy, got, want)
			}
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the models were fetched %d times without the proxy", n)
	}
}

// A proxy that cannot be read is refused when the connection is saved, not at
// the first question to the model.
func TestSaveProfileRefusesAnUnreadableProxy(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(s.Close)
	save := func(proxy string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"name": t.Name(), "format": "openai", "model": "m", "api_key": "k", "proxy": proxy})
		rec := httptest.NewRecorder()
		s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", strings.NewReader(string(body))))
		return rec
	}
	rec := save("user:s3cret@127.0.0.1:1")
	if got := decodeErrorField(t, rec.Body.Bytes()); rec.Code != http.StatusBadRequest ||
		!strings.Contains(got, "프로토콜이 없습니다") || strings.Contains(got, "s3cret") {
		t.Fatalf("a proxy without a protocol: %d %s", rec.Code, rec.Body)
	}
	if rec = save("http://user:pass@127.0.0.1:8080"); rec.Code != http.StatusOK {
		t.Fatalf("a good proxy: %d %s", rec.Code, rec.Body)
	}
}
