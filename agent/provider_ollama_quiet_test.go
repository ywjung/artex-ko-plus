package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// The Korean guard's rewrites reach Ollama with thinking off; every other call, and
// every other provider, keeps the request it had.
func TestOnlyKoreanGuardTurnsThinkingOffAndOnlyOnOllama(t *testing.T) {
	var bodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"인증 우회"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer server.Close()

	for _, format := range []string{"ollama", "openai"} {
		bodies = nil
		prov, err := ConfigFrom(format, "test-model", server.URL+"/v1", "key", "").NewProvider()
		if err != nil {
			t.Fatal(err)
		}
		resetGuardCache()
		if got := guardKorean(context.Background(), prov, "认证绕过"); got != "인증 우회" {
			t.Fatalf("%s: guard gave %q", format, got)
		}
		if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}); err != nil {
			t.Fatal(err)
		}
		if len(bodies) != 2 {
			t.Fatalf("%s: %d requests", format, len(bodies))
		}
		want := any(nil)
		if format == "ollama" {
			want = "none"
		}
		if got := bodies[0]["reasoning_effort"]; got != want {
			t.Errorf("%s: guard sent reasoning_effort=%v, want %v", format, got, want)
		}
		if got, sent := bodies[1]["reasoning_effort"]; sent {
			t.Errorf("%s: an ordinary call sent reasoning_effort=%v", format, got)
		}
		if _, sent := bodies[0]["thinking"]; sent {
			t.Errorf("%s: guard sent a thinking field", format)
		}
	}
}

// The rate limit of a profile holds for the guard's calls and the others together.
func TestOllamaRateLimitCoversQuietCalls(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"답"},"finish_reason":"stop"}]}`))
	}))
	defer server.Close()
	c := ConfigFrom("ollama", "test-model", server.URL+"/v1", "", "")
	c.RatePerMinute = 1
	prov, err := c.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}
	if _, _, _, err := prov.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(withoutThinking(context.Background()), 300*time.Millisecond)
	defer cancel()
	if _, _, _, err := prov.Complete(ctx, req); err == nil {
		t.Fatal("a second call within the minute got past the limit")
	}
}
