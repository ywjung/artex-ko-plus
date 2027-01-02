package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// The 120 s limit is for the model call. Time spent queueing for a slot or for
// the profile's rate limit must not be taken out of it: a call that queued for
// most of the limit would fail as a timeout although Bedrock was never slow.
func TestBedrockCallTimeoutStartsAfterTheQueueWait(t *testing.T) {
	const queueWait = 500 * time.Millisecond
	var remaining time.Duration
	transport := func(body string) converseRoundTripFunc {
		return func(r *http.Request) (*http.Response, error) {
			deadline, ok := r.Context().Deadline()
			if !ok {
				t.Error("the model call has no deadline")
			}
			remaining = time.Until(deadline)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
		}
	}
	request := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}

	converse, err := newBedrockConverseProvider(ConfigFrom("bedrock-converse", "zai.glm-4.7", "https://bedrock-runtime.ap-northeast-2.amazonaws.com", "key", ""))
	if err != nil {
		t.Fatal(err)
	}
	cp := converse.(*bedrockConverseProvider)
	cp.client.Transport = transport(`{"output":{"message":{"role":"assistant","content":[{"text":"pong"}]}},"stopReason":"end_turn","usage":{"inputTokens":1,"outputTokens":1}}`)

	marketplace, err := newBedrockMarketplaceProvider(marketplaceTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	mp := marketplace.(*marketplaceProvider)
	mp.client.Transport = transport(`[{"generated_text":"pong"}]`)

	for name, call := range map[string]func() error{
		"converse": func() error {
			// A request has just gone out, so this one waits its turn first.
			cp.config.RatePerSecond = float64(time.Second) / float64(queueWait)
			cp.lastRequest = time.Now()
			_, _, _, err := cp.Complete(context.Background(), request)
			return err
		},
		"marketplace": func() error {
			mp.config.RatePerSecond = float64(time.Second) / float64(queueWait)
			mp.lastRequest = time.Now()
			_, _, _, err := mp.Complete(context.Background(), request)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			remaining = 0
			start := time.Now()
			if err := call(); err != nil {
				t.Fatal(err)
			}
			if waited := time.Since(start); waited < queueWait-50*time.Millisecond {
				t.Fatalf("the call queued for only %v; the test needs a %v wait", waited, queueWait)
			}
			if lost := 120*time.Second - remaining; lost > queueWait/2 {
				t.Fatalf("the model call started with %v left of its 120s: %v was spent waiting in the queue", remaining, lost)
			}
		})
	}
}

// Queueing still ends when the caller gives up.
func TestBedrockQueueWaitHonoursCallerContext(t *testing.T) {
	converse, err := newBedrockConverseProvider(ConfigFrom("bedrock-converse", "zai.glm-4.7", "https://bedrock-runtime.ap-northeast-2.amazonaws.com", "key", ""))
	if err != nil {
		t.Fatal(err)
	}
	cp := converse.(*bedrockConverseProvider)
	marketplace, err := newBedrockMarketplaceProvider(marketplaceTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	mp := marketplace.(*marketplaceProvider)
	refuse := converseRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("a call whose caller gave up while queueing reached the model")
		return nil, context.Canceled
	})
	cp.client.Transport, mp.client.Transport = refuse, refuse
	cp.config.RatePerMinute, mp.config.RatePerMinute = 1, 1
	cp.lastRequest, mp.lastRequest = time.Now(), time.Now()
	request := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}

	for name, complete := range map[string]func(context.Context) error{
		"converse":    func(ctx context.Context) error { _, _, _, err := cp.Complete(ctx, request); return err },
		"marketplace": func(ctx context.Context) error { _, _, _, err := mp.Complete(ctx, request); return err },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		err := complete(ctx)
		cancel()
		if err == nil || time.Since(start) > 5*time.Second {
			t.Fatalf("%s: queued call returned %v after %v, want the caller's deadline", name, err, time.Since(start))
		}
	}
	// The slot taken while queueing must have been handed back.
	if len(cp.semaphore) != 0 || len(mp.semaphore) != 0 {
		t.Fatalf("queue slots leaked: converse=%d marketplace=%d", len(cp.semaphore), len(mp.semaphore))
	}
}

// TestBedrockLimitIsNotTheCallers: the 120 s are the provider's own. The caller still waits,
// and takes an expired deadline for its own: it asked no other profile.
func TestBedrockLimitIsNotTheCallers(t *testing.T) {
	silent := converseRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	halfway := converseRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, w := io.Pipe()
		context.AfterFunc(r.Context(), func() { w.CloseWithError(r.Context().Err()) })
		return &http.Response{StatusCode: http.StatusOK, Body: body, Header: http.Header{}}, nil
	})
	for name, server := range map[string]http.RoundTripper{"silent": silent, "halfway": halfway} {
		config := Config{BaseURL: "http://bedrock.invalid", Model: "m", APIKey: "fixture", InvokeSchema: "deepseek", PromptStyle: "deepseek"}
		for kind, p := range map[string]llm.Provider{
			"converse":    &bedrockConverseProvider{config: config, client: &http.Client{Transport: server}, semaphore: make(chan struct{}, 1)},
			"marketplace": &marketplaceProvider{config: config, client: &http.Client{Transport: server}, semaphore: make(chan struct{}, 1)},
		} {
			t.Run(kind+" "+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					request := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}, MaxTokens: 64}
					if _, _, _, err := p.Complete(context.Background(), request); err == nil || errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("the provider's limit: %v", err)
					}
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					if _, _, _, err := p.Complete(ctx, request); !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("the caller's limit: %v", err)
					}
				})
			})
		}
	}
}
