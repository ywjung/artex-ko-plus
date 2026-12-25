package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// legacySSEServer is a legacy-SSE MCP server whose stream the test can stall or end.
type legacySSEServer struct {
	*httptest.Server
	stallHeaders  bool // accept the GET but never answer it
	stallEndpoint bool // answer the GET but never announce the endpoint

	messages chan []byte
	release  chan struct{} // closed on cleanup so stalled handlers return
	end      chan struct{} // closed by endStream
	endOnce  sync.Once
}

func newLegacySSEServer(t *testing.T, configure func(*legacySSEServer)) *legacySSEServer {
	t.Helper()
	s := &legacySSEServer{
		messages: make(chan []byte, 8),
		release:  make(chan struct{}),
		end:      make(chan struct{}),
	}
	if configure != nil {
		configure(s)
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(func() {
		close(s.release)
		s.Server.Close()
	})
	return s
}

// endStream makes the server end the SSE response, as a restart or an idle proxy would.
func (s *legacySSEServer) endStream() { s.endOnce.Do(func() { close(s.end) }) }

func (s *legacySSEServer) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/sse":
		if s.stallHeaders {
			select {
			case <-r.Context().Done():
			case <-s.release:
			}
			return
		}
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		if s.stallEndpoint {
			select {
			case <-r.Context().Done():
			case <-s.release:
			}
			return
		}
		fmt.Fprintf(w, "event: endpoint\ndata: /message\n\n")
		flusher.Flush()
		for {
			select {
			case payload := <-s.messages:
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
				flusher.Flush()
			case <-s.end:
				return
			case <-r.Context().Done():
				return
			case <-s.release:
				return
			}
		}
	case "/message":
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		if req.ID == 0 {
			return
		}
		select {
		case <-s.end:
			return // the stream is gone: the POST is accepted but no answer can follow
		default:
		}
		result := json.RawMessage(`{"content":[{"type":"text","text":"ok"}]}`)
		payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result})
		s.messages <- payload
	default:
		http.NotFound(w, r)
	}
}

// connectSSE runs NewSSE with the given caller deadline and fails the test if it
// does not return within limit.
func connectSSE(t *testing.T, url string, deadline, limit time.Duration) (*Client, error, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	type outcome struct {
		c   *Client
		err error
	}
	done := make(chan outcome, 1)
	start := time.Now()
	go func() {
		c, err := NewSSE(ctx, "test", url, nil, false)
		done <- outcome{c, err}
	}()
	select {
	case got := <-done:
		return got.c, got.err, time.Since(start)
	case <-time.After(limit):
		t.Fatalf("NewSSE still blocked %v after a %v caller deadline", limit, deadline)
		return nil, nil, 0
	}
}

func TestNewSSEHonoursCallerDeadlineDuringConnect(t *testing.T) {
	for name, configure := range map[string]func(*legacySSEServer){
		"no response headers": func(s *legacySSEServer) { s.stallHeaders = true },
		"no endpoint event":   func(s *legacySSEServer) { s.stallEndpoint = true },
	} {
		t.Run(name, func(t *testing.T) {
			srv := newLegacySSEServer(t, configure)
			c, err, took := connectSSE(t, srv.URL+"/sse", 200*time.Millisecond, 3*time.Second)
			if err == nil {
				_ = c.Close()
				t.Fatal("NewSSE succeeded against a server that never finished the handshake")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("NewSSE error = %v, want the caller's deadline", err)
			}
			if took > 2*time.Second {
				t.Fatalf("NewSSE took %v to give up", took)
			}
		})
	}
}

func TestNewSSEStreamOutlivesConnectContext(t *testing.T) {
	srv := newLegacySSEServer(t, nil)
	connectCtx, cancelConnect := context.WithTimeout(context.Background(), 5*time.Second)
	c, err := NewSSE(connectCtx, "test", srv.URL+"/sse", nil, false)
	if err != nil {
		cancelConnect()
		t.Fatal(err)
	}
	defer c.Close()
	// The connect context belongs to the caller's short set-up phase; ending it
	// must not end the stream the client keeps for later calls.
	cancelConnect()
	time.Sleep(100 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := c.Call(ctx, "echo", nil)
	if err != nil || got != "ok" {
		t.Fatalf("Call() after the connect context ended = %q, %v", got, err)
	}
}

func TestLegacySSECallsFailFastAfterStreamEnds(t *testing.T) {
	srv := newLegacySSEServer(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got, err := c.Call(ctx, "echo", nil); err != nil || got != "ok" {
		t.Fatalf("Call() on a live stream = %q, %v", got, err)
	}

	srv.endStream()
	select {
	case <-c.streamDone:
	case <-time.After(2 * time.Second):
		t.Fatal("the client did not notice the stream ending")
	}
	for attempt := 1; attempt <= 3; attempt++ {
		callCtx, cancelCall := context.WithTimeout(context.Background(), 2*time.Second)
		start := time.Now()
		_, err := c.Call(callCtx, "echo", nil)
		took := time.Since(start)
		cancelCall()
		if err == nil {
			t.Fatalf("call %d succeeded on a dead stream", attempt)
		}
		if errors.Is(err, context.DeadlineExceeded) || took > time.Second {
			t.Fatalf("call %d waited %v and failed with %v; want an immediate stream error", attempt, took, err)
		}
	}
}
