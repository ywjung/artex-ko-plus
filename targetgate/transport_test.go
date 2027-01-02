package targetgate

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestTransportJudgesTheAddress: a name is looked up once more for the connection. What
// counts is where it leads then, whatever was known when the request was let through.
func TestTransportJudgesTheAddress(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	g, source := testGate(map[string]string{"localhost": "203.0.113.5", "shop.example": "203.0.113.5"})
	source.task = []db.AssetInterceptRule{rule("exact_ip", "127.0.0.1"), rule("exact_ip", "::1")}
	for name, c := range map[string]struct {
		task    int64
		url     string
		proxied bool
		sent    bool
	}{
		"a task with the rule":      {7, "http://localhost:" + port + "/", false, false},
		"another task":              {8, "http://localhost:" + port + "/", false, true},
		"its proxy has the address": {7, "http://shop.example/", true, true}, // that proxy looks the name up
	} {
		t.Run(name, func(t *testing.T) {
			hits.Store(0)
			if v := g.CheckRequest(t.Context(), c.task, "GET", c.url); v.Blocked {
				t.Fatal(v)
			}
			if c.proxied {
				transport := http.DefaultTransport.(*http.Transport)
				before, proxy := transport.Proxy, http.ProxyURL(&url.URL{Scheme: "http", Host: target.Listener.Addr().String()})
				transport.Proxy = proxy
				defer func() { transport.Proxy = before }()
			}
			client := &http.Client{Transport: g.Transport(c.task)}
			defer client.CloseIdleConnections()
			res, err := client.Get(c.url)
			if err == nil {
				res.Body.Close()
			}
			var refusal *Refusal
			if refused := errors.As(err, &refusal); refused == c.sent || (hits.Load() == 1) != c.sent {
				t.Fatalf("%d requests, %v", hits.Load(), err)
			}
			if !c.sent && (!strings.Contains(refusal.Reason, "localhost") || !strings.Contains(refusal.Reason, "127.0.0.1") && !strings.Contains(refusal.Reason, "::1")) {
				t.Errorf("the reason: %s", refusal.Reason)
			}
		})
	}
}
