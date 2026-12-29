package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// countingServer counts connections, not requests: a blocked target must not even
// see a TCP handshake.
func countingServer(t *testing.T, secure bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "from target")
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	if secure {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv, &conns
}

func startProxy(t *testing.T) (*Traffic, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() {
		tr.proxy.Close()
		tr.Close()
	})
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return tr, addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("proxy did not start")
	return nil, ""
}

func through(addr string) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}}
}

func get(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	res, err := c.Get(u)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

func TestProxyRefusesBlockedTargets(t *testing.T) {
	plain, plainConns := countingServer(t, false)
	secure, secureConns := countingServer(t, true)
	open, _ := countingServer(t, true)
	tr, addr := startProxy(t)
	client := through(addr)

	// The proxy reaches both servers until they are blocked.
	for _, u := range []string{plain.URL, secure.URL, open.URL} {
		if code, body := get(t, client, u); code != 200 || body != "from target" {
			t.Fatalf("%s before blocking: %d %q", u, code, body)
		}
	}
	plainConns.Store(0)
	secureConns.Store(0)
	blocked := []string{strings.TrimPrefix(plain.URL, "http://"), strings.TrimPrefix(secure.URL, "https://")}
	tr.SetBlock(func(_ context.Context, _ int64, method, address string) string {
		for _, host := range blocked {
			if strings.Contains(address, host) {
				return "자산 차단 규칙 시험"
			}
		}
		return ""
	})

	for _, u := range []string{plain.URL + "/a", secure.URL + "/a"} {
		code, body := get(t, client, u)
		if code != http.StatusForbidden || !strings.Contains(body, "자산 차단 규칙 시험") || !strings.Contains(body, "대상 서버의 응답이 아닙니다") {
			t.Errorf("%s: %d %q", u, code, body)
		}
	}
	if code, body := get(t, client, open.URL); code != 200 || body != "from target" {
		t.Errorf("another target must still work: %d %q", code, body)
	}

	// A host that was switched to a plain tunnel earlier is not a way around.
	tr.pass.Store("127.0.0.1", struct{}{})
	if code, _ := get(t, client, secure.URL); code != http.StatusForbidden {
		t.Errorf("tunneled host: %d", code)
	}
	tr.pass.Delete("127.0.0.1")

	// Nor is a request that names another host inside the tunnel, or one that is not TLS.
	for name, secureInside := range map[string]bool{"host header": true, "no TLS": false} {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", blocked[1], blocked[1])
		if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
			t.Fatalf("%s: CONNECT: %v", name, err)
		}
		var inner net.Conn = conn
		if secureInside {
			inner = tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
		}
		fmt.Fprint(inner, "GET / HTTP/1.1\r\nHost: harmless.example\r\nConnection: close\r\n\r\n")
		answer, _ := io.ReadAll(inner)
		if strings.Contains(string(answer), "from target") {
			t.Errorf("%s: reached the target", name)
		}
		conn.Close()
	}

	if n := plainConns.Load() + secureConns.Load(); n != 0 {
		t.Errorf("blocked targets saw %d connections, want none", n)
	}
	// What was refused is not traffic with the target, so it is not recorded.
	var rows int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE status=403`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("recorded %d refused requests (%v)", rows, err)
	}
}

// TestRelayKnowsTheTask: what comes in through a relay is judged with the rules of its
// task, on the way to the target as well, and nothing else is.
func TestRelayKnowsTheTask(t *testing.T) {
	plain, plainConns := countingServer(t, false)
	secure, secureConns := countingServer(t, true)
	tr, addr := startProxy(t)
	tr.SetBlock(func(_ context.Context, taskID int64, _, _ string) string {
		if taskID == 7 {
			return "작업 7의 규칙"
		}
		return ""
	})
	way := func(taskID int64) (*http.Client, func()) {
		port, stop, err := tr.Relay(taskID)
		if err != nil {
			t.Fatal(err)
		}
		return through(fmt.Sprintf("127.0.0.1:%d", port)), stop
	}
	seven, stopSeven := way(7)
	eight, stopEight := way(8)
	defer stopSeven()
	for _, u := range []string{plain.URL, secure.URL} {
		if code, body := get(t, seven, u); code != http.StatusForbidden || !strings.Contains(body, "작업 7의 규칙") {
			t.Errorf("task 7 to %s: %d %q", u, code, body)
		}
	}
	if plainConns.Load()+secureConns.Load() != 0 {
		t.Error("a target saw a connection of task 7")
	}
	for name, client := range map[string]*http.Client{"task 8": eight, "no task": through(addr)} {
		for _, u := range []string{plain.URL, secure.URL} {
			if code, body := get(t, client, u); code != 200 || body != "from target" {
				t.Errorf("%s to %s: %d %q", name, u, code, body)
			}
		}
	}
	stopEight()
	fresh := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: eight.Transport.(*http.Transport).Proxy}}
	if res, err := fresh.Get(plain.URL); err == nil {
		res.Body.Close()
		t.Error("a relay that was closed still answers")
	}
	// Nothing is kept of a connection that has ended: its address goes to another program.
	left := -1
	for i := 0; i < 200 && left != 0; i++ {
		left = 0
		tr.tasks.Range(func(_, _ any) bool { left++; return true })
		seven.CloseIdleConnections()
		eight.CloseIdleConnections()
		time.Sleep(10 * time.Millisecond)
	}
	if left != 0 {
		t.Errorf("%d connections are still noted", left)
	}
}
