package traffic

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"golang.org/x/net/proxy"
)

// egress is a global proxy as companies run them: it opens tunnels, and answers plain
// requests itself, with error pages of its own.
type egress struct {
	*httptest.Server
	mu    sync.Mutex
	asked []string
}

const egressUser, egressPassword = "us er", "p@ss:1"

func newEgress(t *testing.T, secure bool) *egress {
	t.Helper()
	e := &egress{}
	e.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.asked = append(e.asked, r.Method)
		e.mu.Unlock()
		user, password, _ := (&http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}).BasicAuth()
		if user != egressUser || password != egressPassword {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		target, err := net.Dial("tcp", r.Host)
		if err != nil || r.Method != http.MethodConnect {
			http.Error(w, "a page of the proxy", http.StatusServiceUnavailable)
			return
		}
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		fmt.Fprint(client, "HTTP/1.1 200 OK\r\n\r\n")
		go pass(target, client)
		pass(client, target)
	}))
	if secure {
		e.StartTLS()
	} else {
		e.Start()
	}
	t.Cleanup(e.Close)
	return e
}

func (e *egress) at(user, password string) string {
	u, _ := url.Parse(e.URL)
	u.User = url.UserPassword(user, password)
	return u.String()
}

// ways are the kinds of global proxy, and none at all.
func ways(t *testing.T) map[string]string {
	t.Helper()
	// The way of another recording proxy to its targets is a SOCKS proxy with a login.
	socks, addr := startProxy(t)
	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	u := *socks.direct.Load()
	u.User = url.UserPassword("0 "+client.LocalAddr().String(), socks.secret)
	return map[string]string{
		"direct":        "",
		"through HTTP":  newEgress(t, false).at(egressUser, egressPassword),
		"through HTTPS": newEgress(t, true).at(egressUser, egressPassword),
		"through SOCKS": u.String(),
	}
}

func setEgress(t *testing.T, tr *Traffic, way string) {
	t.Helper()
	if err := tr.SetUpstreamProxy(way); err != nil {
		t.Fatal(err)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// TestGlobalProxyIsNotTheTarget: what the global proxy says when it does not reach a target
// is no answer of that target. The app's log tells why, for it may be the proxy itself.
func TestGlobalProxyIsNotTheTarget(t *testing.T) {
	var out lockedBuffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	for name, c := range map[string]struct{ password, reason string }{
		"a target that is not there": {egressPassword, "503"},
		"a wrong password":           {"old", "407"},
	} {
		e := newEgress(t, false)
		tr, addr := startProxy(t)
		setEgress(t, tr, e.at(egressUser, c.password))
		for range 2 {
			if code, body := get(t, through(addr), "http://127.0.0.1:1/"); code != http.StatusBadGateway || body != "" {
				t.Errorf("%s: %d %q", name, code, body)
			}
		}
		var recorded int
		if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges`).Scan(&recorded); err != nil || recorded != 0 {
			t.Errorf("%s: %d exchanges recorded, %v", name, recorded, err)
		}
		e.mu.Lock()
		for _, method := range e.asked {
			if method != http.MethodConnect {
				t.Errorf("%s: the global proxy was asked with %s", name, method)
			}
		}
		e.mu.Unlock()
		if text := out.String(); strings.Count(text, "전역 프록시") != 1 || !strings.Contains(text, c.reason) || strings.Contains(text, c.password) {
			t.Errorf("%s: the log says %q", name, text)
		}
		out.mu.Lock()
		out.b.Reset()
		out.mu.Unlock()
	}
}

// TestNewGlobalProxyIsUsedAtOnce: it may be there to hide where the requests come from. So
// nothing goes on by the old way, not even on a connection that a client keeps.
func TestNewGlobalProxyIsUsedAtOnce(t *testing.T) {
	plain, plainConns := countingServer(t, false)
	secure, secureConns := countingServer(t, true)
	e := newEgress(t, false)
	tr, addr := startProxy(t)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr}), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	way := e.at(egressUser, egressPassword)
	for _, step := range []struct {
		name, way   string
		conns, asks int // in all
	}{{"none", "", 2, 0}, {"set", way, 4, 2}, {"saved once more", way, 4, 2}, {"taken away", "", 6, 2}} {
		setEgress(t, tr, step.way)
		for _, u := range []string{plain.URL, secure.URL, plain.URL, secure.URL} {
			if code, body := get(t, client, u); code != 200 || body != "from target" {
				t.Errorf("%s: %s: %d %q", step.name, u, code, body)
			}
		}
		e.mu.Lock()
		asks := len(e.asked)
		e.mu.Unlock()
		if conns := int(plainConns.Load() + secureConns.Load()); conns != step.conns || asks != step.asks {
			t.Errorf("%s: %d connections, %d of them by the global proxy, want %d and %d", step.name, conns, asks, step.conns, step.asks)
		}
	}
}

// TestOldWayIsClosedAtOnce: whoever sends right after the global proxy has changed finds the
// old connection closed. One that is only about to close would still take the request.
func TestOldWayIsClosedAtOnce(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1)) // what was left to another goroutine is not done yet
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go accept(l, func(c net.Conn) { defer c.Close(); _, _ = io.Copy(io.Discard, c) })
	tr, _ := startProxy(t)
	const client = "192.0.2.1:1000"
	tr.targets.clientCame(client)
	way, err := proxy.FromURL(tr.directFor(client), proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := way.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	closed := func() (closed bool) {
		_ = raw.Read(func(fd uintptr) bool {
			n, err := syscall.Read(int(fd), make([]byte, 1))
			closed = n == 0 && err == nil
			return true
		})
		return closed
	}
	if closed() {
		t.Fatal("closed before anything has changed")
	}
	setEgress(t, tr, "http://127.0.0.1:1")
	if !closed() {
		t.Error("the old connection is still open")
	}
}

// TestGlobalProxySpeaksAtOnce: the greeting of a target may come together with the word of
// the proxy that the tunnel is open.
func TestGlobalProxySpeaksAtOnce(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go accept(l, func(c net.Conn) {
		defer c.Close()
		_, _ = c.Read(make([]byte, 4096))
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n220 ready\r\n")
	})
	conn, err := dialThrough(t.Context(), &url.URL{Scheme: "http", Host: l.Addr().String()}, "mail.example:25")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if said, err := io.ReadAll(conn); string(said) != "220 ready\r\n" {
		t.Errorf("%q %v", said, err)
	}
}

// TestAttemptsEndWithTheClient: a target that does not answer is not waited for when nobody
// is there any more who asked for it, or a rule has come that forbids it.
func TestAttemptsEndWithTheClient(t *testing.T) {
	for what, request := range map[string]string{
		"a request": "GET http://localhost:1/ HTTP/1.1\r\nHost: localhost:1\r\n\r\n",
		"a tunnel":  "CONNECT localhost:1 HTTP/1.1\r\nHost: localhost:1\r\n\r\n",
	} {
		for _, end := range []string{"the client leaves", "a rule comes"} {
			t.Run(what+", "+end, func(t *testing.T) {
				tr, addr := startProxy(t)
				trying, ended := make(chan struct{}), make(chan struct{})
				var once sync.Once
				ruled := make(chan struct{})
				tr.SetBlock(func(ctx context.Context, _ int64, _, address, _ string) string {
					// Asked for the address that the name led to, right before it is connected to.
					if strings.HasPrefix(address, "127.0.0.1:") || strings.HasPrefix(address, "[::1]:") {
						once.Do(func() { close(trying); <-ctx.Done(); close(ended) })
					}
					select {
					case <-ruled:
						return "나중에 생긴 규칙"
					default:
						return ""
					}
				})
				client, err := net.Dial("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				if _, err := io.WriteString(client, request); err != nil {
					t.Fatal(err)
				}
				within := func(c chan struct{}, what string) {
					t.Helper()
					select {
					case <-c:
					case <-time.After(5 * time.Second):
						t.Fatal(what)
					}
				}
				within(trying, "no attempt to connect")
				if end == "a rule comes" {
					close(ruled)
					tr.Recheck()
				} else {
					client.Close()
				}
				within(ended, "still trying to connect")
			})
		}
	}
}

// TestProxyLogIsShort: scans meet closed ports and give up on silent ones by the thousand.
// What is odd about an answer is told, in one line.
func TestProxyLogIsShort(t *testing.T) {
	var out lockedBuffer
	before := logrus.StandardLogger().Out
	logrus.SetOutput(&out)
	defer logrus.SetOutput(before)
	_, addr := startProxy(t)
	for _, u := range []string{"http://127.0.0.1:1/", "https://127.0.0.1:1/"} {
		if res, err := through(addr).Get(u); err == nil {
			res.Body.Close()
		}
	}
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	gone := make(chan struct{})
	go accept(silent, func(c net.Conn) { _, _ = io.Copy(io.Discard, c); c.Close(); gone <- struct{}{} })
	hasty := through(addr)
	hasty.Timeout = 300 * time.Millisecond
	if _, err := hasty.Get("http://" + silent.Addr().String()); err == nil {
		t.Fatal("answered")
	}
	<-gone
	odd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer odd.Close()
	go accept(odd, func(c net.Conn) {
		defer c.Close()
		_, _ = c.Read(make([]byte, 4096))
		_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.9\r\n")
	})
	if code, _ := get(t, through(addr), "http://"+odd.Addr().String()); code != http.StatusBadGateway {
		t.Error(code)
	}
	if !soon(func() bool { return strings.Contains(out.String(), "SSH-2.0") }) {
		t.Error("the odd answer is not in the log")
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var kept []string
	for _, line := range lines {
		if !strings.Contains(line, "Proxy start listen") {
			kept = append(kept, line)
		}
	}
	if len(kept) != 1 || len(kept[0]) > 500 {
		t.Errorf("%d lines in the log: %.1200q", len(kept), kept)
	}
}
