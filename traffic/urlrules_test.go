package traffic

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pages is a target with a page that a rule can be about.
type pages struct {
	*httptest.Server
	admin atomic.Int32 // requests that reached /admin
}

// newPages opens a target. Its page /odd has a header line that no client takes, /gone ends
// without an answer, and it accepts any WebSocket.
func newPages(t *testing.T, secure bool) *pages {
	t.Helper()
	p := &pages{}
	p.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/admin") {
			p.admin.Add(1)
		}
		raw := ""
		switch {
		case r.Header.Get("Upgrade") == "websocket":
			key := sha1.Sum([]byte(r.Header.Get("Sec-Websocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			raw = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(key[:]) + "\r\n\r\n"
		case r.URL.Path == "/odd":
			raw = "HTTP/1.1 200 OK\r\nno colon in this line\r\nContent-Length: 2\r\n\r\nok"
		case strings.HasPrefix(r.URL.Path, "/gone"):
			panic(http.ErrAbortHandler)
		default:
			fmt.Fprint(w, "from target")
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, raw)
		if strings.HasPrefix(raw, "HTTP/1.1 101") {
			_, _ = io.Copy(io.Discard, c)
		}
	}))
	p.Config.ErrorLog = log.New(io.Discard, "", 0)
	if secure {
		p.StartTLS()
	} else {
		p.Start()
	}
	t.Cleanup(p.Close)
	return p
}

// ruledProxy is a proxy with a rule about the URLs with /admin in them, as soon as on is set.
func ruledProxy(t *testing.T) (tr *Traffic, addr string, on *atomic.Bool) {
	t.Helper()
	tr, addr = startProxy(t)
	on = &atomic.Bool{}
	tr.SetBlock(func(_ context.Context, _ int64, _, address, _ string) string {
		if on.Load() && strings.Contains(address, "/admin") {
			return "URL 규칙 시험"
		}
		return ""
	})
	tr.SetURLRules(func(int64) bool { return on.Load() })
	return tr, addr, on
}

// TestURLRulesOutliveAnOddAnswer: a host whose answer the proxy cannot read is passed on in a
// closed tunnel from then on. That does not show the path, so it is no way for a task with
// rules about URLs.
func TestURLRulesOutliveAnOddAnswer(t *testing.T) {
	target := newPages(t, true)
	tr, addr, on := ruledProxy(t)
	client := through(addr)
	client.Transport.(*http.Transport).DisableKeepAlives = false
	odd := func() {
		t.Helper()
		if res, err := client.Get(target.URL + "/odd"); err == nil {
			res.Body.Close()
		}
	}
	odd()
	if _, ok := tr.pass.Load("127.0.0.1"); !ok {
		t.Fatal("the host is not passed on")
	}
	client.CloseIdleConnections()
	if code, _ := get(t, client, target.URL+"/admin"); code != 200 || target.admin.Load() != 1 {
		t.Fatalf("without a rule: %d, %d requests", code, target.admin.Load())
	}
	// The client still has its tunnel when the rule comes.
	on.Store(true)
	tr.Recheck()
	for range 2 {
		code, body := 0, ""
		soon(func() bool { // the tunnel may end under the first request
			res, err := client.Get(target.URL + "/admin")
			if err != nil {
				return false
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			code, body = res.StatusCode, string(b)
			return true
		})
		if code != http.StatusForbidden || !strings.Contains(body, "URL 규칙 시험") {
			t.Errorf("with the rule: %d %q", code, body)
		}
		odd()
	}
	if n := target.admin.Load(); n != 1 {
		t.Errorf("%d requests reached the page after the rule came", n-1)
	}
	if code, body := get(t, client, target.URL+"/"); code != 200 || body != "from target" {
		t.Errorf("another page: %d %q", code, body)
	}
}

// TestWordsInAURLAreNoError: an error of the client names the URL.
func TestWordsInAURLAreNoError(t *testing.T) {
	target := newPages(t, true)
	tr, addr := startProxy(t)
	for _, page := range []string{"/gone", "/gone/http2", "/gone/malformed"} {
		if res, err := through(addr).Get(target.URL + page); err == nil {
			res.Body.Close()
		}
		if _, ok := tr.pass.Load("127.0.0.1"); ok {
			t.Fatalf("%s: the host is passed on without records from now on", page)
		}
	}
}

// TestURLRulesInATunnelWithoutTLS: the rules about URLs hold for what a program asks for in a
// tunnel for plain HTTP, whatever it asks for and however that arrives.
func TestURLRulesInATunnelWithoutTLS(t *testing.T) {
	target := newPages(t, false)
	_, addr, on := ruledProxy(t)
	host := target.Listener.Addr().String()
	head := func(path string, more ...string) string {
		return "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n" + strings.Join(more, "")
	}
	const end = "\r\n"
	const upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	long := "Cookie: a=" + strings.Repeat("x", 5000) + "\r\n"
	// Each part is sent on its own. What is said of an answer is its code and a word of it.
	for name, c := range map[string]struct {
		parts []string
		want  string
		free  string // without the rule, if the library can do it
	}{
		"page":                        {[]string{head("/admin", end)}, "403 URL 규칙 시험", "200 from target"},
		"other page":                  {[]string{head("/live", end)}, "200 from target", "200 from target"},
		"page in two parts":           {[]string{"GET /adm", "in HTTP/1.1\r\nHost: " + host + "\r\n", end}, "403 URL 규칙 시험", "200 from target"},
		"other page in two parts":     {[]string{head("/live"), end}, "200 from target", "200 from target"},
		"WebSocket":                   {[]string{head("/admin/ws", upgrade, end)}, "403 URL 규칙 시험", "101 "},
		"other WebSocket":             {[]string{head("/live", upgrade, end)}, "101 ", "101 "},
		"WebSocket in two parts":      {[]string{head("/admin/ws"), upgrade + end}, "403 URL 규칙 시험", "101 "},
		"WebSocket later on":          {[]string{head("/live", end), head("/admin/ws", upgrade, end)}, "403 URL 규칙 시험", ""},
		"page with a long cookie":     {[]string{head("/admin", long, end)}, "403 URL", "200 from target"},
		"page, later with a long one": {[]string{head("/live", end), head("/admin", long, end)}, "403 URL 규칙 시험", "200 from target"},
	} {
		for _, ruled := range []bool{false, true} {
			if !ruled && c.free == "" {
				continue
			}
			on.Store(ruled)
			target.admin.Store(0)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
			in := bufio.NewReader(conn)
			if res, err := http.ReadResponse(in, &http.Request{Method: "CONNECT"}); err != nil || res.StatusCode != 200 {
				t.Fatal(name, res, err)
			}
			got := ""
			for i, part := range c.parts {
				_, _ = io.WriteString(conn, part)
				if i < len(c.parts)-1 && !strings.HasSuffix(part, "\r\n\r\n") {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				res, err := http.ReadResponse(in, nil)
				if err != nil {
					got = err.Error()
					break
				}
				body := ""
				if res.StatusCode != http.StatusSwitchingProtocols {
					b, _ := io.ReadAll(res.Body)
					body = string(b)
				}
				got = fmt.Sprint(res.StatusCode, " ", body)
			}
			conn.Close()
			want, reached := c.free, int32(strings.Count(strings.Join(c.parts, ""), "/adm"))
			if ruled {
				want, reached = c.want, 0
			}
			code, word, _ := strings.Cut(want, " ")
			if !strings.HasPrefix(got, code+" ") || !strings.Contains(got, word) || target.admin.Load() != reached {
				t.Errorf("%s, with the rule %v: %q and %d requests, not %q and %d", name, ruled, got, target.admin.Load(), want, reached)
			}
		}
	}
}

// TestAWebSocketIsJudgedAsOne: rules can be about WebSockets alone, so the check is told of them,
// whichever way they come.
func TestAWebSocketIsJudgedAsOne(t *testing.T) {
	for _, secure := range []bool{false, true} {
		target := newPages(t, secure)
		tr, addr := startProxy(t)
		var mu sync.Mutex
		var asked []string
		tr.SetBlock(func(_ context.Context, _ int64, method, address, _ string) string {
			mu.Lock()
			defer mu.Unlock()
			if method == http.MethodGet && strings.Contains(address, "://") {
				asked = append(asked, address)
			}
			return ""
		})
		tr.SetURLRules(func(int64) bool { return true })
		host := target.Listener.Addr().String()
		scheme := strings.TrimSuffix(target.URL, "://"+host)
		send := func(tunnel bool, more string) {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			page := "http://" + host + "/live"
			if tunnel {
				fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
				if res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"}); err != nil || res.StatusCode != 200 {
					t.Fatal(res, err)
				}
				page = "/live"
			}
			if secure {
				conn = tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
			}
			fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", page, host, more)
			if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
				t.Errorf("%s, tunnel %v, %q: %v", scheme, tunnel, more, err)
			}
		}
		const upgrade = "Connection: Upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
		for _, tunnel := range []bool{false, true} {
			if secure && !tunnel {
				continue
			}
			for more, want := range map[string]string{"": scheme, upgrade: strings.Replace(scheme, "http", "ws", 1)} {
				mu.Lock()
				asked = nil
				mu.Unlock()
				send(tunnel, more)
				mu.Lock()
				if len(asked) == 0 || slices.ContainsFunc(asked, func(address string) bool { return address != want+"://"+host+"/live" }) {
					t.Errorf("tunnel %v: %q, want %s", tunnel, asked, want)
				}
				mu.Unlock()
			}
		}
	}
}

// TestTunnelToABlockedHost: the client gets the reason, whether it asks for a page or for a
// WebSocket.
func TestTunnelToABlockedHost(t *testing.T) {
	for name, more := range map[string]string{"page": "", "WebSocket": "Connection: Upgrade\r\nUpgrade: websocket\r\n"} {
		t.Run(name, func(t *testing.T) { testTunnelToABlockedHost(t, more) })
	}
}

func testTunnelToABlockedHost(t *testing.T, more string) {
	t.Helper()
	target, conns := countingServer(t, false)
	tr, addr := startProxy(t)
	tr.SetBlock(func(context.Context, int64, string, string, string) string { return "자산 차단 규칙 시험" })
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	host := target.Listener.Addr().String()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	in := bufio.NewReader(conn)
	if res, err := http.ReadResponse(in, &http.Request{Method: "CONNECT"}); err != nil || res.StatusCode != 200 {
		t.Fatal(res, err)
	}
	fmt.Fprintf(conn, "GET /live HTTP/1.1\r\nHost: %s\r\n%s\r\n", host, more)
	res, err := http.ReadResponse(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := io.ReadAll(res.Body); res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "자산 차단 규칙 시험") || conns.Load() != 0 {
		t.Errorf("%d %q, %d connections", res.StatusCode, body, conns.Load())
	}
}

// TestOtherProtocolsInATunnel: what is no HTTP has no URL, and nothing waits for its end.
func TestOtherProtocolsInATunnel(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go accept(echo, func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) })
	_, addr, on := ruledProxy(t)
	on.Store(true)
	for _, hello := range []string{"SSH-2.0-OpenSSH_9.9\r\n", "PING\r\n", "\x00\x00\x00\x08\x04\xd2\x16\x2f", "*1\r\n$4\r\nPING\r\n", "GET HASH\r\n", "{\"id\":1}\n"} {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: x\r\n\r\n", echo.Addr())
		in := bufio.NewReader(conn)
		if res, err := http.ReadResponse(in, &http.Request{Method: "CONNECT"}); err != nil || res.StatusCode != 200 {
			t.Fatal(res, err)
		}
		_, _ = io.WriteString(conn, hello)
		got := make([]byte, len(hello))
		if _, err := io.ReadFull(in, got); err != nil || string(got) != hello {
			t.Errorf("%q: %q %v", hello, got, err)
		}
		conn.Close()
	}
}
