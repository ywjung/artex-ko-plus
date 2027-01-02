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
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/proxy"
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

var lastPort atomic.Int64

// freeAddress is one that a proxy can open by itself. It is outside the range that the
// system hands out, where another program may be given it before the proxy has opened it.
func freeAddress(t *testing.T) string {
	t.Helper()
	for range 1000 {
		addr := fmt.Sprint("127.0.0.1:", 10000+(os.Getpid()*100+int(lastPort.Add(1)))%20000)
		if l, err := net.Listen("tcp", addr); err == nil {
			_ = l.Close()
			return addr
		}
	}
	t.Fatal("no port is free")
	return ""
}

func startProxy(t *testing.T) (*Traffic, string) {
	t.Helper()
	addr := freeAddress(t)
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
	tr.SetBlock(func(_ context.Context, _ int64, method, address, _ string) string {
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

// TestProxyKeepsHostsApart: clients keep one connection to the proxy and ask for one host
// after the other over it, scanners and redirects alike.
func TestProxyKeepsHostsApart(t *testing.T) {
	for name, way := range ways(t) {
		t.Run(name, func(t *testing.T) { t.Parallel(); testProxyKeepsHostsApart(t, way) })
	}
}

func testProxyKeepsHostsApart(t *testing.T, way string) {
	named := func(name string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/go" {
				http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
				return
			}
			fmt.Fprintf(w, "%s was asked for %s", name, r.Host)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	one, two := named("one"), named("two")
	tr, addr := startProxy(t)
	setEgress(t, tr, way)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr})}}
	for round := range 3 {
		for name, srv := range map[string]*httptest.Server{"one": one, "two": two} {
			want := name + " was asked for " + srv.Listener.Addr().String()
			if code, body := get(t, client, srv.URL); code != 200 || body != want {
				t.Errorf("round %d: %d %q, want %q", round, code, body, want)
			}
		}
	}
	if code, body := get(t, client, one.URL+"/go?to="+two.URL); code != 200 || !strings.HasPrefix(body, "two") {
		t.Errorf("a redirect: %d %q", code, body)
	}

	// A host that ends its idle connection does not take the answer of the next with it.
	brief := httptest.NewUnstartedServer(one.Config.Handler)
	brief.Config.IdleTimeout = 200 * time.Millisecond
	brief.Start()
	defer brief.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(time.Second)
		fmt.Fprint(w, "slow")
	}))
	defer slow.Close()
	client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr})}}
	get(t, client, brief.URL)
	if code, body := get(t, client, slow.URL); code != 200 || body != "slow" {
		t.Errorf("after the first host has gone: %d %q", code, body)
	}

	// Inside a tunnel the name in the request is data for the target: a test of virtual hosts.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	in := bufio.NewReader(conn)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: x\r\n\r\n", one.Listener.Addr())
	if res, err := http.ReadResponse(in, &http.Request{Method: "CONNECT"}); err != nil || res.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", res, err)
	}
	for range 2 {
		fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: intranet.example\r\n\r\n")
		res, err := http.ReadResponse(in, nil)
		if err != nil {
			t.Fatal(err)
		}
		if body, _ := io.ReadAll(res.Body); string(body) != "one was asked for intranet.example" {
			t.Errorf("in a tunnel: %q", body)
		}
	}
}

// TestProxyJudgesTheAddress: a name is looked up once more for the connection. What counts
// is where it leads then, whatever was known when the request was let through.
func TestProxyJudgesTheAddress(t *testing.T) {
	plain, plainConns := countingServer(t, false)
	secure, secureConns := countingServer(t, true)
	open, _ := countingServer(t, true)
	tr, addr := startProxy(t)
	// The rule is about addresses, and nothing says that localhost leads to one of them. Which
	// name did comes with the address: other sites may share it.
	var off atomic.Bool
	tr.SetBlock(func(_ context.Context, taskID int64, _, address, asked string) string {
		for _, srv := range []*httptest.Server{plain, secure} {
			_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
			if taskID == 7 && !off.Load() && asked == "localhost:"+port && (address == "127.0.0.1:"+port || address == "[::1]:"+port) {
				return "주소 규칙"
			}
		}
		return ""
	})
	port, stop, err := tr.Relay(7)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	seven := through(fmt.Sprintf("127.0.0.1:%d", port))
	named := func(srv *httptest.Server) string { return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) }
	for _, u := range []string{named(plain), named(secure)} {
		res, err := seven.Get(u)
		if err == nil {
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != http.StatusBadGateway || strings.Contains(string(body), "from target") {
				t.Errorf("%s: %d %q", u, res.StatusCode, body)
			}
		} else if !strings.Contains(err.Error(), "Bad Gateway") { // the client is told, not just cut off
			t.Errorf("%s: %v", u, err)
		}
		// Where it leads is known now, so the next answer says why.
		if code, body := get(t, seven, strings.Replace(u, "localhost", "LocalHost", 1)+"/again"); code != http.StatusForbidden || !strings.Contains(body, "주소 규칙") {
			t.Errorf("%s again: %d %q", u, code, body)
		}
	}
	tr.pass.Store("localhost", struct{}{}) // as a plain tunnel
	tr.led.Clear()
	if res, err := seven.Get(named(secure)); err == nil {
		res.Body.Close()
		t.Errorf("tunneled: %d", res.StatusCode)
	}
	tr.pass.Delete("localhost")
	if n := plainConns.Load() + secureConns.Load(); n != 0 {
		t.Errorf("blocked targets saw %d connections, want none", n)
	}
	for name, c := range map[string]*http.Client{"task 7 to another target": seven, "no task": through(addr)} {
		u := named(open)
		if name == "no task" {
			u = named(secure)
		}
		if code, body := get(t, c, u); code != 200 || body != "from target" {
			t.Errorf("%s: %d %q", name, code, body)
		}
	}
	off.Store(true) // the user took the rule back
	if code, body := get(t, seven, named(secure)); code != 200 || body != "from target" {
		t.Errorf("without the rule: %d %q", code, body)
	}
}

// TestProxyKnowsTheAppsOwnRequests: what the app fetches for a task shows a password, and
// is judged by the rules of that task. The password stays between the two.
func TestProxyKnowsTheAppsOwnRequests(t *testing.T) {
	seen := make(chan http.Header, 10)
	keep := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header
		fmt.Fprint(w, "from target")
	})
	plain, secure := httptest.NewServer(keep), httptest.NewTLSServer(keep)
	defer plain.Close()
	defer secure.Close()
	tr, addr := startProxy(t)
	tr.SetBlock(func(_ context.Context, taskID int64, _, _, _ string) string {
		if taskID == 7 {
			return "작업 7의 규칙"
		}
		return ""
	})
	as := func(proxyAddr string) *http.Client {
		u, err := url.Parse(proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	}
	for name, c := range map[string]struct {
		client  *http.Client
		blocked bool
	}{
		"task 7":          {as(tr.ProxyAddrFor(7)), true},
		"task 8":          {as(tr.ProxyAddrFor(8)), false},
		"a guess":         {as("http://7:guess@" + addr), false},
		"nobody":          {as(tr.ProxyAddr()), false},
		"no task at all":  {as(tr.ProxyAddrFor(0)), false},
		"a task as words": {as("http://seven:" + tr.secret + "@" + addr), false},
	} {
		for _, u := range []string{plain.URL, secure.URL} {
			code, body := get(t, c.client, u)
			if c.blocked != (code == http.StatusForbidden && strings.Contains(body, "작업 7의 규칙")) || !c.blocked && body != "from target" {
				t.Errorf("%s to %s: %d %q", name, u, code, body)
			}
			if c.blocked {
				continue
			}
			if h := <-seen; name != "a guess" && h.Get("Proxy-Authorization") != "" {
				t.Errorf("%s: the target was shown the password", name)
			}
		}
		c.client.CloseIdleConnections()
	}
	var shown int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE '%' || $1 || '%' OR req_head LIKE '%Basic Nzo%' OR req_head LIKE '%Basic ODo%'`, tr.secret).Scan(&shown); err != nil || shown != 0 {
		t.Errorf("the password is in %d records (%v)", shown, err)
	}
	left := -1
	for i := 0; i < 200 && left != 0; i++ {
		left = 0
		tr.tasks.Range(func(_, _ any) bool { left++; return true })
		time.Sleep(10 * time.Millisecond)
	}
	if left != 0 {
		t.Errorf("%d connections are still noted", left)
	}
}

// openConns counts the connections that a server has open.
func openConns(srv *httptest.Server) func() int {
	var mu sync.Mutex
	open := map[net.Conn]bool{}
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		if s == http.StateClosed || s == http.StateHijacked {
			delete(open, c)
		} else {
			open[c] = true
		}
	}
	return func() int { mu.Lock(); defer mu.Unlock(); return len(open) }
}

// soon waits for what follows from a closed connection.
func soon(ok func() bool) bool {
	for range 250 {
		if ok() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// TestConnectionsEndWithTheClient: the targets keep nothing open for a client that has gone.
func TestConnectionsEndWithTheClient(t *testing.T) {
	for name, way := range ways(t) {
		t.Run(name, func(t *testing.T) { t.Parallel(); testConnectionsEndWithTheClient(t, way) })
	}
}

func testConnectionsEndWithTheClient(t *testing.T, way string) {
	tr, addr := startProxy(t)
	setEgress(t, tr, way)
	for _, secure := range []bool{false, true} {
		var counts []func() int
		transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr}), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
		for range 3 {
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
			counts = append(counts, openConns(target))
			if secure {
				target.StartTLS()
			} else {
				target.Start()
			}
			defer target.Close()
			for range 2 {
				if code, _ := get(t, client, target.URL); code != 200 {
					t.Fatal(code)
				}
			}
		}
		for i, open := range counts {
			if n := open(); n != 1 {
				t.Errorf("secure=%v: target %d has %d connections for the two requests of a client", secure, i, n)
			}
		}
		transport.CloseIdleConnections()
		for i, open := range counts {
			if !soon(func() bool { return open() == 0 }) {
				t.Errorf("secure=%v: target %d still has %d connections", secure, i, open())
			}
		}
	}
}

// TestRecheck: a rule that comes later ends the connections that are open by then, those
// that no request passes the check for any more: tunnels, WebSockets, long downloads.
func TestRecheck(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go accept(echo, func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) })
	_, port, _ := net.SplitHostPort(echo.Addr().String())

	tr, _ := startProxy(t)
	var rule atomic.Pointer[func(taskID int64, address, asked string) bool]
	none := func(int64, string, string) bool { return false }
	rule.Store(&none)
	tr.SetBlock(func(_ context.Context, taskID int64, _, address, asked string) string {
		if (*rule.Load())(taskID, address, asked) {
			return "나중에 생긴 규칙"
		}
		return ""
	})
	ask := func(taskID int64, address string) (net.Conn, int) {
		t.Helper()
		at, stop, err := tr.Relay(taskID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		c, err := net.Dial("tcp", fmt.Sprint("127.0.0.1:", at))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", address, address)
		res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
		if err != nil {
			t.Fatal(err)
		}
		return c, res.StatusCode
	}
	tunnel := func(taskID int64, address string) net.Conn {
		t.Helper()
		c, code := ask(taskID, address)
		if code != 200 {
			t.Fatal(address, code)
		}
		return c
	}
	alive := func(c net.Conn) bool {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, 4)
		_, _ = io.WriteString(c, "ping")
		_, err := io.ReadFull(c, got)
		return err == nil && string(got) == "ping"
	}
	for name, c := range map[string]struct {
		rule func(taskID int64, address, asked string) bool
		cut  [2]bool // the tunnels of the tasks 7 and 8
	}{
		"of everybody, by name": {func(_ int64, address, _ string) bool { return strings.HasPrefix(address, "localhost") }, [2]bool{true, true}},
		"of everybody, by address": {func(_ int64, address, asked string) bool {
			return asked == "localhost:"+port && (strings.HasPrefix(address, "127.") || strings.HasPrefix(address, "[::1]"))
		}, [2]bool{true, true}},
		"of a task":         {func(taskID int64, _, _ string) bool { return taskID == 7 }, [2]bool{true, false}},
		"of another target": {func(_ int64, address, _ string) bool { return strings.HasPrefix(address, "203.0.113.") }, [2]bool{}},
	} {
		rule.Store(&none)
		tunnels := [2]net.Conn{tunnel(7, "localhost:"+port), tunnel(8, "localhost:"+port)}
		for i, c := range tunnels {
			if !alive(c) {
				t.Fatalf("%s: tunnel %d does not work", name, i)
			}
		}
		rule.Store(&c.rule)
		tr.Recheck()
		for i, tunnel := range tunnels {
			for end := time.Now().Add(5 * time.Second); c.cut[i] && alive(tunnel) && time.Now().Before(end); { // closed just after Recheck
				time.Sleep(time.Millisecond)
			}
			if alive(tunnel) == c.cut[i] {
				t.Errorf("%s: the tunnel of task %d: cut should be %v", name, 7+i, c.cut[i])
			}
		}
	}

	// A connection that was let through just before the rule came, and is made just after.
	// The rule is about the address, and only the name is known while it is being made.
	rule.Store(&none)
	var came atomic.Bool
	here := func(_ int64, address, _ string) bool { return strings.HasPrefix(address, "127.") }
	late := func(taskID int64, address, asked string) bool {
		if here(taskID, address, asked) && came.CompareAndSwap(false, true) {
			rule.Store(&here)
			tr.Recheck()
		}
		return false
	}
	rule.Store(&late)
	if c, code := ask(7, "localhost:"+port); code == 200 && alive(c) || !came.Load() {
		t.Errorf("a connection made while the rule came goes on (code %d, the rule came: %v)", code, came.Load())
	}

	// A rule about the name. It comes while the n-th answer about that name is on its way.
	for name, way := range ways(t) {
		setEgress(t, tr, way)
		for nth := int32(1); ; nth++ {
			var asks atomic.Int32
			here := func(_ int64, address, asked string) bool {
				return strings.HasPrefix(address, "localhost:") || strings.HasPrefix(asked, "localhost:")
			}
			late := func(taskID int64, address, asked string) bool {
				if here(taskID, address, asked) && asks.Add(1) == nth {
					rule.Store(&here)
					tr.Recheck()
				}
				return false
			}
			rule.Store(&late)
			c, code := ask(7, "localhost:"+port)
			if asks.Load() < nth {
				if nth < 3 {
					t.Errorf("%s: asked about the name %d times", name, asks.Load())
				}
				break
			}
			if code == 200 && alive(c) {
				t.Errorf("%s: a tunnel goes on that was made while the rule came, with answer %d", name, nth)
			}
		}
	}
}

// TestDirectIsOurs: the way to the targets lies open on this machine. Only the proxy may
// take it, for a client it has, and a connection it gives up is not made any more.
func TestDirectIsOurs(t *testing.T) {
	target, conns := countingServer(t, false)
	tr, addr := startProxy(t)
	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	here := client.LocalAddr().String()
	way, secret := tr.direct.Load(), tr.secret
	dial := func(auth *proxy.Auth, address string) error {
		d, err := proxy.SOCKS5("tcp", way.Host, auth, proxy.Direct)
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.Dial("tcp", address)
		if err == nil {
			c.Close()
		}
		return err
	}
	address := target.Listener.Addr().String()
	for name, auth := range map[string]*proxy.Auth{"nobody": nil, "a guess": {User: "0 " + here, Password: "guess"}, "a part": {User: "0 " + here, Password: secret[1:]}} {
		if dial(auth, address) == nil {
			t.Errorf("%s got through", name)
		}
	}
	if n := conns.Load(); n != 0 {
		t.Errorf("the target saw %d connections", n)
	}
	ours := &proxy.Auth{User: "0 " + here, Password: secret}
	if !soon(func() bool { return dial(ours, address) == nil }) { // once the proxy knows the client
		t.Error(dial(ours, address))
	}
	if dial(&proxy.Auth{User: "0 127.0.0.1:1", Password: secret}, address) == nil {
		t.Error("a connection for a client that has gone")
	}
	if err := dial(ours, "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a closed port: %v", err)
	}

	near, there := net.Pipe()
	defer there.Close()
	gaveUp := make(chan struct{})
	go dialFor(t.Context(), near, func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()
		close(gaveUp)
		return nil, ctx.Err()
	})
	there.Close()
	select {
	case <-gaveUp:
	case <-time.After(5 * time.Second):
		t.Error("still connecting for a client that has gone")
	}
}

// TestAcceptGoesOn: running out of files for a moment must not close the way for good.
func TestAcceptGoesOn(t *testing.T) {
	l := &shakyListener{errs: []error{syscall.EMFILE, syscall.ECONNABORTED}}
	served := make(chan struct{})
	done := make(chan struct{})
	go func() {
		accept(l, func(net.Conn) { close(served) })
		close(done)
	}()
	for _, c := range []chan struct{}{served, done} {
		select {
		case <-c:
		case <-time.After(5 * time.Second):
			t.Fatal("not served, or not over when the listener was closed")
		}
	}
}

// shakyListener fails with errs, then has one connection, then is closed.
type shakyListener struct {
	net.Listener
	errs []error
	done bool
}

func (l *shakyListener) Accept() (net.Conn, error) {
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		return nil, &net.OpError{Op: "accept", Err: err}
	}
	if l.done {
		return nil, &net.OpError{Op: "accept", Err: net.ErrClosed}
	}
	l.done = true
	c, _ := net.Pipe()
	return c, nil
}

// TestRelayKnowsTheTask: what comes in through a relay is judged with the rules of its
// task, on the way to the target as well, and nothing else is.
func TestRelayKnowsTheTask(t *testing.T) {
	plain, plainConns := countingServer(t, false)
	secure, secureConns := countingServer(t, true)
	tr, addr := startProxy(t)
	tr.SetBlock(func(_ context.Context, taskID int64, _, _, _ string) string {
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
