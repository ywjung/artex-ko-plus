package traffic

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	askTime  = 10 * time.Second // for the proxy to say where it wants to go
	leadTime = time.Minute
)

// The answers of SOCKS5 (RFC 1928) that are told apart here.
const (
	socksDone, socksRuled, socksUnreachable, socksRefused = 0, 2, 4, 5
)

// lead is the blocked address that the name of a target led to.
type lead struct {
	address string
	at      time.Time
}

// errRuled says that a rule keeps a connection from being made.
var errRuled = errors.New("자산 차단 규칙에 걸린 주소입니다")

// openDirect opens the way that requests take to their targets.
//
// The block rules are asked about a name before the proxy connects, and the connection
// looks the name up once more. An answer that came too late for the rules, or has changed
// since, was never judged. So the proxy is sent here as if to an egress proxy (SOCKS5), and
// every address is judged right before it is connected to.
//
// A global egress proxy is asked from here too, always for a tunnel (dialThrough). Given
// one, the library hands plain HTTP on to it, and its error pages pass for the target's.
func (t *Traffic) openDirect() (net.Listener, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	t.direct.Store(&url.URL{Scheme: "socks5", Host: l.Addr().String()})
	go accept(l, t.goDirect)
	return l, nil
}

// directFor is the way for the requests that come in on the connection from client, nil
// before Start. Each client has its own, so that a target sees no connection of one client
// used for another.
func (t *Traffic) directFor(client string) *url.URL {
	way := t.direct.Load()
	if way == nil {
		return nil
	}
	u := *way
	u.User = url.UserPassword(strconv.FormatInt(t.taskOf(client), 10)+" "+client, t.secret)
	return &u
}

// targetConn is a connection to a target, or the attempt at one.
type targetConn struct {
	taskID int64
	closed bool         // the proxy does not see what goes through it
	asked  string       // host:port, as the client named it
	led    atomic.Value // the address this led to, a string, once it is known
	end    func()       // the proxy can send nothing more on it once this has returned
}

// targetConns are the open connections to targets, by the address of the client they were
// made for. They end with that client, for the library would keep them without a limit, and
// go on with an attempt that nobody waits for.
type targetConns struct {
	mu sync.Mutex
	of map[string]map[*targetConn]bool // has an entry for each client there is
}

func (c *targetConns) clientCame(client string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.of == nil {
		c.of = map[string]map[*targetConn]bool{}
	}
	c.of[client] = map[*targetConn]bool{}
}

func (c *targetConns) clientLeft(client string) {
	c.mu.Lock()
	open := c.of[client]
	delete(c.of, client)
	c.mu.Unlock()
	for target := range open {
		target.end()
	}
}

// add says whether the client is still there.
func (c *targetConns) add(client string, target *targetConn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	open, ok := c.of[client]
	if ok {
		open[target] = true
	}
	return ok
}

func (c *targetConns) remove(client string, target *targetConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.of[client], target)
}

func (c *targetConns) all() (all []*targetConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, open := range c.of {
		for target := range open {
			all = append(all, target)
		}
	}
	return all
}

// Recheck ends the connections to targets that the rules block by now, and the tunnels that
// cannot be judged by them. Call it after the rules have changed: no request passes the check
// again on a tunnel that is not opened up, a WebSocket or a long download. Of what goes through
// a global egress proxy only the name is known here.
func (t *Traffic) Recheck() {
	t.rechecks.Add(1)
	for _, target := range t.targets.all() {
		t.cutIfBlocked(target)
	}
}

func (t *Traffic) cutIfBlocked(target *targetConn) bool {
	reason := t.judge(context.Background(), target.taskID, http.MethodConnect, target.asked, "")
	if led, ok := target.led.Load().(string); ok && reason == "" {
		reason = t.judge(context.Background(), target.taskID, http.MethodConnect, led, target.asked)
	}
	if reason == "" && target.closed && t.hasURLRules(target.taskID) {
		reason = "URL 규칙이 있는데 이 터널에서는 경로가 보이지 않습니다"
	}
	if reason == "" {
		return false
	}
	log.Printf("[traffic] %s 와의 연결을 끊음: %s", target.asked, reason)
	target.end()
	return true
}

func (t *Traffic) goDirect(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(askTime))
	taskID, from, address, err := askedFor(client, t.secret)
	if err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, closed := t.closedTunnels.Load(from)
	target := &targetConn{taskID: taskID, closed: closed, asked: address, end: func() {
		cancel()
		_ = client.Close()
	}}
	rechecks := t.rechecks.Load()
	if !t.targets.add(from, target) {
		return
	}
	defer t.targets.remove(from, target)
	conn, err := dialFor(ctx, client, func(ctx context.Context) (net.Conn, error) { return t.dial(ctx, target) })
	if err != nil {
		_, _ = client.Write(socksAnswer(err))
		return
	}
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	// Judged by the old rules, and where it led was not known yet when Recheck looked.
	if (closed || t.rechecks.Load() != rechecks) && t.cutIfBlocked(target) {
		return
	}
	if _, err := client.Write(socksAnswer(nil)); err != nil {
		return
	}
	var both sync.WaitGroup
	both.Go(func() {
		_, _ = io.Copy(conn, client)
		_ = conn.Close() // the proxy never ends one direction only
	})
	both.Go(func() { pass(client, conn) })
	both.Wait()
}

func (t *Traffic) dial(ctx context.Context, target *targetConn) (net.Conn, error) {
	if egress := t.upstream.Load(); egress != nil {
		// Judged before, but Recheck did not know of this connection until now.
		if t.reasonFor(ctx, target.taskID, http.MethodConnect, target.asked, "") != "" {
			return nil, errRuled
		}
		conn, err := dialThrough(ctx, egress, target.asked)
		if err != nil && ctx.Err() == nil && t.seldom(egress.Host) {
			log.Printf("[traffic] 전역 프록시 %s 로 %s 에 연결하지 못함: %v", egress.Host, target.asked, err)
		}
		return conn, err
	}
	dialer := net.Dialer{ControlContext: func(ctx context.Context, _, real string, _ syscall.RawConn) error {
		if t.reasonFor(ctx, target.taskID, http.MethodConnect, real, target.asked) == "" {
			return nil
		}
		t.led.Store(hostPort(target.asked), lead{real, time.Now()})
		return errRuled
	}}
	conn, err := dialer.DialContext(ctx, "tcp", target.asked)
	if err == nil {
		target.led.Store(conn.RemoteAddr().String())
	}
	return conn, err
}

// askedFor reads for which task and client the proxy asks (directFor), and where it wants
// to go.
func askedFor(client net.Conn, secret string) (taskID int64, from, address string, err error) {
	read := func(n byte) []byte {
		b := make([]byte, n)
		if err == nil {
			_, err = io.ReadFull(client, b)
		}
		return b
	}
	say := func(b ...byte) {
		if err == nil {
			_, err = client.Write(b)
		}
	}
	read(read(2)[1]) // the ways to log in it knows
	say(5, 2)        // by name and password
	task, from, _ := strings.Cut(string(read(read(2)[1])), " ")
	password := string(read(read(1)[0]))
	if err == nil && !sameSecret(password, secret) {
		say(1, 1)
		return 0, "", "", errors.New("not the proxy")
	}
	say(1, 0)
	host := ""
	switch read(4)[3] {
	case 1:
		host = netip.AddrFrom4([4]byte(read(4))).String()
	case 3:
		host = string(read(read(1)[0]))
	case 4:
		host = netip.AddrFrom16([16]byte(read(16))).String()
	}
	port := binary.BigEndian.Uint16(read(2))
	if err != nil {
		return 0, "", "", err
	}
	taskID, err = strconv.ParseInt(task, 10, 64)
	return taskID, from, net.JoinHostPort(host, strconv.Itoa(int(port))), err
}

func sameSecret(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func socksAnswer(err error) []byte {
	code := byte(socksDone)
	switch {
	case err == nil:
	case errors.Is(err, errRuled):
		code = socksRuled
	case errors.Is(err, syscall.ECONNREFUSED):
		code = socksRefused
	default:
		code = socksUnreachable
	}
	return []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}
}

// dialFor connects for a client that says nothing until it has its answer, and stops when
// the client goes away meanwhile.
func dialFor(ctx context.Context, client net.Conn, dial func(ctx context.Context) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	listening := make(chan struct{})
	go func() {
		defer close(listening)
		if _, err := client.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			cancel()
		}
	}()
	c, err := dial(ctx)
	_ = client.SetReadDeadline(time.Now())
	<-listening
	_ = client.SetReadDeadline(time.Time{})
	return c, err
}

// accept serves every connection to l until l is closed.
func accept(l net.Listener, serve func(net.Conn)) {
	for {
		c, err := l.Accept()
		switch {
		case err == nil:
			go serve(c)
		case errors.Is(err, net.ErrClosed):
			return
		default: // too many open files, for one: that passes
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// hostPort is where a request goes: a URL, or host:port already.
func hostPort(address string) string {
	address = strings.ToLower(address)
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return address
	}
	port := u.Port()
	switch {
	case port != "":
	case u.Scheme == "http" || u.Scheme == "ws":
		port = "80"
	default:
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}
