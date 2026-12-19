package server

import (
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PROXY protocol v1 수신.
//
// 원격 접속 리스너는 호스트의 포워더(scripts/remote-access-forwarder.py) 뒤에 선다. 포워더는
// 연결마다 첫 줄에 "PROXY TCP4 <접속 주소> <받은 주소> <접속 포트> <받은 포트>\r\n" 을 보내
// 실제 접속 주소를 알려 준다. 이 줄이 없거나 형식이 틀린 연결은 요청을 읽기 전에 끊는다.
//
// 첫 줄을 그대로 믿으므로 이 리스너에는 포워더만 닿아야 한다. 로컬 실행에서는 호스트의
// 127.0.0.1 에만 게시한다.

const (
	proxyHeaderMax     = 107 // v1 규격이 정한 한 줄의 최대 길이
	proxyHeaderTimeout = 5 * time.Second
)

var errProxyHeader = errors.New("PROXY protocol v1 헤더가 없거나 형식이 틀립니다")

// NewProxyProtocolListener 는 받은 연결마다 PROXY protocol v1 헤더를 먼저 읽게 한다.
func NewProxyProtocolListener(ln net.Listener) net.Listener { return proxyListener{ln} }

type proxyListener struct{ net.Listener }

func (l proxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &proxyConn{Conn: c}, nil
}

// proxyConn 은 헤더를 처음 필요할 때 한 번 읽는다. Accept 안에서 읽지 않으므로 헤더를 늦게 보내는
// 연결이 다른 연결의 수락을 막지 못한다.
type proxyConn struct {
	net.Conn
	once         sync.Once
	remote       net.Addr
	err          error
	readDeadline time.Time // 호출자가 건 읽기 기한. 헤더를 읽은 뒤 되돌린다.
}

func (c *proxyConn) init() {
	c.once.Do(func() {
		_ = c.Conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
		c.remote, c.err = readProxyHeader(c.Conn)
		if c.err != nil {
			_ = c.Conn.Close()
			return
		}
		_ = c.Conn.SetReadDeadline(c.readDeadline)
	})
}

func (c *proxyConn) Read(b []byte) (int, error) {
	c.init()
	if c.err != nil {
		// 연결은 이미 닫았다. EOF 로 알려야 net/http 가 400 응답을 쓰려 하지 않고 조용히 끝낸다.
		return 0, io.EOF
	}
	return c.Conn.Read(b)
}

// RemoteAddr 는 포워더가 알려 준 접속 주소를 돌려준다. 헤더가 틀리면 Read 가 실패해 요청이
// 처리되지 않으므로, 그때 돌려주는 실제 상대 주소는 기록용일 뿐이다.
func (c *proxyConn) RemoteAddr() net.Addr {
	c.init()
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

func (c *proxyConn) SetDeadline(t time.Time) error {
	c.readDeadline = t
	return c.Conn.SetDeadline(t)
}

func (c *proxyConn) SetReadDeadline(t time.Time) error {
	c.readDeadline = t
	return c.Conn.SetReadDeadline(t)
}

// readProxyHeader 는 줄 끝까지만 한 바이트씩 읽는다. 그 뒤의 바이트는 HTTP 요청이므로 미리 읽어
// 두면 안 된다.
func readProxyHeader(c net.Conn) (net.Addr, error) {
	buf := make([]byte, 0, proxyHeaderMax)
	one := make([]byte, 1)
	for len(buf) < proxyHeaderMax {
		if _, err := c.Read(one); err != nil {
			return nil, errProxyHeader
		}
		buf = append(buf, one[0])
		if one[0] == '\n' {
			return parseProxyHeader(string(buf))
		}
	}
	return nil, errProxyHeader
}

func parseProxyHeader(line string) (net.Addr, error) {
	if !strings.HasSuffix(line, "\r\n") {
		return nil, errProxyHeader
	}
	f := strings.Split(strings.TrimSuffix(line, "\r\n"), " ")
	if len(f) != 6 || f[0] != "PROXY" || (f[1] != "TCP4" && f[1] != "TCP6") {
		return nil, errProxyHeader
	}
	ip := net.ParseIP(f[2])
	port, err := strconv.Atoi(f[4])
	if ip == nil || err != nil || port < 0 || port > 65535 {
		return nil, errProxyHeader
	}
	if (f[1] == "TCP4") != (ip.To4() != nil) {
		return nil, errProxyHeader
	}
	return &net.TCPAddr{IP: ip, Port: port}, nil
}
