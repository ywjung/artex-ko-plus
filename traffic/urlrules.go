package traffic

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// headTime is how long the first request in a tunnel without TLS may take from its first byte
// to the end of its head.
const headTime = 10 * time.Second

// unread is the reason for what shows no URL to judge.
const unread = "자산 차단 규칙에 URL 규칙이 있는데 요청의 URL을 확인하지 못했습니다. 암호화하지 않은 터널(CONNECT)에서는 첫 요청의 머리글이 4KB 이하이고 HTTP 형식에 맞아야 합니다"

// SetURLRules tells for which tasks there are rules about URLs.
func (t *Traffic) SetURLRules(f func(taskID int64) bool) { t.urlRules.Store(&f) }

func (t *Traffic) hasURLRules(taskID int64) bool {
	f := t.urlRules.Load()
	return f != nil && *f != nil && (*f)(taskID)
}

// opens says whether the proxy reads what goes through the tunnel of req. It does by default,
// EXCEPT for hosts that a prior request proved it can't read without breaking (see
// maybePassthrough). Those are passed on as they are, so that the request still reaches the
// target instead of being killed.
//
// A blocked host is never passed on: the client gets the reason instead. Nor is any host
// while there are rules about URLs: a closed tunnel does not show the path.
func (t *Traffic) opens(req *http.Request) bool {
	if _, odd := t.pass.Load(hostOnly(req.Host)); !odd || t.hasURLRules(t.taskOf(req.RemoteAddr)) || t.blockedConnect(req) != "" {
		return true
	}
	t.closedTunnels.Store(req.RemoteAddr, struct{}{})
	return false
}

// Responseheaders judges the first request in a tunnel without TLS by the rules about URLs.
// The library sends it on without asking Requestheaders if it is for a WebSocket, or if its
// head did not arrive in one piece.
func (s *sink) Responseheaders(f *mproxy.Flow) {
	if f.Request == nil || f.Request.Method != http.MethodConnect || f.ConnContext == nil || !f.ConnContext.Intercept {
		return
	}
	conn, ok := f.ConnContext.ClientConn.Conn.(peeker)
	if !ok {
		return
	}
	from := conn.RemoteAddr().String()
	reason := ""
	if v, ok := s.t.refused.Load(f.ConnContext.ClientConn); ok {
		reason = v.(string)
	} else if !s.t.hasURLRules(s.t.taskOf(from)) {
		return
	}
	head, whole := firstHead(conn)
	if head == nil {
		return
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	switch {
	case !whole || err != nil:
		if reason == "" {
			reason = unread
			s.t.logRefusal(hostOnly(f.Request.URL.Host), reason)
		}
	case reason != "": // the library would connect to the host before it asks Requestheaders
	case !forWebSocket(req.Header):
		return // comes to Requestheaders
	default:
		reason = s.t.blockReason(context.Background(), from, req.Method, "ws://"+cmp.Or(req.Host, f.Request.URL.Host)+req.URL.RequestURI())
	}
	if reason == "" {
		return
	}
	// The connection is closed after the answer, and that to the target with it. Whatever is
	// left unread would take the answer away from the client.
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	res := blockedResponse(reason)
	_ = (&http.Response{
		StatusCode: res.StatusCode, ProtoMajor: 1, ProtoMinor: 1, Header: res.Header, Close: true,
		ContentLength: int64(len(res.Body)), Body: io.NopCloser(bytes.NewReader(res.Body)),
	}).Write(conn)
	_, _ = io.Copy(io.Discard, conn)
	_ = conn.Close()
}

// forWebSocket reports whether a request opens a WebSocket.
func forWebSocket(h http.Header) bool { return strings.EqualFold(h.Get("Upgrade"), "websocket") }

// peeker is the connection of a client, as the library wraps it.
type peeker interface {
	net.Conn
	Peek(int) ([]byte, error)
	PeekBuffered() ([]byte, error)
}

// requestStart is what a request starts with, as far as it has arrived.
var requestStart = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+( [^\\n]*( HTTP/[0-9.]+\\r?\\n(?s:.*))?)?$")

// firstHead reads the head of the first request without taking it from the connection, and says
// whether it came to its end. It is nil if the client speaks TLS or anything else that is no
// HTTP.
func firstHead(conn peeker) (head []byte, whole bool) {
	_, err := conn.Peek(1) // a tunnel may be opened long before it is used
	_ = conn.SetReadDeadline(time.Now().Add(headTime))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	for {
		head, _ = conn.PeekBuffered()
		if !requestStart.Match(head) {
			return nil, false
		}
		if bytes.Contains(head, []byte("\n\r\n")) || bytes.Contains(head, []byte("\n\n")) {
			return head, true
		}
		if err != nil {
			return head, false
		}
		_, err = conn.Peek(len(head) + 1)
	}
}
