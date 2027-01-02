package targetgate

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// environmentProxy is http.ProxyFromEnvironment outside of tests.
var environmentProxy = http.ProxyFromEnvironment

type relayed struct{}

// Relayed marks the check of a request that goes through another proxy. That one looks the name
// up, so a name that our name server says nothing about is not waited for, nor is it a reason to
// stop the request.
func Relayed(ctx context.Context) context.Context { return context.WithValue(ctx, relayed{}, true) }

// ByEnvironment does the same where a proxy of the environment takes the request for rawURL.
func ByEnvironment(ctx context.Context, rawURL string) context.Context {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ctx
	}
	if proxy, err := environmentProxy(&http.Request{URL: u}); err != nil || proxy == nil {
		return ctx
	}
	return Relayed(ctx)
}

// CheckConnection checks the address that asked (host:port) has led to, right before it is
// connected to. The name tells apart the sites that share an address (sharedPorts).
func (g *Gate) CheckConnection(ctx context.Context, taskID int64, asked, address string) Verdict {
	return g.check(ctx, taskID, func() []target {
		host, port := splitPort(address)
		t, ok := hostTarget(host)
		if !ok {
			return nil
		}
		name, _ := splitPort(asked)
		if n, ok := hostTarget(name); ok && n.host != "" {
			t.host, t.text = n.host, n.text+" ("+t.text+")"
		}
		t.port, t.web = urlPort("", port), true
		return []target{t}
	})
}

// Refusal is the error of a request whose connection a rule has kept from being made.
type Refusal struct{ Verdict }

func (r *Refusal) Error() string { return r.Reason }

// Transport is for the requests of the app itself that go straight to a target. Like the
// recording proxy, it judges the address right before it is connected to: the name is looked
// up once more for that, and may lead elsewhere by then.
func (g *Gate) Transport(taskID int64) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	var proxied atomic.Bool // by one of the environment: it is what is connected to, and looks the name up
	if proxy := tr.Proxy; proxy != nil {
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			u, err := proxy(req)
			proxied.Store(u != nil)
			return u, err
		}
	}
	tr.DialContext = func(ctx context.Context, network, asked string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		if !proxied.Load() {
			dialer.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
				if v := g.CheckConnection(ctx, taskID, asked, address); v.Blocked {
					return &Refusal{v}
				}
				return nil
			}
		}
		return dialer.DialContext(ctx, network, asked)
	}
	return tr
}
