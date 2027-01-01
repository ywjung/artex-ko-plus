package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync/atomic"

	actool "github.com/Autumn-27/norma/tool"
)

// proxied marks the requests of a WebFetch tool that was given a proxy. Its value, an
// *atomic.Value, holds the error of a TLS handshake that failed.
type proxied struct{}

// The library's WebFetch asks a target directly when the proxy has failed it, and then
// forgets on what. It takes the default transport for that and nothing else, so here is
// where it can be refused.
func init() {
	transport := http.DefaultTransport.(*http.Transport)
	proxy := transport.Proxy
	transport.Proxy = func(req *http.Request) (*url.URL, error) {
		if handshake, ok := req.Context().Value(proxied{}).(*atomic.Value); ok {
			why, ok := handshake.Load().(string)
			if !ok {
				why = "프록시에 닿지 않았거나, 대상이나 프록시가 연결을 끊었을 수 있습니다"
			}
			return nil, fmt.Errorf("프록시를 거친 요청이 실패했습니다. %s. 이 도구는 프록시 없이 다시 요청하지 않습니다", why)
		}
		return proxy(req)
	}
}

// proxiedFetch is a WebFetch tool that stays with its proxy. A target asked directly would
// see the address that the proxy may be there to hide, and neither the block rules nor the
// records would know of the request.
type proxiedFetch struct{ actool.CoreTool }

func (f proxiedFetch) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	handshake := new(atomic.Value)
	ctx = httptrace.WithClientTrace(context.WithValue(ctx, proxied{}, handshake), &httptrace.ClientTrace{TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
		if err != nil {
			handshake.Store(err.Error())
		}
	}})
	return f.CoreTool.Call(ctx, in, tc)
}

// webFetch is the WebFetch tool, which goes straight to the targets without a proxy.
func webFetch(proxy, caCert string) actool.CoreTool {
	fetch := actool.NewWebFetch(actool.WebFetchConfig{Proxy: proxy, CACert: caCert})
	if proxy == "" {
		return fetch
	}
	return proxiedFetch{fetch}
}
