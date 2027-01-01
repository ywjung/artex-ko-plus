package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAFailedFetchSaysWhy: the proxy did its part when a target has a certificate of its own.
// An agent that is told of the proxy alone takes the target for unreachable.
func TestAFailedFetchSaysWhy(t *testing.T) {
	target := httptest.NewTLSServer(http.NotFoundHandler())
	defer target.Close()
	tunnel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		defer up.Close()
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		fmt.Fprint(c, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(up, c)
		io.Copy(c, up)
	}))
	defer tunnel.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer broken.Close()
	page := json.RawMessage(`{"url":"` + target.URL + `/"}`)
	for proxy, want := range map[string]string{tunnel.URL: "x509: ", broken.URL: "끊"} {
		out, err := webFetch(proxy, "").Call(t.Context(), page, nil)
		if told := out.Flatten(); err != nil || !out.IsError || !strings.Contains(told, "프록시를 거친 요청이 실패") || !strings.Contains(told, want) {
			t.Errorf("not told %q: %v %s", want, err, told)
		}
	}
}
