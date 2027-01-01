package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

// dialThrough connects to address through the global egress proxy, which looks its name up.
func dialThrough(ctx context.Context, egress *url.URL, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if egress.Scheme == "socks5" {
		way, err := proxy.FromURL(egress, &net.Dialer{})
		if err != nil {
			return nil, err
		}
		return way.(proxy.ContextDialer).DialContext(ctx, "tcp", address)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", hostPort(egress.String()))
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	tunnel, err := openTunnel(conn, egress, address)
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tunnel, nil
}

func openTunnel(conn net.Conn, egress *url.URL, address string) (net.Conn, error) {
	if egress.Scheme == "https" {
		// Not verified, as for the targets: companies sign these with an authority of their own.
		conn = tls.Client(conn, &tls.Config{ServerName: egress.Hostname(), InsecureSkipVerify: true})
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: http.Header{}}
	if egress.User != nil {
		password, _ := egress.User.Password()
		login := egress.User.Username() + ":" + password
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(login)))
	}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	in := bufio.NewReader(conn)
	res, err := http.ReadResponse(in, req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode/100 != 2 {
		return nil, errors.New("프록시의 대답 " + res.Status)
	}
	return &readAhead{conn, in}, nil
}

// readAhead is a connection of which in has read some already.
type readAhead struct {
	net.Conn
	in *bufio.Reader
}

func (c *readAhead) Read(b []byte) (int, error) { return c.in.Read(b) }
