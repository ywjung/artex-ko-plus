// Package proxyaddr reads the proxy addresses a user types: the one all traffic
// goes through, and the one of a single model. What is wrong with an address is
// said in the user's language and without repeating it, for it can hold a password.
package proxyaddr

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

var errUnreadable = errors.New("프록시 주소를 읽지 못했습니다. http://주소:포트 모양으로 적고, 사용자 이름과 비밀번호의 특수문자는 %XX로 바꿔 적으세요(예: ^ 는 %5E, / 는 %2F)")

// Validate parses an address (http/https/socks5, optional user:pass) before it
// is kept, and refuses one that leads nowhere.
func Validate(raw string) (*url.URL, error) {
	u, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	// A "/", "?" or "#" in the password ends the host too early, and a part of the password is
	// then read as the port.
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errUnreadable
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, errors.New("프록시 포트는 1부터 65535까지여야 합니다")
		}
	}
	return u, nil
}

// Parse reads an address that is in use already: one that leads nowhere is kept,
// for without it the traffic would go out directly.
func Parse(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return nil, errors.New("프록시 주소에 프로토콜이 없습니다(http://, https:// 또는 socks5:// 를 앞에 붙이세요)")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errUnreadable
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	default:
		return nil, fmt.Errorf("지원하지 않는 프록시 프로토콜 %q(http, https 또는 socks5 를 사용하세요)", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("프록시 주소에 호스트가 없습니다")
	}
	return u, nil
}
