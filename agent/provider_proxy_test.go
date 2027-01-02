package agent

import (
	"strings"
	"testing"
)

// The proxy of a model is typed by the user: what is wrong with it is said in
// their language, and never with the password that stands in the address.
func TestProviderProxyErrorsAreReadable(t *testing.T) {
	for _, c := range []struct{ proxy, want string }{
		{"user:s3cret@10.0.0.1:8080", "프로토콜이 없습니다"},
		{"10.0.0.1:8080", "프로토콜이 없습니다"},
		{"ftp://user:s3cret@10.0.0.1", "지원하지 않는"},
		{"http://user:s3c^ret/x@10.0.0.1:8080", "읽지 못했습니다"},
		{"http://user:s3cret/x@10.0.0.1:8080", "읽지 못했습니다"},
		{"http://", "호스트가 없습니다"},
	} {
		_, err := quotaAwareHTTPClient(c.proxy, "")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q in it", c.proxy, err, c.want)
			continue
		}
		if strings.Contains(err.Error(), "s3c") || strings.Contains(err.Error(), "llm:") {
			t.Errorf("%q: the error repeats the address or a code name: %v", c.proxy, err)
		}
	}
	for _, proxy := range []string{"", "  ", "http://10.0.0.1:8080", "socks5://user:p%2Fw@proxy.test:1080", "https://proxy.test/"} {
		if _, err := quotaAwareHTTPClient(proxy, ""); err != nil {
			t.Errorf("%q: %v", proxy, err)
		}
	}
}
