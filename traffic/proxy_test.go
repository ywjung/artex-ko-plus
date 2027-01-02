package traffic

import (
	"strings"
	"testing"
)

func TestValidateProxyURL(t *testing.T) {
	ok := []string{
		"http://127.0.0.1:8080",
		"https://proxy.example.com:3128",
		"socks5://10.0.0.1:1080",
		"socks5://user:pass@10.0.0.1:1080",
		"http://user:P%5Ess%23@proxy.example.com:3128/",
		"http://proxy.example.com",
	}
	for _, raw := range ok {
		if _, err := ValidateProxyURL(raw); err != nil {
			t.Errorf("ValidateProxyURL(%q) unexpected error: %v", raw, err)
		}
	}
	bad := []string{
		"127.0.0.1:8080",         // no scheme
		"ftp://host:21",          // unsupported scheme
		"http://",                // no host
		"socks4://10.0.0.1:1080", // unsupported scheme
	}
	for _, raw := range bad {
		if _, err := ValidateProxyURL(raw); err == nil {
			t.Errorf("ValidateProxyURL(%q) expected error, got nil", raw)
		}
	}
}

// The person is told what to change, without the address: it can hold a password.
func TestValidateProxyURLSaysWhatToChange(t *testing.T) {
	const encode = "%XX"
	for raw, want := range map[string]string{
		"http://user:P^sshh@proxy:8080":       encode,
		"http://user:P sshh@proxy:8080":       encode,
		"http://user:P%sshh@proxy:8080":       encode,
		"http://user:비밀sshh@proxy:8080\x7f":   encode,
		"http://user:P#sshh@proxy:8080":       encode,
		"http://user:P/sshh@proxy:8080":       encode,
		"http://user:P?sshh@proxy:8080":       encode,
		"http://user:12/sshh@proxy:8080":      encode, // read as host "user", port 12
		"http://user:12#sshh@proxy:8080":      encode,
		"http://user:12?sshh@proxy:8080":      encode,
		"user:sshh@proxy:8080":                "http://",
		"proxy.example.com:8080":              "http://",
		"ftp://user:sshh@proxy:21":            "ftp",
		"http://user:sshh@":                   "호스트",
		"http://user:sshh@:8080":              "호스트",
		"http://user:sshh@proxy:99999":        "포트",
		"http://user:sshh@proxy:0":            "포트",
		"socks5://user:sshh@proxy.test:65536": "포트",
	} {
		_, err := ValidateProxyURL(raw)
		if err == nil {
			t.Errorf("ValidateProxyURL(%q) accepted", raw)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("ValidateProxyURL(%q) = %v, want it to mention %q", raw, err, want)
		}
		for _, no := range []string{"sshh", "parse ", "net/url"} {
			if strings.Contains(err.Error(), no) {
				t.Errorf("ValidateProxyURL(%q) = %v, which has %q", raw, err, no)
			}
		}
	}
}

// An address stored before the check knew of this keeps its effect at the next start. Nothing
// gets through it, and that is better than going out without the proxy.
func TestStoredProxyIsNotDropped(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetUpstreamProxy("http://user:pass@10.0.0.1:99999"); err != nil || tr.upstream.Load() == nil {
		t.Fatalf("upstream = %v, %v; traffic would go out directly", tr.upstream.Load(), err)
	}
}

func TestSetUpstreamProxyStoreClear(t *testing.T) {
	tr := &Traffic{}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("initial upstream = %v, want nil", got)
	}
	if err := tr.SetUpstreamProxy("socks5://user:pass@10.0.0.1:1080"); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	u := tr.upstream.Load()
	if u == nil || u.Scheme != "socks5" || u.Host != "10.0.0.1:1080" {
		t.Fatalf("stored upstream = %v, want socks5://10.0.0.1:1080", u)
	}
	if pw, _ := u.User.Password(); u.User.Username() != "user" || pw != "pass" {
		t.Fatalf("stored upstream lost credentials: %v", u)
	}
	// Empty clears back to direct.
	if err := tr.SetUpstreamProxy("  "); err != nil {
		t.Fatalf("SetUpstreamProxy(clear): %v", err)
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("after clear upstream = %v, want nil", got)
	}
	// Invalid value is rejected and does not mutate current state.
	if err := tr.SetUpstreamProxy("nope://x"); err == nil {
		t.Fatal("SetUpstreamProxy(invalid) expected error")
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("invalid set mutated upstream to %v, want nil", got)
	}
}

func TestProxyAddr(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		// Bare :port means "bind all interfaces" — the legacy default. The URL
		// agents consume must still point at loopback so they reach the local proxy.
		{":8788", "http://127.0.0.1:8788"},
		// Explicit loopback — the current default since #129 (open proxy exposure).
		{"127.0.0.1:8788", "http://127.0.0.1:8788"},
		// Explicit all-interface bind is still supported (remote capture via SSH).
		{"0.0.0.0:8788", "http://0.0.0.0:8788"},
	}
	for _, c := range cases {
		got := (&Traffic{addr: c.addr}).ProxyAddr()
		if got != c.want {
			t.Errorf("ProxyAddr(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}
