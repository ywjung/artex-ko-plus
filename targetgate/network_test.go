package targetgate

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestLimits(t *testing.T) {
	off := rule("exact_ip", "9.9.9.9")
	off.Enabled = false
	g, source := testGate(nil, rule("cidr", "10.1.2.3/8"), rule("fuzzy_ip", "192.0.2."), rule("cidr", "10.0.0.0/8"), rule("fuzzy_url", "/admin"), builtin("fuzzy_domain", ".gov"), off, rule("cidr", "2001:db8::/32"))
	source.task = []db.AssetInterceptRule{rule("exact_ip", "198.51.100.4"), rule("exact_domain", "Shop.example"), rule("fuzzy_domain", "xn--")}
	l, err := g.Limits(7)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(l.Global(), l.Own()); got != "[10.0.0.0/8 192.0.2.0/24 2001:db8::/32] [198.51.100.4/32]" {
		t.Error(got)
	}
	for address, want := range map[string]bool{"10.200.0.1": true, "192.0.2.77": true, "198.51.100.4": true, "198.51.100.5": false, "9.9.9.9": false, "2001:db8::9": true, "::ffff:10.0.0.1": true} {
		if v := l.Address(netip.MustParseAddr(address), address+":443"); v.Blocked != want {
			t.Errorf("%s: %+v", address, v)
		}
	}
	for name, want := range map[string]bool{"shop.example": true, "SHOP.example.": true, "www.shop.example": false, "cia.gov": true, "nvd.nist.gov": false, "example.com": false, "10.0.0.1": false, "": false, "postgres": false} {
		if v := l.Name(name); v.Blocked != want {
			t.Errorf("%q: %+v", name, v)
		}
	}
	// A name leads to where the names it is an alias of lead.
	for _, c := range []struct {
		aliases []string
		name    string
		want    bool
	}{
		{[]string{"cdn.example", "Shop.Example."}, "alias.example", true},
		{[]string{"cdn.example"}, "alias.example", false},
		{[]string{"www.shop.example"}, "alias.example", false},
		{[]string{"records.gov"}, "alias.example", true},
		{[]string{"nvd.glb.nist.gov"}, "nvd.nist.gov", false}, // agents may read it, wherever it is hosted
		{[]string{"shop.example"}, "nvd.nist.gov", true},      // the user's own rule
	} {
		v := l.Name(c.name, c.aliases...)
		if v.Blocked != c.want {
			t.Errorf("%s, an alias of %v: %+v", c.name, c.aliases, v)
		}
		if last := normalName(c.aliases[len(c.aliases)-1]); c.want && !strings.Contains(v.Reason, c.name+" (별칭이 가리키는 이름: "+last+")") {
			t.Errorf("%s: the reason does not say where it leads: %s", c.name, v.Reason)
		}
	}
	global, err := g.Limits(0)
	if err != nil || global.HasOwn() || !l.HasOwn() || global.Name("shop.example").Blocked || !global.Plus(l).Name("shop.example").Blocked || global.HasOwn() {
		t.Error("the rules of the task are mixed up with the others")
	}
	if (Limits{}).Empty() == l.Empty() {
		t.Error("empty")
	}
	source.err = errors.New("away")
	g.Invalidate()
	if _, err := g.Limits(0); err == nil {
		t.Error("no error")
	}
}

// TestPartialAddresses: a part of an address is read from its start, and its last number may
// go on, which is what comparing it as text comes to. The network then stops what the check
// of a command stops.
func TestPartialAddresses(t *testing.T) {
	covered := func(pattern string) func(netip.Addr) bool {
		ranges := prefixes([]db.AssetInterceptRule{rule("fuzzy_ip", pattern)})
		return func(a netip.Addr) bool {
			return slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(a) })
		}
	}
	for _, pattern := range []string{"10.0.5.", "10.0.5", "10.0.5.1", "10.0.5.25", "10.0.5.255", "10.0.1", "10.0.", "10.0.0", "10.0.5.0", " 10.0.5.9 "} {
		in, stopped := covered(pattern), 0
		for n := range 1 << 16 {
			a := netip.AddrFrom4([4]byte{10, 0, byte(n >> 8), byte(n)})
			want := strings.HasPrefix(a.String(), strings.TrimSpace(pattern))
			if in(a) != want {
				t.Fatalf("%q: %s is covered: %v", pattern, a, !want)
			}
			if want {
				stopped++
			}
		}
		if stopped == 0 {
			t.Errorf("%q covers nothing", pattern)
		}
	}
	for pattern, want := range map[string]struct{ in, out string }{
		"10":              {"10.9.9.9 100.1.1.1 109.255.0.1", "1.0.0.10 11.0.0.1 110.0.0.1"},
		"10.0.5.1.":       {"10.0.5.1", "10.0.5.10"},
		"2001:db8:":       {"2001:db8::1 2001:db8:ffff::", "2001:db9::1 2001:db80::1"},
		"2001:DB8:1":      {"2001:db8:1::1 2001:db8:1f::1 2001:db8:1fff::", "2001:db8::1 2001:db8:2::1 2001:db8:21::"},
		"2001:0db8":       {"2001:db8::1", "2001:db80::1"},
		"2001:db8::":      {"2001:db8::1 2001:db8::1:2:3:4", "2001:db8:1::1 2001:db8:0:1::1"},
		"fe80::1":         {"fe80::1 fe80::1f fe80::1234", "fe80:: fe80::2 fe80::21 fe81::1"},
		"::1":             {"::1 ::10", ":: ::2 fe80::1"},
		"1:2:3:4:5:6:7:8": {"1:2:3:4:5:6:7:8 1:2:3:4:5:6:7:80", "1:2:3:4:5:6:7:9"},
	} {
		in := covered(pattern)
		for _, a := range strings.Fields(want.in) {
			if !in(netip.MustParseAddr(a)) {
				t.Errorf("%q does not cover %s", pattern, a)
			}
		}
		for _, a := range strings.Fields(want.out) {
			if in(netip.MustParseAddr(a)) {
				t.Errorf("%q covers %s", pattern, a)
			}
		}
		if TextOnly(rule("fuzzy_ip", pattern)) {
			t.Errorf("%q is said to stand for no range", pattern)
		}
	}
	// From the middle, or no address at all: only text can be compared.
	for _, pattern := range []string{".5.9", ".0.2.", "5..9", ".", "10.0.300.", "10.0.5.256", "10.0.05.", "1.2.3.4.5", "1.2.3.4.5.", "2001", ":", "::", ":db8:", "2001:db8::1:", "2001:dg8:", "2001:12345:", "1:2:3:4:5:6:7:8:9", "::ffff:10.0.5.1", "fe80::1%eth0", "shop"} {
		if ranges := prefixes([]db.AssetInterceptRule{rule("fuzzy_ip", pattern)}); len(ranges) != 0 || !TextOnly(rule("fuzzy_ip", pattern)) {
			t.Errorf("%q: %v", pattern, ranges)
		}
	}
	for _, r := range []db.AssetInterceptRule{rule("exact_ip", "10.0.5.1"), rule("cidr", "10.0.0.0/8"), rule("fuzzy_domain", ".5.9"), rule("fuzzy_url", "/admin")} {
		if TextOnly(r) {
			t.Errorf("%s %s is no such rule", r.Kind, r.Pattern)
		}
	}
	// The check of a command still compares as text, and reads the ranges in it.
	g, _ := testGate(nil, rule("fuzzy_ip", "10.0.5.1"), rule("fuzzy_ip", ".7.9"), rule("fuzzy_ip", "2001:db8:"))
	for command, want := range map[string]bool{
		"curl http://10.0.5.1/": true, "curl http://10.0.5.12/": true, "curl http://110.0.5.1/": true, "nmap 10.0.5.0/24": true, "nmap 10.0.5.96/29": true,
		"curl http://10.0.5.2/": false, "nmap 10.0.5.32/28": false, "curl http://10.0.7.9/": true, "curl http://10.0.8.9/": false,
		"curl 'http://[2001:db8::9]/'": true, "curl 'http://[2001:db9::9]/'": false,
	} {
		if v := g.CheckCommand(context.Background(), 0, command, ""); v.Blocked != want {
			t.Errorf("%s: %+v", command, v)
		}
	}
}

// TestOwnServicesDoNotWait: a name server that gives no answer about one service neither
// leaves the others open nor holds up every look at them.
func TestOwnServicesDoNotWait(t *testing.T) {
	g, _ := testGate(nil)
	back := make(chan struct{})
	g.look = func(ctx context.Context, host string) ([]netip.Addr, []string, error) {
		if host == "gpu.lan" {
			select {
			case <-ctx.Done():
			case <-back:
			}
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return []netip.Addr{netip.MustParseAddr("172.18.0.9")}, nil, nil
	}
	g.ProtectOwn(func() []Endpoint { return []Endpoint{{"모델", "gpu.lan", 11434}, {"로그", "logs.lan", 9200}} })
	look := func(ctx context.Context) string {
		var got []string
		for _, s := range g.OwnServices(ctx) {
			got = append(got, fmt.Sprintf("%s %v", s.Host, s.Addrs))
		}
		return strings.Join(got, ", ")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if got := look(ctx); got != "gpu.lan [], logs.lan [172.18.0.9]" {
		t.Errorf("the first time: %s", got)
	}
	started := time.Now()
	if got := look(t.Context()); got != "gpu.lan [], logs.lan [172.18.0.9]" || time.Since(started) > lookupBudget/2 {
		t.Errorf("the next time: %s after %v", got, time.Since(started))
	}
	close(back)
	got := ""
	for range 100 {
		if got = look(t.Context()); got == "gpu.lan [172.18.0.9], logs.lan [172.18.0.9]" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("once the name server answers: %s", got)
}

func TestOwnServices(t *testing.T) {
	g, _ := testGate(map[string]string{"host.docker.internal": "192.168.65.254", "postgres": "172.18.0.2", "api.example": "203.0.113.5"})
	changes := 0
	g.OnChange(func() { changes++ })
	g.ProtectOwn(func() []Endpoint {
		return []Endpoint{{"앱", "localhost", 8787}, {"모델", "host.docker.internal", 11434}, {"DB", "postgres", 5432}, {"모델", "api.example", 443}, {"로그", "gone.example", 9200}, {"로그", "::1", 9201}}
	})
	g.Invalidate()
	if changes != 2 {
		t.Errorf("%d changes", changes)
	}
	var got []string
	for _, s := range g.OwnServices(context.Background()) {
		got = append(got, fmt.Sprintf("%s %d %v %v", s.Host, s.Port, s.Local, s.Addrs))
	}
	want := []string{"localhost 8787 true []", "host.docker.internal 11434 false [192.168.65.254]", "postgres 5432 false [172.18.0.2]", "gone.example 9200 false []", "::1 9201 true []"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}
