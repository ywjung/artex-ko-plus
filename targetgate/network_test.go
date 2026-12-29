package targetgate

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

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
