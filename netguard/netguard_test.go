package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agentuser"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/targetgate"
	"golang.org/x/net/dns/dnsmessage"
)

// noRules is a source of block rules, without any unless they are set.
type noRules struct {
	global []db.AssetInterceptRule
	own    map[int64][]db.AssetInterceptRule
	err    error
}

func (r *noRules) ListAssetInterceptRules() ([]db.AssetInterceptRule, error) { return r.global, r.err }

func (r *noRules) TaskInterceptRulesSplit(taskID int64) (block, allow []db.AssetInterceptRule, err error) {
	return r.own[taskID], nil, r.err
}

func rule(kind, pattern string) db.AssetInterceptRule {
	return db.AssetInterceptRule{Enabled: true, Kind: kind, Pattern: pattern}
}

func TestInetRules(t *testing.T) {
	s := state{
		uid: 10001, proxyPort: 8788, resolvers: []netip.Addr{netip.MustParseAddr("127.0.0.11")}, devices: []string{"eth0", "eth1"},
		own: []targetgate.OwnService{
			{Endpoint: targetgate.Endpoint{Port: 8787}, Local: true},
			{Endpoint: targetgate.Endpoint{Port: 8788}, Local: true},
			{Endpoint: targetgate.Endpoint{Port: 5432}, Addrs: []netip.Addr{netip.MustParseAddr("172.18.0.2"), netip.MustParseAddr("fd00::2")}},
		},
		blocked: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")},
		runs: []run{
			{group: 20001, names: 4001, relay: 5001, blocked: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}},
			{group: 10001, names: 4002},
		},
	}
	inet, frames := s.inetRules(), s.frameRules()
	for _, want := range []string{
		"table inet artex_guard\ndelete table inet artex_guard\ntable inet artex_guard {",
		"set local { type inet_service; elements = { 8787, 8788, 4001, 5001, 4002 }; }",
		"set own_ip { type ipv4_addr . inet_service; elements = { 172.18.0.2 . 5432 }; }",
		"set own_ip6 { type ipv6_addr . inet_service; elements = { fd00::2 . 5432 }; }",
		"set blocked_ip { type ipv4_addr; flags interval; auto-merge; elements = { 10.0.0.0/8 }; }",
		"set blocked_ip6 { type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8::/32 }; }",
		"set run20001_ip { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.1/32 }; }",
		"meta skgid 20001 ip daddr @run20001_ip goto refuse",
		// A connection from before the relay was there would go on past the rules of the task.
		"meta skgid { 20001 } ip daddr 127.0.0.1 tcp dport 8788 reject with tcp reset\n\t\tip daddr 127.0.0.1 tcp dport 8788 accept",
		"meta skgid . th dport { 20001 . 4001, 20001 . 5001, 10001 . 4002 } accept",
		"ip daddr { 127.0.0.11 } meta l4proto { tcp, udp } th dport 53 redirect to :meta skgid map { 20001 : 4001, 10001 : 4002 }",
		"tcp dport 8788 redirect to :meta skgid map { 20001 : 5001 }",
		"meta skuid 10001 goto agent",
	} {
		if !strings.Contains(inet, want) {
			t.Errorf("no %q in\n%s", want, inet)
		}
	}
	// The way to the proxy and to the names comes before any rule about an address.
	if at := strings.Index(inet, "@blocked_ip "); at < strings.Index(inet, "tcp dport 8788 accept") || at < strings.Index(inet, "{ 20001 . 4001") {
		t.Errorf("a rule can close the proxy:\n%s", inet)
	}
	if !strings.Contains(frames, `devices = { "eth0", "eth1" }`) || strings.Contains(frames, "fib") || strings.Contains(frames, "redirect") {
		t.Errorf("frames:\n%s", frames)
	}
	s.devices, s.runs, s.resolvers = nil, nil, nil
	if s.frameRules() != "" || strings.Contains(s.inetRules(), "redirect") || strings.Contains(s.inetRules(), "tcp reset") || strings.Contains(s.inetRules(), "{  }") {
		t.Errorf("with nothing to lead:\n%s", s.inetRules())
	}
}

func TestReadHits(t *testing.T) {
	now := time.Unix(1000, 0)
	hits := readHits([]byte(`{"nftables": [{"metainfo": {"version": "1.0.6"}}, {"table": {"name": "artex_guard"}},
		{"set": {"name": "blocked_ip", "elem": [{"prefix": {"addr": "10.0.0.0", "len": 8}}, "1.1.1.1"]}},
		{"set": {"name": "hits_ip", "elem": [{"elem": {"val": {"concat": [20007, "tcp", "10.0.0.1", 443]}, "timeout": 120, "expires": 118}}]}},
		{"set": {"name": "others_ip6", "elem": [{"elem": {"val": {"concat": [20008, "2001:db8::1"]}, "timeout": 120, "expires": 120}}]}},
		{"set": {"name": "others_ip"}}]}`), now)
	want := []hit{
		{group: 20007, proto: "tcp", addr: netip.MustParseAddr("10.0.0.1"), port: 443, at: now.Add(-2 * time.Second)},
		{group: 20008, addr: netip.MustParseAddr("2001:db8::1"), at: now},
	}
	if !slices.Equal(hits, want) {
		t.Fatalf("%+v", hits)
	}
	if hits := readHits([]byte("nonsense"), now); hits != nil {
		t.Fatal(hits)
	}
}

func query(t *testing.T, name string) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true}, Questions: []dnsmessage.Question{
		{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestResolver(t *testing.T) {
	upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	asked := make(chan string, 10)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := upstream.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			_ = m.Unpack(buf[:n])
			asked <- m.Questions[0].Name.String()
			m.Response = true
			answer, _ := m.Pack()
			_, _ = upstream.WriteTo(append([]byte{0, 0}, answer[2:]...), from) // for another query
			_, _ = upstream.WriteTo(answer, from)
		}
	}()
	r, err := newResolver(nil, func(name string, _ []string) bool { return strings.EqualFold(name, "blocked.example") })
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	exchange := func(name string) dnsmessage.Header {
		t.Helper()
		raw, err := askUDP(net.JoinHostPort("127.0.0.1", portOf(r)), query(t, name))
		if err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(raw); err != nil || m.ID != 77 || !m.Response || len(m.Questions) != 1 {
			t.Fatalf("%+v %v", m, err)
		}
		return m.Header
	}
	if h := exchange("open.example."); h.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("without a name server: %+v", h)
	}
	r2, err := newResolver([]string{upstream.LocalAddr().String()}, r.refuse)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.close()
	r = r2
	if h := exchange("open.example."); h.RCode != dnsmessage.RCodeSuccess || <-asked != "open.example." {
		t.Fatalf("%+v", h)
	}
	if h := exchange("BLOCKED.example."); h.RCode != dnsmessage.RCodeRefused || len(asked) != 0 {
		t.Fatalf("a blocked name was asked for: %+v", h)
	}
	raw, err := askTCP(net.JoinHostPort("127.0.0.1", portOf(r)), query(t, "blocked.example."))
	var m dnsmessage.Message
	if err != nil || m.Unpack(raw) != nil || m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("over TCP: %+v %v", m, err)
	}
	if r.answer([]byte("junk"), askUDP) != nil {
		t.Error("answered what is no query")
	}
}

// TestResolverFollowsAliases: the name that is asked for is not the whole way to an address.
func TestResolverFollowsAliases(t *testing.T) {
	name := dnsmessage.MustNewName
	head := func(n string, kind dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name(n), Type: kind, Class: dnsmessage.ClassINET}
	}
	chain := []dnsmessage.Resource{
		{Header: head("shop.example.", dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: name("Shop.Vendor.example.")}},
		{Header: head("shop.vendor.example.", dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: name("edge.cdn.example.")}},
	}
	address := dnsmessage.Resource{Header: head("edge.cdn.example.", dnsmessage.TypeA), Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}
	type asked struct {
		name    string
		aliases []string
	}
	for _, c := range []struct {
		name    string
		answers []dnsmessage.Resource
		want    []string
	}{
		{"to an address", append(slices.Clone(chain), address), []string{"Shop.Vendor.example", "edge.cdn.example"}},
		{"to an address of IPv6", append(slices.Clone(chain), dnsmessage.Resource{Header: head("edge.cdn.example.", dnsmessage.TypeAAAA), Body: &dnsmessage.AAAAResource{}}), []string{"Shop.Vendor.example", "edge.cdn.example"}},
		{"to a service record with hints", append(slices.Clone(chain), dnsmessage.Resource{Header: head("edge.cdn.example.", 65), Body: &dnsmessage.UnknownResource{Type: 65, Data: []byte{0, 1, 0}}}), []string{"Shop.Vendor.example", "edge.cdn.example"}},
		{"only a look at the alias", chain, nil}, // a program that goes on asks for the next name
		{"no alias", []dnsmessage.Resource{address}, nil},
	} {
		var seen []asked
		r := &resolver{upstreams: []string{"upstream"}, refuse: func(n string, aliases []string) bool {
			seen = append(seen, asked{n, aliases})
			return len(aliases) > 0
		}}
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, Response: true}, Answers: c.answers}
		answer := r.answer(query(t, "shop.example."), func(string, []byte) ([]byte, error) { return m.Pack() })
		var got dnsmessage.Message
		if err := got.Unpack(answer); err != nil || got.ID != 77 {
			t.Fatalf("%s: %+v %v", c.name, got, err)
		}
		if refused := got.RCode == dnsmessage.RCodeRefused; refused != (c.want != nil) || refused && len(got.Answers) > 0 {
			t.Errorf("%s: %+v", c.name, got)
		}
		if last := seen[len(seen)-1]; last.name != "shop.example" || !slices.Equal(last.aliases, c.want) {
			t.Errorf("%s: asked about %+v", c.name, seen)
		}
	}
}

// TestSearchDomains: a program that is refused a name asks for it with the search domain
// of the system behind it, and one that uses a short name asks for nothing else.
func TestSearchDomains(t *testing.T) {
	g := newGuard(Config{UID: 1, GID: 2, Gate: targetgate.New(&noRules{global: []db.AssetInterceptRule{
		rule("exact_domain", "jira"), rule("exact_domain", "shop.example"), rule("exact_domain", "wiki.corp.test"),
	}}, nil)})
	defer g.other.close()
	g.search = []string{"corp.test", "lan"}
	g.refresh(t.Context(), g.services(t.Context()))
	for name, want := range map[string]bool{
		"jira": true, "jira.corp.test": true, "JIRA.Lan": true, "shop.example.lan": true, "wiki.corp.test": true,
		"wiki.lan": false, "corp.test": false, "myjira.corp.test": false, "jira.other.test": false,
	} {
		if got := g.refuseName(g.other, name, nil); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// One note for the agent, about the name it wrote.
	for range 100 {
		g.mu.Lock()
		n := len(g.other.refused)
		g.mu.Unlock()
		if n == 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var names []string
	for _, r := range g.other.refused {
		names = append(names, r.Address)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"jira", "shop.example", "wiki.corp.test"}) {
		t.Errorf("noted %v", names)
	}
}

func portOf(r *resolver) string {
	_, port, _ := net.SplitHostPort(r.tcp.Addr().String())
	return port
}

func TestSystemResolvers(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(file, []byte("# nameserver 9.9.9.9\ndomain old.example\nsearch LAN. corp.example .\nnameserver 127.0.0.11\nnameserver fd00::1\nnameserver x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	servers, search := systemResolvers(file)
	if len(servers) != 1 || servers[0].String() != "127.0.0.11" {
		t.Error(servers)
	}
	if !slices.Equal(search, []string{"lan", "corp.example"}) { // the last line counts
		t.Error(search)
	}
}

// TestSlowNames: while a name server gives no answer about one service, the others are
// refused all the same, and neither a command that ends nor the next run waits for it.
func TestSlowNames(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	asked, back := make(chan struct{}, 100), make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil {
				continue
			}
			go func() {
				q := m.Questions[0]
				if strings.HasPrefix(q.Name.String(), "gpu.lan") {
					asked <- struct{}{}
					<-back
				}
				m.Response, m.Additionals = true, nil
				if q.Type == dnsmessage.TypeA {
					m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte{172, 18, 0, 9}}}}
				}
				raw, _ := m.Pack()
				_, _ = server.WriteTo(raw, from)
			}()
		}
	}()
	before := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = before })
	dialer := net.Dialer{Resolver: before} // a lookup that was given up may still go on when the test ends
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "udp4", server.LocalAddr().String())
	}}
	gate := targetgate.New(&noRules{}, nil)
	gate.ProtectOwn(func() []targetgate.Endpoint {
		return []targetgate.Endpoint{{Name: "모델", Host: "gpu.lan", Port: 11434}, {Name: "로그", Host: "logs.lan", Port: 9200}}
	})
	g := newGuard(Config{UID: 1, GID: 2, Gate: gate, Frame: func(s string) string { return s }})
	defer g.other.close()
	rules := ""
	g.nft = func(_ context.Context, script string, args ...string) ([]byte, error) {
		if strings.HasPrefix(script, "table inet") {
			rules = script
		}
		return []byte(`{}`), nil
	}
	g.able = true
	quick := func(what string, f func()) {
		t.Helper()
		started := time.Now()
		if f(); time.Since(started) > 500*time.Millisecond {
			t.Errorf("%s took %v", what, time.Since(started))
		}
	}
	entered := make(chan int)
	go func() {
		group, _ := g.Enter(t.Context(), 1)
		entered <- group
	}()
	<-asked
	quick("a command that ended meanwhile", func() { g.Refused(t.Context(), agentuser.FirstGroup) })
	quick("a look at the state meanwhile", func() { g.Status() })
	first := <-entered
	if !strings.Contains(rules, "172.18.0.9 . 9200") {
		t.Errorf("the other service is open:\n%s", rules)
	}
	quick("the next run", func() {
		if group, _ := g.Enter(t.Context(), 2); group == 0 || group == first {
			t.Error("groups", first, group)
		}
	})
	close(back)
	for range 200 {
		if len(g.services(t.Context())[0].Addrs) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if g.Enter(t.Context(), 3); !strings.Contains(rules, "172.18.0.9 . 11434") {
		t.Errorf("still open once its name is found:\n%s", rules)
	}
}

func TestKeepAddresses(t *testing.T) {
	service := func(name string, addrs ...string) targetgate.OwnService {
		s := targetgate.OwnService{Endpoint: targetgate.Endpoint{Name: name, Port: 9200}}
		for _, a := range addrs {
			s.Addrs = append(s.Addrs, netip.MustParseAddr(a))
		}
		return s
	}
	old := []targetgate.OwnService{service("lost", "172.18.0.2"), service("moved", "172.18.0.3"), service("removed", "172.18.0.4")}
	got := keepAddresses(old, []targetgate.OwnService{service("lost"), service("moved", "172.18.0.5"), service("new")})
	if want := []targetgate.OwnService{service("lost", "172.18.0.2"), service("moved", "172.18.0.5"), service("new")}; !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}

// TestGuardOff: where nftables may not be used, runs go on as before and the reason shows.
func TestGuardOff(t *testing.T) {
	g := newGuard(Config{UID: 1, GID: 2, Gate: targetgate.New(&noRules{}, nil)})
	defer g.other.close()
	calls, refuse := 0, true
	g.nft = func(_ context.Context, script string, args ...string) ([]byte, error) {
		if args[0] == "-f" {
			calls++
			if refuse {
				return nil, errors.New("Operation not permitted")
			}
		}
		return []byte(`{}`), nil
	}
	g.able = true
	if group, leave := g.Enter(t.Context(), 1); group != 0 {
		t.Fatal(group)
	} else {
		leave()
	}
	if s := g.Status(); s.On || !strings.Contains(s.Reason, "Operation not permitted") {
		t.Fatalf("%+v", s)
	}
	refuse = false
	group, leave := g.Enter(t.Context(), 1)
	if group != agentuser.FirstGroup || !g.Status().On {
		t.Fatal(group, g.Status())
	}
	before := calls
	own := g.services(t.Context())
	g.mu.Lock()
	g.refresh(t.Context(), own)
	g.mu.Unlock()
	if calls != before {
		t.Error("the same rules were loaded again")
	}
	if text := g.Refused(t.Context(), group); text != "" {
		t.Error(text)
	}
	leave()
	if len(g.lanes) != 0 {
		t.Error("the run is still there")
	}
	var none *Guard
	if group, leave := none.Enter(t.Context(), 1); group != 0 || none.Refused(t.Context(), 1) != "" || none.Status().On {
		t.Error("a nil guard does something")
	} else {
		none.Kick()
		leave()
	}
}
