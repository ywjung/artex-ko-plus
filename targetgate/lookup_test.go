package targetgate

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/dns/dnsmessage"
)

// nameServer answers what the tests ask net.DefaultResolver for. A name leads over the
// given aliases to 10.0.0.5. It counts the questions for an alias, and says nothing to
// those about a name in silent.
type nameServer struct {
	chains  map[string][]string
	silent  map[string]dnsmessage.Type
	long    map[string]bool // the answer only fits into TCP
	wait    time.Duration
	fails   atomic.Int32 // so many questions more
	aliases atomic.Int32
	asked   sync.Map // name -> questions(*atomic.Int32)
}

func (s *nameServer) questions(name string) *atomic.Int32 {
	n, _ := s.asked.LoadOrStore(name, new(atomic.Int32))
	return n.(*atomic.Int32)
}

func (s *nameServer) answer(query []byte, tcp bool) []byte {
	var m dnsmessage.Message
	if m.Unpack(query) != nil {
		return nil
	}
	q := m.Questions[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	if q.Type == dnsmessage.TypeCNAME {
		s.aliases.Add(1)
	}
	s.questions(name).Add(1)
	if s.silent[name] == q.Type {
		return nil
	}
	time.Sleep(s.wait)
	m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
	chain, known := s.chains[name]
	switch {
	case s.fails.Add(-1) >= 0:
		m.RCode = dnsmessage.RCodeServerFailure
	case !known:
		m.RCode = dnsmessage.RCodeNameError
	case s.long[name] && !tcp:
		m.Truncated = true
	default:
		at := q.Name
		for _, next := range chain {
			to := dnsmessage.MustNewName(next + ".")
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: at, Class: q.Class, TTL: 1}, Body: &dnsmessage.CNAMEResource{CNAME: to}})
			at = to
		}
		if q.Type == dnsmessage.TypeA {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: at, Class: q.Class, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte{10, 0, 0, 5}}})
		}
	}
	out, _ := m.Pack()
	return out
}

func (s *nameServer) start(t *testing.T) {
	t.Helper()
	stream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	packets, err := net.ListenPacket("udp", stream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stream.Close(); packets.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := packets.ReadFrom(buf)
			if err != nil {
				return
			}
			query := bytes.Clone(buf[:n])
			go func() {
				if out := s.answer(query, false); out != nil {
					_, _ = packets.WriteTo(out, from)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := stream.Accept()
			if err != nil {
				return
			}
			size := make([]byte, 2)
			_, _ = io.ReadFull(c, size)
			query := make([]byte, binary.BigEndian.Uint16(size))
			_, _ = io.ReadFull(c, query)
			out := s.answer(query, true)
			_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			_ = c.Close()
		}
	}()
	before := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = before })
	dialer := net.Dialer{Resolver: before} // a lookup that was given up may still go on when the test ends
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, stream.Addr().String())
	}}
}

// A name often leads over several aliases, a CDN's for one. Each of them counts, and which
// answer comes first is chance: every name is new, so nothing is remembered.
func TestEveryAliasOnTheWay(t *testing.T) {
	server := &nameServer{chains: map[string][]string{}, long: map[string]bool{}}
	var blocked, open []string
	for i := range 40 {
		n := string(rune('a'+i%26)) + string(rune('a'+i/26))
		for kind, chain := range map[string][]string{
			"one": {"www.blocked.test"}, "first": {"www.blocked.test", "edge.cdn.test"},
			"last": {"edge.cdn.test", "www.blocked.test"}, "middle": {"a.cdn.test", "www.blocked.test", "b.cdn.test"},
			"tcp": {"a.cdn.test", "www.blocked.test", "b.cdn.test"}, "open": {"a.cdn.test", "b.cdn.test"}, "none": nil,
		} {
			name := kind + "." + n + ".example"
			server.chains[name], server.long[name] = chain, kind == "tcp"
			if kind == "open" || kind == "none" {
				open = append(open, name)
			} else {
				blocked = append(blocked, name)
			}
		}
	}
	server.start(t)
	g := New(&fakeRules{global: []db.AssetInterceptRule{rule("fuzzy_domain", "blocked.test"), rule("cidr", "192.0.2.0/24")}}, nil)
	missed := map[string]int{}
	for _, name := range blocked {
		if v := g.CheckRequest(t.Context(), 0, "GET", "http://"+name+"/"); !v.Blocked || !strings.Contains(v.Reason, "www.blocked.test") {
			missed[strings.SplitN(name, ".", 2)[0]]++
		}
	}
	if len(missed) > 0 {
		t.Errorf("let through, of 40 each: %v", missed)
	}
	for _, name := range open {
		if v := g.CheckRequest(t.Context(), 0, "GET", "http://"+name+"/"); v.Blocked {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

// Some name servers say nothing to a question they do not know, for an alias or for an
// IPv6 address. The address they did tell counts, and is there at once.
func TestNameServerThatKeepsSilent(t *testing.T) {
	server := &nameServer{
		chains: map[string][]string{"intra.corp.test": {}, "six.corp.test": {}},
		silent: map[string]dnsmessage.Type{"intra.corp.test": dnsmessage.TypeCNAME, "six.corp.test": dnsmessage.TypeAAAA},
	}
	server.start(t)
	g := New(&fakeRules{global: []db.AssetInterceptRule{builtin("fuzzy_domain", ".gov"), rule("cidr", "10.0.0.0/8")}}, nil)
	for _, name := range []string{"intra.corp.test", "six.corp.test"} {
		page, _ := json.Marshal(map[string]string{"url": "http://" + name + "/"})
		started := time.Now()
		if v := g.CheckTool(t.Context(), 0, "WebFetch", page, ""); !v.Blocked || !strings.Contains(v.Reason, "10.0.0.5") {
			t.Errorf("%s: %+v", name, v)
		}
		if took := time.Since(started); took > 3*time.Second || name == "intra.corp.test" && took > time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
	if n := server.aliases.Load(); n != 0 {
		t.Errorf("asked for aliases on their own %d times", n)
	}
}

// TestNameServerInTrouble: an answer that did not come says nothing about a name. It does not
// count as a name without an alias, and is not remembered as one.
func TestNameServerInTrouble(t *testing.T) {
	rules := &fakeRules{global: []db.AssetInterceptRule{rule("exact_domain", "www.blocked.test")}}
	t.Run("it fails at first", func(t *testing.T) {
		server := &nameServer{chains: map[string][]string{"alias.corp.test": {"www.blocked.test"}}}
		server.fails.Store(4)
		server.start(t)
		g := New(rules, nil)
		for range 2 {
			if v := g.CheckRequest(t.Context(), 0, "GET", "http://alias.corp.test/"); !v.Blocked || !strings.Contains(v.Reason, "www.blocked.test") {
				t.Errorf("after %d questions: %+v", server.questions("alias.corp.test").Load(), v)
			}
		}
	})
	// The connection asks again, and may get the answer that the check did not.
	t.Run("it fails all the time", func(t *testing.T) {
		server := &nameServer{chains: map[string][]string{"alias.corp.test": {"www.blocked.test"}}}
		server.fails.Store(1000)
		server.start(t)
		page, _ := json.Marshal(map[string]string{"url": "http://alias.corp.test/"})
		for _, r := range []db.AssetInterceptRule{rule("exact_domain", "www.blocked.test"), rule("cidr", "192.0.2.0/24")} {
			g := New(&fakeRules{global: []db.AssetInterceptRule{r}}, nil)
			for _, v := range []Verdict{g.CheckRequest(t.Context(), 0, "GET", "http://alias.corp.test/"), g.CheckTool(t.Context(), 0, "WebFetch", page, "")} {
				if !v.Blocked || !strings.Contains(v.Reason, "이름 서버") || !strings.HasSuffix(v.Reason, "alias.corp.test") {
					t.Errorf("%s: %+v", r.Kind, v)
				}
			}
			// Another proxy looks the name up by itself, and the network judges the lookups of commands.
			if v := g.CheckRequest(Relayed(t.Context()), 0, "GET", "http://alias.corp.test/"); v.Blocked {
				t.Errorf("%s, through another proxy: %+v", r.Kind, v)
			}
			if v := bash(g, "curl http://alias.corp.test/"); v.Blocked {
				t.Errorf("%s, by a command: %+v", r.Kind, v)
			}
		}
		if v := New(&fakeRules{}, nil).CheckRequest(t.Context(), 0, "GET", "http://alias.corp.test/"); v.Blocked {
			t.Errorf("without rules: %+v", v)
		}
	})
	// Where only another proxy knows the names, each step of a login would wait.
	t.Run("only another proxy knows names", func(t *testing.T) {
		server := &nameServer{chains: map[string][]string{"shop.corp.test": {}}, wait: 6 * time.Second}
		server.start(t)
		g := New(rules, nil)
		before := environmentProxy
		t.Cleanup(func() { environmentProxy = before })
		environmentProxy = func(req *http.Request) (*url.URL, error) {
			if req.URL.Hostname() == "shop.corp.test" {
				return url.Parse("http://proxy.corp.test:3128")
			}
			return nil, nil
		}
		page, _ := json.Marshal(map[string]string{"url": "http://shop.corp.test/"})
		for name, check := range map[string]func() Verdict{
			"a tool with a proxy": func() Verdict { return g.CheckRequest(Relayed(t.Context()), 0, "GET", "http://shop.corp.test/") },
			"the environment's":   func() Verdict { return g.CheckTool(t.Context(), 0, "WebFetch", page, "") },
			"the environment's, 2": func() Verdict {
				return g.CheckRequest(ByEnvironment(t.Context(), "http://shop.corp.test/"), 0, "GET", "http://shop.corp.test/")
			},
		} {
			started := time.Now()
			if v := check(); v.Blocked || time.Since(started) > 3*time.Second {
				t.Errorf("%s: %+v after %v", name, v, time.Since(started))
			}
		}
	})
	t.Run("it is slow", func(t *testing.T) {
		server := &nameServer{chains: map[string][]string{"alias.corp.test": {"www.blocked.test"}, "plain.corp.test": {}}, wait: 2500 * time.Millisecond}
		server.start(t)
		g := New(rules, nil)
		var all sync.WaitGroup
		for name, want := range map[string]bool{"alias.corp.test": true, "plain.corp.test": false, "gone.corp.test": false} {
			all.Go(func() {
				if v := g.CheckRequest(t.Context(), 0, "GET", "http://"+name+"/"); v.Blocked != want {
					t.Errorf("%s: %+v", name, v)
				}
				asked := server.questions(name).Load()
				g.CheckRequest(t.Context(), 0, "GET", "http://"+name+"/")
				if again := server.questions(name).Load(); again != asked || asked == 0 {
					t.Errorf("%s: %d questions, and %d more within a minute", name, asked, again-asked)
				}
			})
		}
		all.Wait()
	})
}
