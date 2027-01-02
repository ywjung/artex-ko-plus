package targetgate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type fakeRules struct {
	global, task []db.AssetInterceptRule
	err          error
	reads        int
}

func (f *fakeRules) ListAssetInterceptRules() ([]db.AssetInterceptRule, error) {
	f.reads++
	return f.global, f.err
}

func (f *fakeRules) TaskInterceptRulesSplit(taskID int64) (block, allow []db.AssetInterceptRule, err error) {
	if taskID != 7 {
		return nil, nil, nil
	}
	return f.task, []db.AssetInterceptRule{rule("exact_domain", "only-this.example")}, nil
}

func rule(kind, pattern string) db.AssetInterceptRule {
	return db.AssetInterceptRule{Kind: kind, Pattern: pattern, Enabled: true}
}

func builtin(kind, pattern string) db.AssetInterceptRule {
	r := rule(kind, pattern)
	r.Builtin = true
	return r
}

// testGate resolves only the names in hosts, so no test touches the network.
func testGate(hosts map[string]string, rules ...db.AssetInterceptRule) (*Gate, *fakeRules) {
	source := &fakeRules{global: rules}
	g := New(source, nil)
	g.look = func(_ context.Context, host string) ([]netip.Addr, []string, error) {
		if a, ok := hosts[host]; ok {
			return []netip.Addr{netip.MustParseAddr(a)}, nil, nil
		}
		return nil, nil, errors.New("no such host")
	}
	return g, source
}

func bash(g *Gate, command string) Verdict {
	input, _ := json.Marshal(map[string]string{"command": command})
	return g.CheckTool(context.Background(), 0, "Bash", input, "")
}

func TestCommandsToBlockedTargets(t *testing.T) {
	domain := rule("fuzzy_domain", ".corp.example")
	exact := rule("exact_domain", "pay.example.com")
	single := rule("exact_domain", "prod-db")
	cidr := rule("cidr", "10.0.5.0/24")
	cases := []struct {
		rule    db.AssetInterceptRule
		command string
	}{
		{domain, `curl -s https://www.corp.example/login`},
		{domain, `curl -s HTTPS://WWW.Corp.Example/login`},
		{domain, `curl -s "https://user:pw@www.corp.example:8443/a?b=c"`},
		{domain, `curl https://www.corp%2Eexample/`},
		{domain, `curl www.corp.example/admin`},
		{domain, `curl www."corp".example`},
		{domain, `nmap -sV www.corp.example`},
		{domain, `B=https://www.corp.example; curl -s "$B/rest/users"`},
		{domain, `for s in a b; do curl -s "https://$s.corp.example/"; done`},
		{domain, `ssh admin@vpn.corp.example id`},
		{domain, `python3 -c "import requests; requests.get('http://www.corp.example')"`},
		{domain, `echo www.corp.example | xargs -I{} curl {}`},
		{domain, `echo "$(curl -s www.corp.example)"`},
		{domain, `cat <<EOF | bash` + "\ncurl www.corp.example\nEOF"},
		{domain, `cat > x.sh <<EOF` + "\ncurl www.corp.example\nEOF\nbash x.sh"},
		{domain, `smbclient //files.corp.example/share`},
		{exact, `curl https://pay.example.com`},
		{exact, `curl https://pay.example.com./`},
		{exact, `openssl s_client -connect pay.example.com:443`},
		{single, `psql -h prod-db -U app`},
		{single, `curl http://prod-db:8080/`},
		{single, `nc prod-db 5432`},
		{single, `python3 probe.py prod-db:5432`},
		{single, `echo hi > /dev/tcp/prod-db/5432`},
		{cidr, `ping -c1 10.0.5.9`},
		{cidr, `curl http://10.0.5.9:8080/x`},
		{cidr, `nmap 10.0.0.0/16`},
		{cidr, `nmap 10.0.5.0/28`},
		{cidr, `nmap 10.0.4-6.1`},
		{cidr, `nmap 10.0.*.1`},
		{cidr, `masscan 10.0.4.200-10.0.5.3 -p80`},
		{cidr, `for i in $(seq 1 254); do ping -c1 10.0.5.$i; done`},
		{cidr, `for i in {1..254}; do nc -z 10.0.5.${i} 80; done`},
		{cidr, `curl "http://10.0.5.[1-20]/"`},
		{cidr, `curl http://167773449/`},   // 10.0.5.9
		{cidr, `curl http://0x0a000509/`},  // 10.0.5.9
		{cidr, `curl http://10.1289/`},     // 10.0.5.9
		{cidr, `curl http://012.0.5.011/`}, // 10.0.5.9
		{cidr, `curl "http://[::ffff:10.0.5.9]/"`},
		{cidr, `bash -c 'exec 3<>/dev/tcp/10.0.5.9/80'`},
		{rule("cidr", "2001:db8::/32"), `ping6 2001:db8::1`},
		{rule("cidr", "2001:db8::/32"), `curl "http://[2001:db8::1]:8080/"`},
		{rule("exact_ip", "10.0.5.9"), `nmap 10.0.5.0/24`},
		{rule("fuzzy_ip", "10.0.5."), `nmap 10.0.0.0/16`},
		{rule("fuzzy_ip", "10.0.5"), `ping 10.0.5.77`},
		{rule("exact_url", "https://a.example/login"), `curl https://a.example/login`},
		{rule("exact_url", "https://a.example/login"), `curl "https://A.example:443/login"`},
		{rule("exact_url", "https://a.example/"), `curl https://a.example`},
		{rule("fuzzy_url", "/admin"), `curl http://a.example/v1/admin/users`},
		{rule("fuzzy_url", "/admin"), `curl a.example/admin`},
		{rule("fuzzy_url", "/admin"), `curl 192.0.2.4:8080/admin`},
		{rule("exact_domain", "한글.example"), `curl https://xn--bj0bj06e.example/`},
		{rule("exact_domain", "xn--bj0bj06e.example"), `curl https://한글.example/`},
	}
	for _, c := range cases {
		g, _ := testGate(nil, c.rule)
		v := bash(g, c.command)
		if !v.Blocked {
			t.Errorf("%s %q must stop: %s", c.rule.Kind, c.rule.Pattern, c.command)
			continue
		}
		if !strings.HasPrefix(v.Reason, db.AssetInterceptReasonPrefix) || !strings.Contains(v.Reason, msgTarget) || v.RuleName == "" {
			t.Errorf("reason does not name rule and target: %+v", v)
		}
		if strings.Contains(v.Reason, "pw@") {
			t.Errorf("reason carries a credential: %s", v.Reason)
		}
	}
}

// TestTextGoesOnBehindAHost: what stands right behind a host may be the next sign of the
// command, or belong to the host. Both readings count.
func TestTextGoesOnBehindAHost(t *testing.T) {
	address, name, link := "http://10.0.5.9", "https://pay.example", "https://pay.example/login"
	for _, form := range []string{"curl %s; echo done", "curl %s;wait", "(curl %s)", "x=$(curl %s)", "curl %s& wait", "curl %s&&echo done", "httpx -u %s,http://ok.example"} {
		for _, c := range []struct {
			kind, pattern, url string
		}{
			{"cidr", "10.0.5.0/24", address}, {"exact_ip", "10.0.5.9", address}, {"exact_domain", "pay.example", name},
			{"exact_url", name, name}, {"exact_url", name, name + "/"}, {"exact_url", link, link},
		} {
			if g, _ := testGate(nil, rule(c.kind, c.pattern)); !bash(g, fmt.Sprintf(form, c.url)).Blocked {
				t.Errorf("%s %s must stop: %s", c.kind, c.pattern, fmt.Sprintf(form, c.url))
			}
		}
	}
	corp, v6 := rule("fuzzy_domain", ".corp.example"), rule("cidr", "2001:db8::/32")
	for command, r := range map[string]db.AssetInterceptRule{
		`curl "https://{www,pay}.corp.example/"`:                   corp,
		`curl "https://$(hostname).corp.example/"`:                 corp,
		`curl "https://web$((i+1)).corp.example/"`:                 corp,
		`mongosh "mongodb://ok.example,db.corp.example/app"`:       corp,
		`U=https://ok.example;T=www.corp.example;curl https://$T/`: corp,
		`curl "https://us;er:p&w,1@www.corp.example/"`:             corp,
		`curl http://10.0.5.1,9/`:                                  rule("exact_ip", "10.0.5.9"),
		`curl "http://10.0.{4,5}.9/"`:                              rule("exact_ip", "10.0.5.9"),
		`curl -g "http://[2001:db8::1]:8080"; echo done`:           v6,
		`curl -g http://[2001:db8::1]:8080; echo done`:             v6,
		`httpx -u http://ok.example,http://b.example/admin`:        rule("fuzzy_url", "/admin"),
		`curl https://me;a,b@pay.example; echo done`:               rule("exact_domain", "pay.example"),
	} {
		if g, _ := testGate(nil, r); !bash(g, command).Blocked {
			t.Errorf("%s %s must stop: %s", r.Kind, r.Pattern, command)
		}
	}
	all := []db.AssetInterceptRule{corp, v6, rule("cidr", "10.0.5.0/24"), rule("exact_domain", "pay.example"), rule("exact_url", link)}
	for _, command := range []string{
		`curl http://10.0.6.9; echo done`, `curl "http://10.0.{6,7}.9/"`, `curl http://10.0.6.1,2,3/`, `curl https://pay.example.org; echo done`,
		`curl "https://$(cat name.txt).ok.example/"`, `curl "https://us;er:p&w,1@ok.example/"`, `mongosh "mongodb://a.ok.example:27017,b.ok.example:27017/app"`,
		`curl "https://ok.example/a;b,c&d"`, `curl https://ok.example/login& wait`, `curl -g http://[2001:dead::1]:8080; echo done`,
	} {
		if g, _ := testGate(nil, all...); bash(g, command).Blocked {
			t.Errorf("must run: %s\n  %s", command, bash(g, command).Reason)
		}
	}
	// No text stands around the URL of a request that is on its way.
	g, _ := testGate(nil, rule("exact_url", "https://a.example/list?q=a"))
	for u, want := range map[string]bool{"https://a.example/list?q=a": true, "https://a.example/list?q=a&page=2": false, "https://a.example/list?q=a,b": false} {
		if got := g.CheckRequest(t.Context(), 0, "GET", u).Blocked; got != want {
			t.Errorf("%s: stopped %v", u, got)
		}
	}
}

// TestWebSocketHasTheURLOfAPage: what opens a WebSocket is a request for a page, so the rules
// about pages hold for it. A page is no WebSocket.
func TestWebSocketHasTheURLOfAPage(t *testing.T) {
	for _, c := range []struct {
		kind, pattern, url string
		stop               bool
	}{
		{"exact_url", "wss://a.example/live", "wss://a.example/live", true},
		{"exact_url", "https://a.example/live", "wss://a.example/live", true},
		{"exact_url", "http://a.example:8080/", "ws://a.example:8080", true},
		{"fuzzy_url", "https://a.example", "wss://a.example/live", true},
		{"fuzzy_url", "wss://", "wss://a.example/live", true},
		{"exact_url", "wss://a.example/live", "ws://a.example/live", false},
		{"exact_url", "wss://a.example/live", "https://a.example/live", false},
		{"fuzzy_url", "wss://", "https://a.example/", false},
		{"fuzzy_url", "ws://a.example", "http://a.example/", false},
	} {
		g, _ := testGate(nil, rule(c.kind, c.pattern))
		if got := g.CheckRequest(t.Context(), 0, "GET", c.url).Blocked; got != c.stop {
			t.Errorf("%s %s and %s: stopped %v", c.kind, c.pattern, c.url, got)
		}
		if got := bash(g, "websocat "+c.url).Blocked; got != c.stop {
			t.Errorf("%s %s and a command with %s: stopped %v", c.kind, c.pattern, c.url, got)
		}
	}
}

// TestListOfURLs: tools take several targets in one argument, and printf writes them into a pipe.
func TestListOfURLs(t *testing.T) {
	rules := []db.AssetInterceptRule{rule("exact_domain", "b.example"), rule("cidr", "10.0.5.0/24"), rule("exact_url", "https://a.example/admin")}
	for _, command := range []string{
		`nuclei -u https://ok.example,https://b.example`, `nuclei -u https://ok.example/x,https://ok2.example,http://10.0.5.9/`,
		`nuclei -u "https://ok.example;https://a.example/admin"`, `printf 'https://ok.example\nhttps://b.example\n' | httpx`,
		`printf "https://ok.example/\r\nhttps://a.example/admin\r\n" | httpx`, `printf 'ok.example\nhttps://a.example/admin' | httpx`,
		`echo -e "https://ok.example\thttps://b.example" | httpx`, `httpx -u https://ok.example/?q=1,https://b.example/`,
	} {
		if g, _ := testGate(nil, rules...); !bash(g, command).Blocked {
			t.Errorf("must stop: %s", command)
		}
		page, _ := json.Marshal(map[string]any{"args": []string{command}})
		if g, _ := testGate(nil, rules...); !g.CheckTool(t.Context(), 0, "mcp__shell__run", page, "").Blocked {
			t.Errorf("an MCP tool must stop: %s", command)
		}
	}
	for _, command := range []string{
		`curl "https://ok.example/go?next=https://b.example/"`, `curl https://web.archive.org/web/2020/https://b.example/`, `nuclei -u https://ok.example,https://ok2.example`,
	} {
		if g, _ := testGate(nil, rules...); bash(g, command).Blocked {
			t.Errorf("must run: %s\n  %s", command, bash(g, command).Reason)
		}
	}
	if v := ownGate().CheckCommand(t.Context(), 0, "nuclei -u http://juice-shop:3000,http://localhost:8787", ""); !v.Blocked {
		t.Error("a service of ARTEX in a list must stop")
	}
}

// TestQuotedURLIsWhole: nothing of the command stands behind a URL inside its quotes.
func TestQuotedURLIsWhole(t *testing.T) {
	g, _ := testGate(nil, rule("exact_url", "https://a.example/item?id=1"))
	for command, stop := range map[string]bool{
		`curl "https://a.example/item?id=1"`: true, `curl https://a.example/item?id=1& wait`: true, `curl https://a.example/item?id=1&`: true,
		`curl "https://a.example/item?id=1&debug=1"`: false, `curl 'https://a.example/item?id=1;debug=1'`: false,
		`curl "https://ok.example,https://a.example/item?id=1"`: true, `curl "https://a.exam"ple/item?id=1`: true,
		`curl "https://a.example/item"?id=1&`: true, `x="https://a.example/item?id=1"; curl $x`: true,
	} {
		if got := bash(g, command).Blocked; got != stop {
			t.Errorf("%s: stopped %v", command, got)
		}
	}
	// More than the URL stands in these quotes.
	rules := []db.AssetInterceptRule{rule("exact_domain", "b.example"), rule("cidr", "10.0.5.0/24"), rule("exact_url", "https://a.example/admin")}
	for _, command := range []string{
		`x="$(curl -s http://b.example)"`, `x="$(curl -s http://10.0.5.9)"; echo $x`, `BASE="${BASE:-http://b.example}"; curl $BASE/login`,
		`bash -c "curl http://b.example;"`, `bash -c "id;curl http://10.0.5.9&"`, `ssh ok.example "curl http://10.0.5.9;id"`,
		`python3 -c "import os;os.system('curl http://b.example;id')"`, `curl "http://10.0.5.9,10.0.5.8"`,
		`bash -c "curl https://a.example/admin;id"`, `x="$(curl -s https://a.example/admin&&id)"`,
	} {
		if g, _ := testGate(nil, rules...); !bash(g, command).Blocked {
			t.Errorf("must stop: %s", command)
		}
	}
	if v := ownGate().CheckCommand(t.Context(), 0, `python3 -c "import os;os.system('curl http://localhost:8787;id')"`, ""); !v.Blocked {
		t.Error("a service of ARTEX in such quotes must stop")
	}
}

// TestNamesThatFailLeaveTimeForOthers: a command may mention names whose servers fail. They must
// not use up the time in which the others are looked up.
func TestNamesThatFailLeaveTimeForOthers(t *testing.T) {
	g := New(&fakeRules{global: []db.AssetInterceptRule{rule("cidr", "10.0.5.0/24")}}, nil)
	g.look = func(ctx context.Context, host string) ([]netip.Addr, []string, error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if host == "inner.example" {
			return []netip.Addr{netip.MustParseAddr("10.0.5.9")}, nil, nil
		}
		return nil, nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	started := time.Now()
	if !bash(g, "curl http://f1.example/ http://f2.example/ http://inner.example/").Blocked {
		t.Error("the last name leads to a blocked address")
	}
	if d := time.Since(started); d > time.Second {
		t.Errorf("took %s", d)
	}
}

// TestOneURLHasManySpellings: a rule holds however the address is written, in the rule and in
// the request.
func TestOneURLHasManySpellings(t *testing.T) {
	for _, c := range []struct {
		kind, pattern, url string
		stop               bool
	}{
		{"fuzzy_url", "/관리자", "https://a.example/%EA%B4%80%EB%A6%AC%EC%9E%90/users", true},
		{"fuzzy_url", "/%ea%b4%80%EB%A6%AC%EC%9E%90", "https://a.example/관리자", true},
		{"fuzzy_url", "q=한글", "https://a.example/?q=%ED%95%9C%EA%B8%80", true},
		{"fuzzy_url", "/admin", "https://a.example/%61dmin", true},
		{"fuzzy_url", "한글.example/login", "https://xn--bj0bj06e.example/login", true},
		{"fuzzy_url", "100%", "https://a.example/100%25", true},
		{"fuzzy_url", "100%", "https://a.example/100%zz", true},
		{"fuzzy_url", "/관리자", "https://a.example/%EA%B4%80%EB%A6%AC", false},
		{"fuzzy_url", "board=%B0%F8%C1%F6", "https://a.example/list?board=%b0%f8%c1%f6", true}, // EUC-KR
		{"fuzzy_url", "board=%B0%F8%C1%F6", "https://a.example/list?board=%B0%FC%B8%AE", false},
		{"fuzzy_url", "%ff", "https://a.example/?d=%89%50%4e", false},
		{"fuzzy_url", "/CAFÉ", "https://a.example/caf%C3%A9", true},
		{"exact_url", "https://a.example/관리자", "https://a.example/%EA%B4%80%EB%A6%AC%EC%9E%90", true},
		{"exact_url", "https://한글.example/login", "https://xn--bj0bj06e.example/login", true},
		{"exact_url", "https://xn--bj0bj06e.example/login", "https://한글.example/login", true},
		{"exact_url", "HTTPS://A.Example/login", "https://a.example/login", true},
		{"exact_url", "https://a.example:443/login", "https://a.example/login", true},
		{"exact_url", "https://a.example/login", "https://a.example:443/login", true},
		{"exact_url", "https://a.example/Login", "https://a.example/login", false},
		{"exact_url", "https://a.example:8443/login", "https://a.example/login", false},
		{"exact_url", "https://a.example/#/login", "https://a.example/", false},
		{"exact_url", "https://kim:pw@a.example/login", "https://a.example/login", true},
		{"exact_url", "https://a.example/login", "https://kim:pw@a.example/login", true},
		{"exact_url", "https://a.example./login", "https://a.example/login", true},
		{"exact_url", "wss://a.example:443/socket", "wss://a.example/socket", true},
		{"exact_url", "ws://a.example:80/socket", "ws://a.example/socket", true},
		{"exact_url", "wss://a.example:80/socket", "wss://a.example/socket", false},
		{"exact_url", "https://[2001:DB8::1]:443/login", "https://[2001:db8::1]/login", true},
	} {
		g, _ := testGate(nil, rule(c.kind, c.pattern))
		if got := g.CheckRequest(t.Context(), 0, "GET", c.url).Blocked; got != c.stop {
			t.Errorf("%s %s and %s: stopped %v", c.kind, c.pattern, c.url, got)
		}
		if got := bash(g, "curl '"+c.url+"'").Blocked; got != c.stop {
			t.Errorf("%s %s and a command with %s: stopped %v", c.kind, c.pattern, c.url, got)
		}
	}
}

// TestInternationalNamesAreLookedUp: a program asks the name server for xn--…, and so must we.
func TestInternationalNamesAreLookedUp(t *testing.T) {
	hosts := map[string]string{"xn--bj0bj06e.corp.example": "10.0.5.9", "xn--bj0bj06e.ok.example": "10.0.6.9"}
	g, _ := testGate(hosts, rule("cidr", "10.0.5.0/24"))
	for host, stop := range map[string]bool{"한글.corp.example": true, "xn--bj0bj06e.corp.example": true, "한글.ok.example": false} {
		page, _ := json.Marshal(map[string]string{"url": "http://" + host + "/"})
		if got := g.CheckTool(t.Context(), 0, "WebFetch", page, "").Blocked; got != stop {
			t.Errorf("%s: stopped %v", host, got)
		}
		if got := bash(g, "curl http://"+host+"/").Blocked; got != stop {
			t.Errorf("a command with %s: stopped %v", host, got)
		}
	}
	g.ProtectOwn(func() []Endpoint { return []Endpoint{{"llm", "10.0.5.9", 11434}} })
	if !bash(g, "curl http://한글.corp.example:11434/").Blocked {
		t.Error("the model server under another name must stop")
	}
}

func TestHasURLRules(t *testing.T) {
	g, source := testGate(nil, rule("cidr", "10.0.5.0/24"), rule("fuzzy_domain", ".corp.example"))
	if g.HasURLRules(0) || g.HasURLRules(7) || (*Gate)(nil).HasURLRules(0) {
		t.Error("there is none")
	}
	off := rule("fuzzy_url", "/off")
	off.Enabled = false
	source.task = []db.AssetInterceptRule{off}
	if g.HasURLRules(7) {
		t.Error("it is switched off")
	}
	source.task = []db.AssetInterceptRule{rule("fuzzy_url", "/admin")}
	if g.HasURLRules(0) || !g.HasURLRules(7) {
		t.Error("the task has one")
	}
	if g, _ := testGate(nil, rule("exact_url", "https://a.example/login")); !g.HasURLRules(0) || !g.HasURLRules(7) {
		t.Error("everybody has one")
	}
	source.err = errors.New("no database")
	g.Invalidate()
	if !g.HasURLRules(0) {
		t.Error("where the rules cannot be read there may be one")
	}
}

func TestOrdinaryCommandsPass(t *testing.T) {
	g, _ := testGate(nil,
		builtin("fuzzy_domain", ".gov"), builtin("fuzzy_domain", ".edu"),
		rule("fuzzy_domain", ".corp.example"), rule("exact_domain", "prod-db"), rule("cidr", "10.0.5.0/24"),
		rule("exact_ip", "10.1.2.3"), rule("exact_url", "https://a.example/login"),
	)
	for _, command := range []string{
		`curl -s http://juice-shop:3000/rest/products/search?q=apple`,
		`curl -s https://a.example/login/reset`,
		`curl -s https://corp.example.org/`,
		`nmap -sV 10.0.6.0/24`,
		`nmap 10.0.4.1-10.0.4.254`,
		`ping -c1 10.0.50.1`,
		`pip install foo==10.0.5.1.2`,
		`ls -la && cat notes.txt`,
		// Reading or saving text that names a blocked asset reaches nobody.
		`grep -r "www.corp.example" recon/`,
		`echo "do not touch www.corp.example" >> notes.md`,
		`cat recon.txt | grep corp.example | sort -u > out.txt`,
		"cat > notes.md <<'EOF'\n제외: https://www.corp.example/ (범위 밖)\nEOF",
		// Test data is not a destination.
		`curl -s -d '{"email":"bob@mail.corp.example","password":"x"}' http://juice-shop:3000/rest/user/login`,
		// File names and paths that only look like hosts.
		`curl -o out/www.corp.example.html http://juice-shop:3000/`,
		`python3 parse.py results.edu.json`,
		`python3 -c "row.education_level = 1"`,
		`mysql --version; date +%H:%M:%S`,
		// CVE data stays readable under the built-in rule for government sites.
		`curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228"`,
	} {
		if v := bash(g, command); v.Blocked {
			t.Errorf("must run: %s\n  %s", command, v.Reason)
		}
	}
}

func TestReferenceSites(t *testing.T) {
	g, _ := testGate(nil, builtin("fuzzy_domain", ".gov"))
	ctx := context.Background()
	fetch := func(g *Gate, u string) bool {
		return g.CheckTool(ctx, 0, "WebFetch", []byte(`{"url":"`+u+`","prompt":"요약"}`), "").Blocked
	}
	if fetch(g, "https://nvd.nist.gov/vuln/detail/CVE-2021-44228") {
		t.Error("CVE records must stay readable")
	}
	if !fetch(g, "https://www.example.gov/") || !fetch(g, "https://nvd.nist.gov.example.gov/") {
		t.Error("only the listed sites are exempt")
	}
	if !bash(g, "nmap nvd.nist.gov").Blocked {
		t.Error("the exemption is for reading, not for scanning")
	}
	if !g.CheckRequest(ctx, 0, "POST", "https://nvd.nist.gov/vuln").Blocked {
		t.Error("the exemption is for reading, not for sending")
	}
	if own, _ := testGate(nil, rule("fuzzy_domain", "nist.gov")); !fetch(own, "https://nvd.nist.gov/") {
		t.Error("a rule the user wrote applies to reference sites too")
	}
}

func TestScriptsAndTargetLists(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("probe.py", "import requests\nrequests.get('https://www.corp.example/x')\n")
	write("clean.py", "import requests\n# corp.example.org\nprod_db = open('prod-db.json')\nrequests.get('http://juice-shop:3000')\n")
	write("sub/hosts.txt", "a.example\nwww.corp.example\n")
	write("names.txt", "juice-shop\nprod-db\n")
	write("run.sh", "#!/bin/sh\nping -c1 10.0.5.9\n")
	write("harvest.js", "const {chromium} = require('playwright');\nconst cfg = JSON.parse(fs.readFileSync(process.argv[2]));\n")
	write("parse.py", "import json, sys\nprint(len(json.load(open(sys.argv[1]))))\n")
	write("config.json", `{"base": "https://www.corp.example"}`)
	write("crawl.json", `["https://www.corp.example"`+strings.Repeat(`, "https://a.example/page"`, 4000)+`]`)
	write("blob.bin", "\x00\x01www.corp.example")
	g, _ := testGate(nil, rule("fuzzy_domain", ".corp.example"), rule("exact_domain", "prod-db"), rule("cidr", "10.0.5.0/24"))
	check := func(command string) Verdict {
		return g.CheckCommand(context.Background(), 0, command, dir)
	}
	for command, file := range map[string]string{
		`python3 probe.py`:                                  "probe.py",
		`timeout 60 python3 -u probe.py --fast`:             "probe.py",
		`cd sub && nmap -iL hosts.txt`:                      "hosts.txt",
		`cd ` + dir + `/sub; httpx -l hosts.txt`:            "hosts.txt",
		`nuclei -list=sub/hosts.txt`:                        "hosts.txt",
		`while read h; do curl "$h"; done < sub/hosts.txt`:  "hosts.txt",
		`for h in $(cat sub/hosts.txt); do curl "$h"; done`: "hosts.txt",
		`cat sub/hosts.txt | xargs -n1 curl`:                "hosts.txt",
		`nmap -iL names.txt`:                                "names.txt",
		`node harvest.js config.json 2>&1 | tail -20`:       "config.json",
		`./run.sh`:                     "run.sh",
		`sudo bash ` + dir + `/run.sh`: "run.sh",
	} {
		v := check(command)
		if !v.Blocked || !strings.Contains(v.Reason, file+msgInFile) {
			t.Errorf("%s: %+v", command, v)
		}
	}
	for _, command := range []string{
		`python3 parse.py config.json`, `node harvest.js crawl.json`,
		`python3 clean.py`, `cat sub/hosts.txt`, `wc -l sub/hosts.txt`, `python3 missing.py`, `./blob.bin`,
		`python3 -c 'print(1)' probe.py`, `bash ` + dir, `python3 - < /dev/null`,
	} {
		if v := check(command); v.Blocked {
			t.Errorf("must run: %s\n  %s", command, v.Reason)
		}
	}
}

func TestAddressRulesFollowNames(t *testing.T) {
	hosts := map[string]string{"intranet.example": "10.0.5.20", "ok.example": "192.0.2.1"}
	g, _ := testGate(hosts, rule("cidr", "10.0.5.0/24"))
	ctx := context.Background()
	v := bash(g, "curl https://intranet.example/")
	if !v.Blocked || !strings.Contains(v.Reason, "10.0.5.20") {
		t.Errorf("a name inside the blocked range must stop: %+v", v)
	}
	if !g.CheckRequest(ctx, 0, "CONNECT", "intranet.example:443").Blocked {
		t.Error("CONNECT to a name inside the blocked range must stop")
	}
	if bash(g, "curl https://ok.example/").Blocked || bash(g, "curl https://unknown.example/").Blocked {
		t.Error("other names must pass")
	}

	// Rules without addresses need no lookup, and an egress proxy resolves names itself.
	never := func(context.Context, string) ([]netip.Addr, []string, error) {
		t.Error("must not resolve")
		return nil, nil, nil
	}
	names, _ := testGate(nil, rule("exact_domain", "a.example"))
	names.look = never
	bash(names, "curl https://intranet.example/")
	proxied, _ := testGate(nil, rule("cidr", "10.0.5.0/24"))
	proxied.remoteDNS, proxied.look = func() bool { return true }, never
	bash(proxied, "curl https://intranet.example/")
}

func TestToolsThatReachNoTarget(t *testing.T) {
	g, _ := testGate(nil, rule("fuzzy_domain", ".corp.example"))
	ctx := context.Background()
	for tool, input := range map[string]string{
		"Write":              `{"file_path":"n.md","content":"https://www.corp.example"}`,
		"report_finding":     `{"title":"https://www.corp.example"}`,
		"web_search":         `{"query":"www.corp.example"}`,
		"mcp__assets__query": `{"domain":"www.corp.example"}`,
		"Bash":               `not json`,
	} {
		if v := g.CheckTool(ctx, 0, tool, []byte(input), ""); v.Blocked {
			t.Errorf("%s must pass: %s", tool, v.Reason)
		}
	}
	for tool, input := range map[string]string{
		"WebFetch":                        `{"url":"www.corp.example/a","prompt":"x"}`,
		"scoped_http_get":                 `{"url":"https://www.corp.example/","method":"GET"}`,
		"shell_open":                      `{"command":"ssh root@www.corp.example"}`,
		"shell_send":                      `{"text":"set RHOSTS www.corp.example\n"}`,
		"mcp__browser__browser_navigate":  `{"url":"www.corp.example"}`,
		"mcp__browser__browser_evaluate":  `{"function":"() => fetch('https://www.corp.example/')"}`,
		"mcp__browser__browser_run_steps": `{"steps":[{"url":"https://www.corp.example"}]}`,
		"mcp__shell__run":                 `{"command":"curl https://www.corp.example; echo done"}`,
	} {
		if !g.CheckTool(ctx, 0, tool, []byte(input), "").Blocked {
			t.Errorf("%s must stop: %s", tool, input)
		}
	}
}

func TestTaskRulesAndRuleChanges(t *testing.T) {
	g, source := testGate(nil, rule("exact_domain", "a.example"))
	source.task = []db.AssetInterceptRule{rule("exact_domain", "b.example")}
	ctx := context.Background()
	run := func(task int64, command string) bool { return g.CheckCommand(ctx, task, command, "").Blocked }

	if !run(7, "curl http://a.example") || !run(7, "curl http://b.example") {
		t.Error("a task is bound by the global rules and its own")
	}
	if run(8, "curl http://b.example") || run(0, "curl http://b.example") {
		t.Error("the rules of a task must not reach other tasks")
	}
	// Allow rules limit what is registered. Commands also reach package mirrors and
	// documentation, so they are not held to them.
	if run(7, "curl http://c.example") {
		t.Error("an allow rule must not stop a command")
	}

	reads := source.reads
	run(0, "curl http://c.example")
	if source.reads != reads {
		t.Error("global rules must be cached")
	}
	source.global = nil
	g.Invalidate()
	if run(0, "curl http://a.example") {
		t.Error("a deleted rule must stop applying at once")
	}
	source.global = []db.AssetInterceptRule{{Kind: "exact_domain", Pattern: "a.example"}}
	g.Invalidate()
	if run(0, "curl http://a.example") {
		t.Error("a disabled rule must not apply")
	}

	// Without the rules nothing can be judged, so whatever has a target waits.
	source.err = errors.New("db down")
	g.Invalidate()
	if !run(0, "curl http://c.example") || run(0, "ls -la") {
		t.Error("unreadable rules must stop calls with a target, and only those")
	}
	var none *Gate
	none.Invalidate()
	if none.CheckCommand(ctx, 0, "curl http://a.example", "").Blocked {
		t.Error("a nil gate blocks nothing")
	}
}

func TestScriptArguments(t *testing.T) {
	g, _ := testGate(nil, rule("exact_domain", "prod-db"), rule("fuzzy_domain", ".corp.example"))
	ctx := context.Background()
	if !g.CheckScript(ctx, 0, "print(1)", []string{"prod-db"}).Blocked || !g.CheckScript(ctx, 0, "get('https://x.corp.example')", nil).Blocked {
		t.Error("a script or its arguments naming a blocked target must stop")
	}
	if g.CheckScript(ctx, 0, "import os\nos.getcwd()", []string{"juice-shop", "3"}).Blocked {
		t.Error("an ordinary script must run")
	}
}

// A long command or a large list must not hold up the agent.
func TestLargeInputIsFast(t *testing.T) {
	hosts, lines := 60000, 20000
	if raceDetector { // 20배쯤 느려 시간을 잴 수 없다. CI 는 이 시험을 -race 없이 한 번 더 돌린다
		hosts, lines = hosts/10, lines/10
	}
	dir := t.TempDir()
	var list strings.Builder
	for i := range hosts {
		list.WriteString("host-" + strings.Repeat("a", i%7) + ".sub.example.org\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts.txt"), []byte(list.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	g, _ := testGate(nil, builtin("fuzzy_domain", ".gov"), rule("cidr", "10.0.5.0/24"))
	start := time.Now()
	g.CheckCommand(context.Background(), 0, "httpx -l hosts.txt", dir)
	g.CheckCommand(context.Background(), 0, "python3 - <<EOF\n"+strings.Repeat("x = a.b.c(1.2, '10.0.6.1')\n", lines)+"EOF", dir)

	// The check for ARTEX's own services takes scripts apart.
	own := ownGate()
	if err := os.WriteFile(filepath.Join(dir, "urls.json"), []byte("["+strings.Repeat(`{"url":"https://ok.example/a"},`, hosts/2)+"]"), 0o644); err != nil {
		t.Fatal(err)
	}
	own.CheckCommand(context.Background(), 0, "nuclei -l urls.json", dir)
	for _, part := range []string{
		"juice-shop:8787\n", "print(a, data=b\n", "a1 = a0; requests.post(T, data=a1)\n", "((((", `"`,
		"curl -d \"$a\" juice-shop:8787; a=$b\n", "bash <<A\n", "connect(host=x, (port=8787\n",
	} {
		text := strings.Repeat(part, 4*lines/len(part))
		own.CheckScript(context.Background(), 0, "http://juice-shop:8787\n"+text, nil)
		own.CheckCommand(context.Background(), 0, "nc juice-shop 8787\n"+text, dir)
	}
	if d := time.Since(start); d > 5*time.Second && !raceDetector {
		t.Errorf("took %s", d)
	} else {
		t.Logf("took %s", d)
	}
}

// TestRequestsToAliases: the app looks up itself where its own requests go, and those that
// pass the recording proxy. An alias leads there to what a rule about names keeps closed.
func TestRequestsToAliases(t *testing.T) {
	leads := map[string]string{
		"alias.example": "Shop.example", "own.example": "own.example", "nvd.nist.gov": "nvd.glb.nist.gov", "www.cisa.gov": "shop.example", "db.example": "records.gov",
	}
	asked := map[string]int{}
	remote := false
	source := &fakeRules{global: []db.AssetInterceptRule{rule("exact_domain", "shop.example"), builtin("fuzzy_domain", ".gov")}}
	g := New(source, func() bool { return remote })
	g.look = func(_ context.Context, host string) ([]netip.Addr, []string, error) {
		asked[host]++
		if name, ok := leads[host]; ok {
			return nil, []string{name}, nil
		}
		return nil, nil, errors.New("no such host")
	}
	ctx := context.Background()
	for address, want := range map[string]string{
		"http://alias.example/a": "shop.example", "https://db.example/": "records.gov", "https://www.cisa.gov/": "shop.example",
		"http://own.example/": "", "https://nvd.nist.gov/vuln": "", "http://gone.example/": "", "http://192.0.2.1/": "",
	} {
		page, _ := json.Marshal(map[string]string{"url": address})
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		for way, v := range map[string]Verdict{
			"GET":      g.CheckRequest(ctx, 0, "GET", address),
			"CONNECT":  g.CheckRequest(ctx, 0, "CONNECT", u.Host+":443"),
			"WebFetch": g.CheckTool(ctx, 0, "WebFetch", page, ""),
		} {
			if v.Blocked != (want != "") || !strings.Contains(v.Reason, want) || want != "" && !strings.Contains(v.Reason, u.Host) {
				t.Errorf("%s %s: %+v", way, address, v)
			}
		}
	}
	for host, times := range asked {
		if times != 1 {
			t.Errorf("%s was looked up %d times within a minute", host, times)
		}
	}
	// What a command looks up goes through the name server of package netguard.
	if v := bash(g, "curl http://new.example/"); v.Blocked || asked["new.example"] != 0 {
		t.Errorf("a command: %+v, %v", v, asked)
	}
	// An egress proxy looks names up on its own, and its answers may differ.
	remote = true
	if v := g.CheckRequest(ctx, 0, "GET", "http://alias.example/"); v.Blocked {
		t.Errorf("behind an egress proxy: %+v", v)
	}
}
