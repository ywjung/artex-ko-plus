package targetgate

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// ownGate is the local Docker stack: the test target listens on another port of the
// host the model server runs on.
func ownGate(rules ...db.AssetInterceptRule) *Gate {
	g, _ := testGate(map[string]string{
		"host.docker.internal": "192.168.65.254",
		"postgres":             "10.210.1.2",
		"db-alias":             "10.210.1.2",
		"juice-shop":           "10.210.1.9",
	}, rules...)
	g.ProtectOwn(func() []Endpoint {
		return []Endpoint{
			{"ARTEX 앱", "localhost", 8787},
			{"ARTEX 앱", "host.docker.internal", 8787},
			{"ARTEX가 쓰는 LLM 서버", "host.docker.internal", 11434},
			{"ARTEX가 쓰는 데이터베이스", "postgres", 5432},
		}
	})
	return g
}

func TestOwnServicesAreKeptOffLimits(t *testing.T) {
	for _, command := range []string{
		`curl -s http://127.0.0.1:8787/api/tasks`,
		`curl -s http://localhost:8787/api/tasks`,
		`curl -s localhost:8787/api/tasks`,
		`curl -s http://0.0.0.0:8787/`,
		`curl -s http://127.1:8787/`,
		`curl -s http://2130706433:8787/`,
		`curl -s "http://[::1]:8787/"`,
		`curl -s http://127.9.9.9:8787/`,
		`curl -s http://host.docker.internal:8787/`,
		`curl http://host.docker.internal:11434/api/tags`,
		`curl http://HOST.docker.internal.:11434/api/tags`,
		`curl http://192.168.65.254:11434/api/tags`,
		`curl -X POST http://host.docker.internal:11434/api/generate -d '{"model":"x"}'`,
		`B=http://host.docker.internal:11434; curl -s "$B/api/tags"`,
		`bash -c 'curl http://host.docker.internal:11434/api/tags'`,
		`nc -zv postgres 5432`,
		`echo > /dev/tcp/postgres/5432`,
		`psql postgres://artex@postgres/artex`,
		`psql "postgresql://artex:pw@postgres:5432/artex"`,
		`psql -h postgres -U artex`,
		`psql -h db-alias -p 5432 -U artex`,
		`python3 -c 'import psycopg2; psycopg2.connect(host="postgres", dbname="artex")'`,
		`python3 -c 'import socket; socket.create_connection(("postgres", 5432))'`,
	} {
		v := bash(ownGate(), command)
		if !v.Blocked {
			t.Errorf("must stop: %s", command)
			continue
		}
		// The approval history files a denial under rules by this prefix.
		if !strings.HasPrefix(v.Reason, db.AssetInterceptReasonPrefix) || !strings.Contains(v.Reason, msgTarget) || !strings.HasPrefix(v.RuleName, ruleOwnService) {
			t.Errorf("reason does not say what is protected: %+v", v)
		}
		if strings.Contains(v.Reason, "pw@") {
			t.Errorf("reason carries a credential: %s", v.Reason)
		}
	}
}

func TestOtherPortsAndTestDataAreNotOwnServices(t *testing.T) {
	for _, command := range []string{
		`curl -s http://host.docker.internal:3000/rest/products`,
		`curl -s http://127.0.0.1:3000/`,
		`nmap -sV host.docker.internal`,
		`nc -zv juice-shop 5432`,
		`psql -h juice-shop -U postgres`,
		`hydra -l postgres -P pass.txt ssh://juice-shop`,
		`curl http://juice-shop:8787/`,
		// SSRF payloads name these addresses on purpose; the target is Juice Shop.
		`curl -X POST http://host.docker.internal:3000/profile/image/url -d 'imageUrl=http://127.0.0.1:8787/api/health'`,
		`curl http://juice-shop:3000/x --data-raw '{"u":"http://host.docker.internal:11434/api/tags"}'`,
		`curl http://juice-shop:3000/x --json='{"u":"http://localhost:8787"}' -H'Host: localhost:8787'`,
		`curl "http://juice-shop:3000/redirect?to=http://localhost:8787/"`,
		// Text tools reach nobody.
		`grep -r "localhost:8787" notes/`,
		"cat > notes.md <<'EOF'\nhttp://localhost:8787\nEOF",
	} {
		if v := bash(ownGate(), command); v.Blocked {
			t.Errorf("must run: %s\n  %s", command, v.Reason)
		}
	}
}

func TestOwnServicesInEveryKindOfCall(t *testing.T) {
	ctx := context.Background()
	g := ownGate()
	call := func(tool string, input any) bool {
		raw, _ := json.Marshal(input)
		return g.CheckTool(ctx, 0, tool, raw, "").Blocked
	}
	if !call("WebFetch", map[string]string{"url": "http://localhost:8787/"}) || call("WebFetch", map[string]string{"url": "http://localhost:3000/"}) {
		t.Error("WebFetch")
	}
	if !call("mcp__playwright__browser_navigate", map[string]string{"url": "http://host.docker.internal:11434"}) {
		t.Error("the browser must not open the model server")
	}
	if !call("mcp__playwright__browser_evaluate", map[string]string{"function": "() => fetch('http://localhost:8787/api/tasks')"}) {
		t.Error("nor fetch the API from a page")
	}
	if call("mcp__playwright__browser_type", map[string]string{"element": "URL", "text": "http://localhost:8787/"}) {
		t.Error("typing an SSRF payload into a form is a test")
	}
	if !g.CheckRequest(ctx, 0, "CONNECT", "host.docker.internal:11434").Blocked || g.CheckRequest(ctx, 0, "CONNECT", "host.docker.internal:3000").Blocked {
		t.Error("CONNECT is judged by host and port")
	}
	if !g.CheckRequest(ctx, 0, "GET", "http://127.0.0.1:8787/api/tasks").Blocked {
		t.Error("the recording proxy")
	}
	if !g.CheckScript(ctx, 0, "import urllib.request as u; u.urlopen('http://localhost:8787')", nil).Blocked {
		t.Error("the source of a custom script")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe.py"), []byte("import requests\nrequests.get('http://localhost:8787/api/tasks')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !g.CheckCommand(ctx, 0, "python3 probe.py", dir).Blocked {
		t.Error("a script the command runs")
	}

	if name, own := g.OwnService(ctx, "http://host.docker.internal:11434"); !own || name != "ARTEX가 쓰는 LLM 서버" {
		t.Errorf("OwnService=%q,%v", name, own)
	}
	if _, own := g.OwnService(ctx, "http://host.docker.internal:3000"); own {
		t.Error("another port of the same host is a target like any other")
	}
	var none *Gate
	if _, own := none.OwnService(ctx, "http://localhost:8787"); own {
		t.Error("a nil gate protects nothing")
	}
}

// With an egress proxy the names of targets are not looked up here, but the services
// of ARTEX itself are still recognized by name and by address.
func TestOwnServicesBehindAnEgressProxy(t *testing.T) {
	g := ownGate()
	g.remoteDNS = func() bool { return true }
	for command, stop := range map[string]bool{
		`curl http://localhost:8787/`:             true,
		`curl http://host.docker.internal:11434/`: true,
		`curl http://192.168.65.254:11434/`:       true,
		`curl http://target.example:11434/`:       false,
	} {
		if got := bash(g, command).Blocked; got != stop {
			t.Errorf("%s: blocked=%v", command, got)
		}
	}
	if _, asked := g.names["target.example"]; asked {
		t.Error("a target name leaked to the local resolver")
	}
}
