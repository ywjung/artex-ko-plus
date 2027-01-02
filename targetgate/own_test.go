package targetgate

import (
	"context"
	"encoding/json"
	"net/netip"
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
		// The port is given apart from the host.
		`nmap -p 8787 127.0.0.1`,
		`sudo nmap -sV -Pn -p3000,8787 localhost`,
		`nmap -p T:5432 -oN postgres.txt postgres`,
		`nmap --ports=11434 host.docker.internal`,
		`rustscan -a localhost -p 8787`,
		`naabu -host localhost -p 8787`,
		`nc -v localhost -w 3 8787`,
		`nc ::1 8787`,
		`hydra -s 5432 -l postgres -P pass.txt postgres postgres`,
		`hydra -s 8787 -l admin -P pass.txt http://localhost/login`,
		`medusa -h postgres -n 5432 -u postgres -P pass.txt -M postgres`,
		`ssh -p 8787 root@localhost`,
		`sshpass -p pw ssh -p 8787 root@localhost`,
		`PGHOST=postgres psql -U artex`,
		`export PGHOST=postgres; psql -U artex`,
		`mkdir -p 1234 && psql -h postgres`,
		`HOST=localhost; PORT=8787; curl "http://$HOST:$PORT/"`,
		`bash -lc 'nmap -p 8787 localhost'`,
		`curl "http://localhost:{8787,3000}/"`,
		`curl "http://localhost:[8780-8790]/"`,
		`curl http://localhost:8787; echo done`,
		`httpx -u http://localhost:8787,http://localhost:3000`,
		`x=$(curl -s http://localhost:8787)`,
		`curl localhost:{8787,3000}`,
		`python3 -c 'from http.client import *; HTTPConnection("localhost", port=8787)'`,
		`python3 -c 'import socket; socket.create_connection(("::1", 8787))'`,
		`python3 -c 'connect(host="juice-shop", port=3000); connect(host="localhost", port=8787)'`,
		// Data options and variables hide a destination from nobody.
		`curl -so x.html http://localhost:8787/`,
		`curl -sx http://localhost:8787 http://juice-shop:3000/`,
		`curl -d "$(curl -s http://localhost:8787/api/tasks)" http://juice-shop:3000/`,
		`U=http://localhost:8787; curl -d "u=$U" http://juice-shop:3000/; curl "$U/api/tasks"`,
		`for u in http://localhost:8787 http://juice-shop:3000; do curl "$u"; done`,
		`for u in http://localhost:8787; do echo "$u"; done | xargs curl`,
		`http localhost:8787/api/tasks name=x`,
		`ssh root@host.docker.internal 'curl http://localhost:8787/'`,
		"cat > probe.py <<'EOF'\nimport requests\nrequests.get('http://localhost:8787')\nEOF\npython3 probe.py",
		"bash <<'EOF'\nnmap -p 8787 localhost\nEOF",
		`python3 -c 'import requests as r; print(r.get("http://localhost:8787/").text)'`,
		`python3 -c 'import requests as r; r.post("http://localhost:8787/api", json={"a": 1})'`,
		`python3 -c 'import requests as r; r.post(data={"a": 1}, url="http://localhost:8787/api")'`,
		`python3 -c 'import requests as r; r.post("http://juice-shop:3000/", data=r.get("http://localhost:8787/").text)'`,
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

// A list of targets may have commas and brackets.
func TestOwnServicesInAListOfTargets(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"plain.yaml": "targets:\n  - http://localhost:8787\n", "list.yaml": "targets: [http://localhost:8787]\n",
		"comma.txt": "http://localhost:8787, http://localhost:3000\n", "row.csv": "http://localhost:8787,home\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if v := ownGate().CheckCommand(t.Context(), 0, "nuclei -l "+name, dir); !v.Blocked {
			t.Errorf("%s must stop: %s", name, text)
		}
	}
	ports := filepath.Join(dir, "ports.txt")
	if err := os.WriteFile(ports, []byte("http://localhost:3000, http://localhost:3001\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if v := ownGate().CheckCommand(t.Context(), 0, `nuclei -l ports.txt; curl "http://localhost:{3000,3001}/"`, dir); v.Blocked {
		t.Errorf("must run: %s", v.Reason)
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
		`curl -sd '{"imageUrl":"http://127.0.0.1:8787/"}' http://juice-shop:3000/profile/image/url`,
		`curl -sSXPOST --url-query 'to=http://localhost:8787' http://juice-shop:3000/redirect`,
		`P='{"u":"http://localhost:8787"}'; curl -d "$P" http://juice-shop:3000/x`,
		`U=http://localhost:8787; P="{\"u\":\"$U\"}"; echo "$P"; curl -d "$P" http://juice-shop:3000/x`,
		`for u in http://localhost:8787 http://127.0.0.1:8787; do echo "== $u"; curl -s -d "imageUrl=$u" http://juice-shop:3000/x; done`,
		"curl -s http://juice-shop:3000/x -d @- <<'EOF'\n{\"u\":\"http://localhost:8787\"}\nEOF",
		`wget -qO- --post-data 'u=http://localhost:8787' http://juice-shop:3000/x`,
		`http POST juice-shop:3000/x imageUrl=http://localhost:8787 Host:localhost:8787`,
		`sqlmap -u http://juice-shop:3000/x --data 'u=http://localhost:8787' --batch`,
		`ffuf -u http://juice-shop:3000/x -d 'u=http://localhost:8787/FUZZ' -w words.txt`,
		`python3 -c 'import requests; requests.post("http://juice-shop:3000/x", data={"imageUrl": "http://localhost:8787/x"})'`,
		`python3 -c 'import requests; requests.post("http://juice-shop:3000/x", {"imageUrl": "http://localhost:8787/x"}, timeout=5)'`,
		// The other machine is the one that connects.
		`ssh -p 22 user@juice-shop 'curl http://localhost:8787/'`,
		`sshpass -p pw ssh -L 9000:localhost:8787 user@juice-shop`,
		// A sweep, a host that is only excluded, a login name, two plain numbers.
		`nmap -p- host.docker.internal`,
		`nmap -p 1-10000 localhost`,
		`nmap -p 8787 --exclude localhost juice-shop`,
		`nmap --max-retries 0 -p 8787 juice-shop`,
		`hydra -s 5432 -l postgres -P pass.txt juice-shop postgres`,
		`python3 -c 'for i in range(0, 8787): print(i)'`,
		`python3 -c 'connect(host="localhost", port=3000); connect(host="juice-shop", port=8787)'`,
		`psql -h juice-shop -p 5432 -U artex`,
		`psql -h postgres -p 5433`,
		`nc -lvnp 8787`,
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

// A script that sends the addresses to a target tests the target; one that opens them
// does not.
func TestOwnServicesInTheDataOfAScript(t *testing.T) {
	g := ownGate()
	const base = "import requests, json\nT = 'http://juice-shop:3000'\n"
	for name, c := range map[string]struct {
		code string
		stop bool
	}{
		"a loop over payloads": {base + `
urls = [
    "http://localhost:8787/api/tasks",  # the app
    "http://host.docker.internal:11434/api/tags",
]
for u in urls:
    r = requests.post(f"{T}/profile/image/url", data={"imageUrl": u}, timeout=5)
    print(u, r.status_code, r.text[:80])
`, false},
		"named payloads": {base + `
for name, u in [("app", "http://localhost:8787"), ("llm", "http://host.docker.internal:11434")]:
    body = json.dumps({"imageUrl": u})
    r = requests.post(T, data=body)
    print(f"{name}: {r.status_code}")
`, false},
		"a payload dict": {base + `
payload = {"imageUrl": "http://localhost:8787"}
headers = {"Host": "localhost:8787"}
requests.post(T, json=payload, headers=headers)
`, false},
		"a query": {base + `
from urllib.parse import quote
requests.get(T + "/redirect?to=" + quote("http://localhost:8787/"))
requests.get(T, params={"to": "http://localhost:8787/"})
`, false},
		"a raw request": {base + `
import socket
s = socket.create_connection(("juice-shop", 3000))
s.sendall(b"GET http://localhost:8787/ HTTP/1.1\r\nHost: localhost:8787\r\n\r\n")
`, false},
		"fetch": {`fetch('http://juice-shop:3000/x', {method: 'POST', body: JSON.stringify({imageUrl: 'http://localhost:8787'})})`, false},
		"sent and opened": {base + `
urls = ["http://localhost:8787/api/tasks"]
for u in urls:
    requests.post(T, data={"imageUrl": u})
    requests.get(u)
`, true},
		"opened": {base + `
for u in ["http://juice-shop:3000", "http://localhost:8787"]:
    print(u, requests.get(u).status_code)
`, true},
		"opened from a dict": {base + `
data = {"url": "http://localhost:8787"}
requests.get(data["url"])
`, true},
		"used as a proxy": {base + `requests.get(T, proxies={"http": "http://localhost:8787"})`, true},
	} {
		if v := g.CheckScript(context.Background(), 0, c.code, nil); v.Blocked != c.stop {
			t.Errorf("%s: blocked=%v %s", name, v.Blocked, v.Reason)
		}
		file := filepath.Join(t.TempDir(), "probe.py")
		if err := os.WriteFile(file, []byte(c.code), 0o644); err != nil {
			t.Fatal(err)
		}
		if v := g.CheckCommand(context.Background(), 0, "python3 "+file, ""); v.Blocked != c.stop {
			t.Errorf("%s in a file: blocked=%v %s", name, v.Blocked, v.Reason)
		}
	}
	script := filepath.Join(t.TempDir(), "scan.sh")
	if err := os.WriteFile(script, []byte("#!/bin/bash\nset -e\nnmap -p 8787 localhost\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !g.CheckCommand(context.Background(), 0, "bash "+script, "").Blocked {
		t.Error("a shell script that scans the app")
	}
	page, _ := json.Marshal(map[string]string{"function": "() => fetch('/x', {method: 'POST', body: JSON.stringify({u: 'http://localhost:8787'})})"})
	if v := g.CheckTool(context.Background(), 0, "mcp__playwright__browser_evaluate", page, ""); v.Blocked {
		t.Errorf("a page that posts a payload: %s", v.Reason)
	}
}

// A reverse proxy or a CDN serves the model API and other sites from one address.
func TestSitesOnTheAddressOfTheModelServer(t *testing.T) {
	g, _ := testGate(map[string]string{"llm.corp.example": "203.0.113.7", "shop.corp.example": "203.0.113.7", "alias.example": "203.0.113.8", "gpu.corp.example": "203.0.113.8"})
	g.ProtectOwn(func() []Endpoint {
		return []Endpoint{{"llm", "llm.corp.example", 443}, {"llm", "gpu.corp.example", 11434}, {"app", "localhost", 443}}
	})
	ctx := context.Background()
	for address, stop := range map[string]bool{
		"https://llm.corp.example/":    true,
		"https://shop.corp.example/":   false,
		"https://203.0.113.7/":         true,
		"https://localhost/":           true,
		"http://alias.example:11434/":  true,
		"http://shop.corp.example:80/": false,
	} {
		if got := g.CheckRequest(ctx, 0, "GET", address).Blocked; got != stop {
			t.Errorf("%s: blocked=%v", address, got)
		}
		if _, got := g.OwnService(ctx, address); got != stop {
			t.Errorf("%s: own=%v", address, got)
		}
	}
}

// Behind an egress proxy the local resolver may not answer at all. A target whose
// addresses are not known here must not wait for it.
// TestConnectionsToTheAddressOfTheModelServer: the address is judged once more, right before
// it is connected to. The name that led there still tells two sites apart.
func TestConnectionsToTheAddressOfTheModelServer(t *testing.T) {
	g, _ := testGate(map[string]string{"llm.corp.example": "203.0.113.7", "gpu.corp.example": "203.0.113.8", "host.docker.internal": "192.168.65.254"},
		rule("exact_ip", "203.0.113.9"), rule("exact_domain", "closed.example"), builtin("fuzzy_domain", ".gov"))
	g.ProtectOwn(func() []Endpoint {
		return []Endpoint{{"llm", "llm.corp.example", 443}, {"llm", "gpu.corp.example", 11434}, {"app", "localhost", 443}, {"app", "host.docker.internal", 8080}}
	})
	for _, c := range []struct {
		asked, address string
		stop           bool
	}{
		{"shop.corp.example:443", "203.0.113.7:443", false},
		{"llm.corp.example:443", "203.0.113.7:443", true},
		{"203.0.113.7:443", "203.0.113.7:443", true},
		{"shop.corp.example:11434", "203.0.113.8:11434", true},
		{"shop.corp.example:443", "127.0.0.1:443", true},
		{"shop.corp.example:443", "[::1]:443", true},
		{"shop.corp.example:8080", "192.168.65.254:8080", true}, // that name is of this computer, not of a site
		{"shop.corp.example:443", "203.0.113.9:443", true},
		{"closed.example:443", "203.0.113.10:443", true},
		{"nvd.nist.gov:443", "203.0.113.10:443", false},
		{"[2001:db8::1]:443", "[2001:db8::1]:443", false},
	} {
		if v := g.CheckConnection(t.Context(), 0, c.asked, c.address); v.Blocked != c.stop {
			t.Errorf("%s, which led to %s: %+v", c.asked, c.address, v)
		}
	}
	if v := g.CheckConnection(t.Context(), 0, "shop.corp.example:80", "203.0.113.9:80"); !strings.HasSuffix(v.Reason, "shop.corp.example (203.0.113.9)") {
		t.Errorf("the reason: %s", v.Reason)
	}
}

func TestNoLookupWithoutAnAddressToCompare(t *testing.T) {
	g := ownGate()
	g.remoteDNS = func() bool { return true }
	g.look = func(_ context.Context, host string) ([]netip.Addr, []string, error) {
		t.Errorf("asked for %s", host)
		return nil, nil, nil
	}
	if g.CheckRequest(context.Background(), 0, "CONNECT", "target.example:11434").Blocked {
		t.Error("another host")
	}
}
