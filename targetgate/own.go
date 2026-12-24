package targetgate

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Endpoint is a service ARTEX itself runs on: its own API, the model server, its
// database. An agent shares the machine or the network with them, so nothing but
// this check keeps a stray scan from testing them. The port is part of the identity:
// a test target may well listen on another port of the same host.
type Endpoint struct {
	Name string // shown to the user and the agent
	Host string // a name or an address; "localhost" is this machine
	Port int
}

const (
	msgOwnService  = db.AssetInterceptReasonPrefix + "(기본 보호)에 걸렸습니다 [ARTEX가 쓰는 "
	ruleOwnService = "기본 보호: "
)

// ProtectOwn sets where the services of ARTEX itself are found. list is read again
// every few seconds, so a changed LLM setting takes effect without a restart.
func (g *Gate) ProtectOwn(list func() []Endpoint) {
	g.mu.Lock()
	g.ownList, g.ownAt = list, time.Time{}
	g.mu.Unlock()
}

func (g *Gate) ownEndpoints() []Endpoint {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ownList != nil && (g.ownAt.IsZero() || time.Since(g.ownAt) > rulesTTL) {
		g.own, g.ownAt = g.ownList(), time.Now()
	}
	return g.own
}

// OwnService reports which of ARTEX's own services a URL leads to.
func (g *Gate) OwnService(ctx context.Context, rawURL string) (string, bool) {
	if g == nil {
		return "", false
	}
	if t, ok := parseURL(rawURL); ok {
		name, _, hit := g.ownService(ctx, []target{t})
		return name, hit
	}
	return "", false
}

func (g *Gate) checkOwn(ctx context.Context, targets []target) Verdict {
	name, text, hit := g.ownService(ctx, targets)
	if !hit {
		return Verdict{}
	}
	return Verdict{Blocked: true, Reason: msgOwnService + name + "]" + msgTarget + text, RuleName: ruleOwnService + name}
}

func (g *Gate) ownService(ctx context.Context, targets []target) (name, text string, hit bool) {
	own := g.ownEndpoints()
	ctx, cancel := context.WithTimeout(ctx, lookupBudget)
	defer cancel()
	for _, t := range targets {
		for _, e := range own {
			if t.port == e.Port && g.sameHost(ctx, t, e.Host) {
				return e.Name, t.text, true
			}
		}
	}
	return "", "", false
}

// sameHost compares a destination with the host of an endpoint, by name and by the
// addresses behind both. It only runs once the ports agree, so lookups are rare.
func (g *Gate) sameHost(ctx context.Context, t target, host string) bool {
	host = normalName(host)
	if t.host != "" && t.host == host {
		return true
	}
	theirs := g.hostAddresses(ctx, host)
	var addrs []netip.Addr
	if a, ok := t.span.single(); ok {
		addrs = []netip.Addr{a}
	} else if t.host != "" && (!g.remoteDNS() || localName(t.host)) {
		addrs = g.hostAddresses(ctx, t.host)
	}
	for _, a := range addrs {
		for _, b := range theirs {
			if a == b || thisMachine(a) && thisMachine(b) {
				return true
			}
		}
	}
	return false
}

func (g *Gate) hostAddresses(ctx context.Context, host string) []netip.Addr {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}
	}
	if localName(host) {
		return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}
	}
	var out []netip.Addr
	for _, a := range g.addresses(ctx, host) {
		out = append(out, a.Unmap())
	}
	return out
}

func localName(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// thisMachine reports whether a leads back here: loopback, the unspecified address
// clients turn into loopback, or an address of an interface.
func thisMachine(a netip.Addr) bool {
	if a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, own := range addrs {
		if p, err := netip.ParsePrefix(own.String()); err == nil && p.Addr().Unmap() == a {
			return true
		}
	}
	return false
}

var (
	// host:port, host port (nc, telnet), "host", port (a socket call) and
	// /dev/tcp/host/port.
	reHostPort = regexp.MustCompile(`([\p{L}\p{N}_.\-]+|\[[0-9A-Fa-f:.]+\])(?::|/|["']?\s*,\s*|\s+)(\d{2,5})(?:\D|$)`)
	// The options clients take the two apart in: -h host -p port, host=… port=….
	reHostArg = regexp.MustCompile(`(?i)(?:^|[\s"'({,;])(?:-h\s*|--host[=\s]\s*|host["']?\s*[=:]\s*)["']?([\p{L}\p{N}_.\-]+)`)
	rePortArg = regexp.MustCompile(`(?i)(?:^|[\s"'({,;])(?:-p\s*|--port[=\s]\s*|port["']?\s*[=:]\s*)["']?(\d{2,5})(?:\D|$)`)
	rePGTool  = regexp.MustCompile(`(?i)\b(psql|pg_dump|pg_dumpall|pg_restore|pg_isready|psycopg2?|asyncpg|postgres(?:ql)?://)`)
)

const pgPort = 5432

// ownTargets finds the destinations written with a port in a command or a script.
// Unlike textTargets it needs the port, and reads one-word names wherever they stand:
// "localhost" and a container name are how these services are called.
func (g *Gate) ownTargets(text string) []target {
	ports := map[int]bool{}
	for _, e := range g.ownEndpoints() {
		ports[e.Port] = true
	}
	if len(ports) == 0 {
		return nil
	}
	var out []target
	seen := map[string]bool{}
	add := func(host string, port int) {
		text := host + ":" + strconv.Itoa(port)
		if !ports[port] || seen[text] {
			return
		}
		seen[text] = true
		if t, ok := hostTarget(host); ok {
			t.port, t.text = port, clip(text)
			out = append(out, t)
		}
	}
	for _, raw := range reURL.FindAllString(text, -1) {
		if t, ok := parseURL(raw); ok && ports[t.port] {
			out = append(out, t)
		}
	}
	text = reURL.ReplaceAllString(text, " ") // an address in a query string is test data too
	for _, m := range reHostPort.FindAllStringSubmatch(text, -1) {
		port, _ := strconv.Atoi(m[2])
		add(m[1], port)
	}
	hosts := reHostArg.FindAllStringSubmatch(text, -1)
	if len(hosts) == 0 {
		return out
	}
	given := rePortArg.FindAllStringSubmatch(text, -1)
	for _, h := range hosts {
		if len(given) == 0 && rePGTool.MatchString(text) {
			add(h[1], pgPort)
		}
		for _, p := range given {
			port, _ := strconv.Atoi(p[1])
			add(h[1], port)
		}
	}
	return out
}

// payloadFlags are the curl options whose value is sent to the target. An address in
// there is test data (an SSRF payload names localhost), not where the command goes.
var payloadFlags = set(`-d --data --data-raw --data-binary --data-ascii --data-urlencode --json -F --form
	--form-string -H --header -b --cookie -A --user-agent -e --referer`)

// withoutPayloads rewrites a command line without the request data it sends.
func withoutPayloads(command string) string {
	var b strings.Builder
	for _, words := range shellCommands(command) {
		program, _ := programOf(words)
		for i := 0; i < len(words); i++ {
			w := words[i]
			if program == "curl" && strings.HasPrefix(w, "-") {
				flag, _, joined := strings.Cut(w, "=")
				short := len(w) > 2 && w[1] != '-' && payloadFlags[w[:2]] // -d'{"a":1}'
				if payloadFlags[w] {
					i++
					continue
				}
				if short || joined && payloadFlags[flag] {
					continue
				}
			}
			b.WriteString(w)
			b.WriteByte(' ')
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// withoutTyped drops what a browser tool types into a page, for the same reason.
func withoutTyped(value any) any {
	switch v := value.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = withoutTyped(item)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, item := range v {
			if k != "text" && k != "value" {
				out[k] = withoutTyped(item)
			}
		}
		return out
	}
	return value
}
