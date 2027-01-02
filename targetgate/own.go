package targetgate

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"slices"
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
	msgOwnService  = db.AssetInterceptReasonPrefix + "(기본 보호)에 걸렸습니다 ["
	ruleOwnService = "기본 보호: "
)

// ProtectOwn sets where the services of ARTEX itself are found. list is read again
// every few seconds, so a changed LLM setting takes effect without a restart.
func (g *Gate) ProtectOwn(list func() []Endpoint) {
	g.mu.Lock()
	g.ownList, g.ownAt = list, time.Time{}
	changed := g.changed
	g.mu.Unlock()
	if changed != nil {
		changed()
	}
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
	var local map[netip.Addr]bool
	for _, t := range targets {
		for _, e := range own {
			if t.port != e.Port {
				continue
			}
			if local == nil {
				local = localAddresses()
			}
			if g.sameHost(ctx, t, e, local) {
				return e.Name, t.text, true
			}
		}
	}
	return "", "", false
}

// sharedPorts are where a reverse proxy or a CDN serves many sites from one address
// and tells them apart by name.
var sharedPorts = map[int]bool{80: true, 443: true, 8080: true, 8443: true}

// sameHost compares a destination with the host of an endpoint, by name and by the
// addresses behind both. It only runs once the ports agree, so lookups are rare.
func (g *Gate) sameHost(ctx context.Context, t target, e Endpoint, local map[netip.Addr]bool) bool {
	host := normalName(e.Host)
	if t.host != "" && t.host == host {
		return true
	}
	if sharedPorts[e.Port] && siteName(t.host) && siteName(host) {
		return false // two sites, wherever they are served from
	}
	var addrs []netip.Addr
	if a, ok := t.span.single(); ok {
		addrs = []netip.Addr{a}
	} else if t.host != "" && (!g.remoteDNS() || localName(t.host)) {
		addrs = g.hostAddresses(ctx, t.host)
	}
	if len(addrs) == 0 {
		return false // nothing to compare, so do not wait for the other lookup
	}
	theirs := g.hostAddresses(ctx, host)
	for _, a := range addrs {
		for _, b := range theirs {
			if a == b || thisMachine(a, local) && thisMachine(b, local) {
				return true
			}
		}
	}
	return false
}

// siteName reports whether host is a name other than one for this machine. Docker has one
// for the computer that it runs on.
func siteName(host string) bool {
	if host == "" || localName(host) || host == "host.docker.internal" {
		return false
	}
	_, err := netip.ParseAddr(host)
	return err != nil
}

func (g *Gate) hostAddresses(ctx context.Context, host string) []netip.Addr {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}
	}
	if localName(host) {
		return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}
	}
	var out []netip.Addr
	for _, a := range g.lookup(ctx, host, false).addrs {
		out = append(out, a.Unmap())
	}
	return out
}

func localName(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// thisMachine reports whether a leads back here: loopback, the unspecified address
// clients turn into loopback, or an address of an interface (see localAddresses).
func thisMachine(a netip.Addr, local map[netip.Addr]bool) bool {
	return a.IsLoopback() || a.IsUnspecified() || local[a]
}

func localAddresses() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out[p.Addr().Unmap()] = true
		}
	}
	return out
}

const (
	hostWord = `[\p{L}\p{N}_.\-]+`
	hostIPv6 = `[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*`
)

var (
	// host:port, host port (nc, telnet), "host", port (a socket call) and
	// /dev/tcp/host/port.
	reHostPort = regexp.MustCompile(`(` + hostWord + `|\[[0-9A-Fa-f:.]+\])(:|/|["']?\s*,\s*(?:port\s*=\s*)?|\s+)(\d{2,5})(?:\D|$)`)
	reIPv6Port = regexp.MustCompile(`["'](` + hostIPv6 + `)["']\s*,\s*(?:port\s*=\s*)?(\d{2,5})(?:\D|$)`)
	// The port lists curl and the shell expand: localhost:{8787,3000}, localhost:[8780-8790].
	reHostPorts = regexp.MustCompile(`(` + hostWord + `|\[[0-9A-Fa-f:.]+\]):[{\[]([\d,.\-]+)[}\]]`)
	// The options clients take the two apart in: -h host -p port, host=… port=….
	reHostArg = regexp.MustCompile(`(?i)(?:^|[\s"'({,;])(?:-h\s*|--?host[=\s]\s*|(?:pg)?host["']?\s*[=:]\s*)["']?(` + hostIPv6 + `|` + hostWord + `)`)
	rePortArg = regexp.MustCompile(`(?i)(?:^|[\s"'({,;])(?:-p\s*|--?port[=\s]\s*|(?:pg)?port["']?\s*[=:]\s*)["']?(\d{2,5})(?:\D|$)`)
	rePGTool  = regexp.MustCompile(`(?i)\b(psql|pg_dump|pg_dumpall|pg_restore|pg_isready|psycopg2?|asyncpg|postgres(?:ql)?://)`)
	reDigits  = regexp.MustCompile(`^\d+$`)
)

const pgPort = 5432

// ownFound collects the destinations written with a port ARTEX itself uses.
type ownFound struct {
	ports map[int]bool
	seen  map[string]bool
	out   []target
}

func (g *Gate) newOwnFound() *ownFound {
	f := &ownFound{ports: map[int]bool{}, seen: map[string]bool{}}
	for _, e := range g.ownEndpoints() {
		f.ports[e.Port] = true
	}
	return f
}

func (f *ownFound) add(host string, port int) {
	host = strings.Trim(host, "[]")
	text := net.JoinHostPort(host, strconv.Itoa(port))
	if !f.ports[port] || f.seen[text] {
		return
	}
	f.seen[text] = true
	if t, ok := hostTarget(host); ok {
		t.port, t.text = port, clip(text)
		f.out = append(f.out, t)
	}
}

// text reads the destinations that a stretch of text spells out. Unlike textTargets
// it needs the port, and takes one-word names wherever they stand: "localhost" and a
// container name are how these services are called.
func (f *ownFound) text(text string) {
	for _, m := range reHostPorts.FindAllStringSubmatch(text, -1) {
		for port := range f.ports {
			if inPortList(m[2], port) {
				f.add(m[1], port)
			}
		}
	}
	text = apart(text)
	for _, t := range urlsIn(text) {
		if !f.ports[t.port] {
			continue
		}
		host := t.host
		if a, one := t.span.single(); one {
			host = a.String()
		} else if host == "" {
			host = t.text
		}
		if key := net.JoinHostPort(host, strconv.Itoa(t.port)); !f.seen[key] {
			f.seen[key] = true
			f.out = append(f.out, t)
		}
	}
	text = reURL.ReplaceAllString(text, " ") // an address in a query string is test data too
	for _, m := range reHostPort.FindAllStringSubmatch(text, -1) {
		if m[2] != ":" && reDigits.MatchString(m[1]) {
			continue // two numbers: range(0, 8787)
		}
		port, _ := strconv.Atoi(m[3])
		f.add(m[1], port)
	}
	for _, m := range reIPv6Port.FindAllStringSubmatch(text, -1) {
		port, _ := strconv.Atoi(m[2])
		f.add(m[1], port)
	}
	f.options(text)
}

// options pairs a host with a port given apart from it. The port in the same call or
// line belongs to the host; without one, any port in the text may.
func (f *ownFound) options(text string) {
	hosts := reHostArg.FindAllStringSubmatchIndex(text, -1)
	if len(hosts) == 0 {
		return
	}
	postgres := rePGTool.MatchString(text)
	anywhere, _ := f.givenPorts(rePortArg, text)
	for _, at := range hosts {
		host := text[at[2]:at[3]]
		var given []int
		found := false
		if len(text) <= maxArgBytes { // in a longer one, any port may belong to any host
			given, found = f.givenPorts(rePortArg, callAround(text, at[2]))
		}
		if !found {
			given = anywhere
			if postgres {
				f.add(host, pgPort)
			}
		}
		for _, port := range given {
			f.add(host, port)
		}
	}
}

// givenPorts returns the ports of ARTEX among those option finds in text, and whether
// it finds any.
func (f *ownFound) givenPorts(option *regexp.Regexp, text string) (ports []int, found bool) {
	for _, m := range option.FindAllStringSubmatch(text, -1) {
		found = true
		if port, _ := strconv.Atoi(m[1]); f.ports[port] && !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	return ports, found
}

// callAround returns the innermost parentheses around at, or its line.
func callAround(text string, at int) string {
	const reach = 500
	start, end := -1, len(text)
	for i, depth := at-1, 0; i >= 0 && i > at-reach; i-- {
		if text[i] == ')' {
			depth++
		} else if text[i] == '(' {
			if depth == 0 {
				start = i + 1
				break
			}
			depth--
		}
	}
	if start < 0 {
		start = strings.LastIndexByte(text[:at], '\n') + 1
		if i := strings.IndexByte(text[at:], '\n'); i >= 0 {
			end = at + i
		}
		return text[start:end]
	}
	for i, depth := at, 0; i < len(text) && i < at+reach; i++ {
		if text[i] == '(' {
			depth++
		} else if text[i] == ')' {
			if depth == 0 {
				end = i
				break
			}
			depth--
		}
	}
	return text[start:min(end, at+reach, len(text))]
}

// inPortList reports whether a list such as 80,443,8000-8100 or 1..1024 has port.
func inPortList(list string, port int) bool {
	for _, item := range strings.Split(list, ",") {
		low, high, ranged := strings.Cut(strings.Replace(item, "..", "-", 1), "-")
		a, err := strconv.Atoi(low)
		b := a
		if ranged && err == nil {
			b, err = strconv.Atoi(high)
		}
		if err == nil && a <= port && port <= b {
			return true
		}
	}
	return false
}

// ownInScript finds the destinations in the source of a program or a list of targets.
func (g *Gate) ownInScript(code string) []target {
	f := g.newOwnFound()
	if len(f.ports) == 0 {
		return nil
	}
	if f.text(code); len(f.out) == 0 {
		return nil
	}
	f = g.newOwnFound()
	f.text(withoutSent(code))
	return f.out
}
