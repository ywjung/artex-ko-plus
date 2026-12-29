// Package targetgate keeps agents away from the assets on the block list
// (Offensive → 자산 차단, and a task's own block rules). The asset store already
// refuses to register them; this package looks at what is about to be sent: the
// commands and URLs of a tool call, and the requests that pass the recording proxy.
//
// It also keeps them away from the services ARTEX itself runs on (own.go), with or
// without a rule.
//
// It reads destinations out of text, so it is a safety net for an agent that
// strays, not a network boundary. A destination that is computed while a program
// runs is only seen by the proxy, and only when it is HTTP. Where the app may use
// nftables, package netguard holds the same rules against the connections themselves.
package targetgate

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	rulesTTL     = 5 * time.Second
	lookupTTL    = time.Minute
	lookupBudget = 2 * time.Second
	maxLookups   = 16
	maxFiles     = 8
	maxFileBytes = 2 << 20
	maxArgBytes  = 64 << 10
)

const (
	msgRulesUnread = "자산 차단 규칙을 읽지 못해 대상이 있는 실행을 막았습니다"
	msgTarget      = " · 대상: "
	msgInFile      = " 파일 안의 "
)

// RuleSource reads the block rules. *db.AssetStore implements it.
type RuleSource interface {
	ListAssetInterceptRules() ([]db.AssetInterceptRule, error)
	TaskInterceptRulesSplit(taskID int64) (block, allow []db.AssetInterceptRule, err error)
}

// Verdict is the outcome of a check. Reason is written for the user and the agent.
type Verdict struct {
	Blocked  bool
	Reason   string
	RuleName string
}

// Gate evaluates block rules against destinations. Safe for concurrent use.
type Gate struct {
	source RuleSource
	// remoteDNS reports that names are resolved by an egress proxy, not here. The
	// answer from this machine could differ, and asking would leak the name.
	remoteDNS func() bool
	resolve   func(ctx context.Context, host string) ([]netip.Addr, error)

	mu     sync.Mutex
	rules  []db.AssetInterceptRule
	readAt time.Time
	names  map[string]lookup

	changed func() // see OnChange

	ownList func() []Endpoint // see ProtectOwn
	own     []Endpoint
	ownAt   time.Time
}

type lookup struct {
	addrs []netip.Addr
	at    time.Time
}

// New builds a gate. remoteDNS may be nil when there is no egress proxy.
func New(source RuleSource, remoteDNS func() bool) *Gate {
	if remoteDNS == nil {
		remoteDNS = func() bool { return false }
	}
	return &Gate{
		source: source, remoteDNS: remoteDNS, names: map[string]lookup{},
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

// Invalidate makes the next check read the global rules again. Call it after a
// rule was changed.
func (g *Gate) Invalidate() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.readAt = time.Time{}
	changed := g.changed
	g.mu.Unlock()
	if changed != nil {
		changed()
	}
}

// OnChange sets what is called when the global rules or the services of ARTEX changed.
func (g *Gate) OnChange(f func()) {
	g.mu.Lock()
	g.changed = f
	g.mu.Unlock()
}

// blockRules returns the enabled global rules and those of the task.
func (g *Gate) blockRules(taskID int64) ([]db.AssetInterceptRule, error) {
	g.mu.Lock()
	if g.readAt.IsZero() || time.Since(g.readAt) > rulesTTL {
		rules, err := g.source.ListAssetInterceptRules()
		if err != nil {
			g.mu.Unlock()
			return nil, err
		}
		g.rules, g.readAt = enabled(rules), time.Now()
	}
	out := g.rules
	g.mu.Unlock()
	if taskID > 0 {
		own, _, err := g.source.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, err
		}
		out = append(out[:len(out):len(out)], enabled(own)...)
	}
	return out, nil
}

func enabled(rules []db.AssetInterceptRule) []db.AssetInterceptRule {
	var out []db.AssetInterceptRule
	for _, r := range rules {
		if r.Enabled && strings.TrimSpace(r.Pattern) != "" {
			out = append(out, r)
		}
	}
	return out
}

// CheckTool checks one tool call. Only tools that can reach a target are looked at;
// notes, findings and file edits may name a blocked asset freely.
func (g *Gate) CheckTool(ctx context.Context, taskID int64, tool string, input []byte, workDir string) Verdict {
	var in struct {
		Command string `json:"command"`
		Text    string `json:"text"`
		URL     string `json:"url"`
	}
	switch tool {
	case "Bash", "shell_open":
		_ = json.Unmarshal(input, &in)
		return g.CheckCommand(ctx, taskID, in.Command, workDir)
	case "shell_send":
		_ = json.Unmarshal(input, &in)
		return g.CheckCommand(ctx, taskID, in.Text, workDir)
	case "WebFetch", "scoped_http_get":
		_ = json.Unmarshal(input, &in)
		return g.check(ctx, taskID, func() []target { return looseURL(in.URL) })
	}
	if strings.HasPrefix(tool, "mcp__") {
		var value any
		if g == nil || json.Unmarshal(input, &value) != nil {
			return Verdict{}
		}
		if v := g.checkOwn(ctx, jsonTargets("", withoutTyped("", value))); v.Blocked {
			return v
		}
		return g.checkRules(ctx, taskID, func() []target { return jsonTargets("", value) })
	}
	return Verdict{}
}

// CheckCommand checks a shell command, together with the scripts and target lists
// it reads.
func (g *Gate) CheckCommand(ctx context.Context, taskID int64, command, workDir string) Verdict {
	if g == nil || localOnly(command) {
		return Verdict{}
	}
	type source struct{ name, text string }
	var files []source
	networked := false
	for _, file := range referencedFiles(command, workDir) {
		text := readText(file.name)
		switch file.role {
		case scriptFile:
			networked = reNetwork.MatchString(text)
		case scriptArg:
			if !networked || len(text) > maxArgBytes {
				continue
			}
		}
		files = append(files, source{filepath.Base(file.name), text})
	}
	own := g.ownInShell(command)
	for _, f := range files {
		if shellScript(f.name, f.text) {
			own = append(own, g.ownInShell(f.text)...)
		} else {
			own = append(own, g.ownInScript(f.text)...)
		}
	}
	if v := g.checkOwn(ctx, own); v.Blocked {
		return v
	}
	return g.checkRules(ctx, taskID, func() []target {
		out := commandTargets(command)
		for _, f := range files {
			for _, t := range textTargets(f.text, true) {
				t.text = f.name + msgInFile + t.text
				t.lookup = t.lookup && len(t.urls) > 0
				out = append(out, t)
			}
		}
		return out
	})
}

// CheckScript checks the source of a script and the arguments it is given.
func (g *Gate) CheckScript(ctx context.Context, taskID int64, code string, args []string) Verdict {
	if g == nil {
		return Verdict{}
	}
	if v := g.checkOwn(ctx, append(g.ownInScript(code), g.ownInScript(strings.Join(args, " "))...)); v.Blocked {
		return v
	}
	return g.checkRules(ctx, taskID, func() []target {
		out := textTargets(code, true)
		for _, a := range args {
			out = append(out, textTargets(a, true)...)
		}
		return out
	})
}

// CheckRequest checks one HTTP request. For CONNECT, address is host:port and there
// is no path to judge; anything else passes the absolute URL.
func (g *Gate) CheckRequest(ctx context.Context, taskID int64, method, address string) Verdict {
	return g.check(ctx, taskID, func() []target {
		if method == "CONNECT" {
			host, port := splitPort(address)
			t, ok := hostTarget(host)
			if !ok {
				return nil
			}
			t.port = urlPort("", port)
			t.web, t.lookup = true, t.host != ""
			return []target{t}
		}
		t, ok := parseURL(address)
		if !ok {
			return nil
		}
		t.web = t.web && (method == "GET" || method == "HEAD" || method == "OPTIONS")
		return []target{t}
	})
}

func looseURL(raw string) []target {
	raw = strings.TrimSpace(raw)
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "https://" + strings.TrimPrefix(raw, "//")
	}
	if t, ok := parseURL(raw); ok {
		return []target{t}
	}
	return nil
}

// jsonTargets reads the URLs in the arguments of an MCP tool. A bare name is only a
// destination under a "url" key: data-source tools take names to search for.
func jsonTargets(key string, value any) []target {
	var out []target
	switch v := value.(type) {
	case string:
		if strings.EqualFold(key, "url") || strings.EqualFold(key, "uri") {
			return looseURL(v)
		}
		for _, raw := range reURL.FindAllString(v, -1) {
			if t, ok := parseURL(raw); ok {
				out = append(out, t)
			}
		}
	case []any:
		for _, item := range v {
			out = append(out, jsonTargets(key, item)...)
		}
	case map[string]any:
		for k, item := range v {
			out = append(out, jsonTargets(k, item)...)
		}
	}
	return out
}

// referenceHosts publish vulnerability data. The built-in rule for government
// sites would cut agents off from the CVE records they work with, so reading these
// over http(s) stays possible. A rule the user wrote still applies to them.
var referenceHosts = set(`nvd.nist.gov services.nvd.nist.gov csrc.nist.gov cisa.gov www.cisa.gov`)

// check is safe on a nil Gate, which blocks nothing (an app without a database).
func (g *Gate) check(ctx context.Context, taskID int64, find func() []target) Verdict {
	if g == nil {
		return Verdict{}
	}
	targets := find()
	if v := g.checkOwn(ctx, targets); v.Blocked {
		return v
	}
	return g.checkRules(ctx, taskID, func() []target { return targets })
}

// checkRules applies the block rules. find is only called when there are any.
func (g *Gate) checkRules(ctx context.Context, taskID int64, find func() []target) Verdict {
	rules, err := g.blockRules(taskID)
	if err == nil && len(rules) == 0 {
		return Verdict{}
	}
	targets := find()
	if len(targets) == 0 {
		return Verdict{}
	}
	if err != nil {
		return Verdict{Blocked: true, Reason: msgRulesUnread, RuleName: msgRulesUnread}
	}
	byAddress := false
	for _, r := range rules {
		byAddress = byAddress || addressRule(r)
		for _, t := range targets {
			if matches(r, t) {
				return blocked(r, t.text)
			}
		}
	}
	if !byAddress || g.remoteDNS() {
		return Verdict{}
	}
	ctx, cancel := context.WithTimeout(ctx, lookupBudget)
	defer cancel()
	asked := map[string]bool{}
	for _, t := range targets {
		if !t.lookup || t.weak || asked[t.host] || len(asked) >= maxLookups {
			continue
		}
		asked[t.host] = true
		for _, a := range g.addresses(ctx, t.host) {
			for _, r := range rules {
				if addressRule(r) && matches(r, target{span: oneAddr(a), text: t.text}) {
					return blocked(r, t.text+" ("+a.Unmap().String()+")")
				}
			}
		}
	}
	return Verdict{}
}

func blocked(r db.AssetInterceptRule, text string) Verdict {
	return Verdict{
		Blocked: true, Reason: r.Reason() + msgTarget + text,
		RuleName: db.AssetInterceptKindLabel(r.Kind) + ": " + strings.TrimSpace(r.Pattern),
	}
}

func addressRule(r db.AssetInterceptRule) bool {
	return r.Kind == "exact_ip" || r.Kind == "fuzzy_ip" || r.Kind == "cidr"
}

// matches applies one rule to one destination. Names, URLs and single addresses go
// through the matcher that also guards asset registration, so a rule means the same
// in both places; address ranges are only met here.
func matches(r db.AssetInterceptRule, t target) bool {
	if r.Builtin && t.web && referenceHosts[t.host] {
		return false
	}
	if t.weak && r.Kind != "exact_domain" {
		return false
	}
	var names, addrs []string
	if t.host != "" {
		names = append(names, t.host)
		for _, other := range []string{asciiName(t.host), unicodeName(t.host)} {
			if other != "" {
				names = append(names, other)
			}
		}
	}
	if a, ok := t.span.single(); ok {
		addrs = append(addrs, a.String())
	}
	if _, _, hit := db.MatchAssetInterceptRules([]db.AssetInterceptRule{r}, names, addrs, t.urls); hit {
		return true
	}
	if !t.span.valid() {
		return false
	}
	prefix, ok := rulePrefix(r)
	return ok && t.span.overlaps(prefix)
}

// rulePrefix is the address block a rule stands for. A partial address counts when
// it is made of whole octets, which is how people write one ("10.0.5.").
func rulePrefix(r db.AssetInterceptRule) (netip.Prefix, bool) {
	pattern := strings.TrimSpace(r.Pattern)
	switch r.Kind {
	case "cidr":
		p, err := netip.ParsePrefix(pattern)
		return p.Masked(), err == nil
	case "exact_ip":
		a, err := netip.ParseAddr(pattern)
		if err != nil {
			return netip.Prefix{}, false
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	case "fuzzy_ip":
		parts := strings.Split(strings.TrimRight(pattern, "."), ".")
		if len(parts) > 4 {
			return netip.Prefix{}, false
		}
		full := strings.Join(parts, ".") + strings.Repeat(".0", 4-len(parts))
		a, err := netip.ParseAddr(full)
		if err != nil || !a.Is4() {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(a, 8*len(parts)), true
	}
	return netip.Prefix{}, false
}

func (g *Gate) addresses(ctx context.Context, host string) []netip.Addr {
	g.mu.Lock()
	known, ok := g.names[host]
	g.mu.Unlock()
	if ok && time.Since(known.at) < lookupTTL {
		return known.addrs
	}
	addrs, err := g.resolve(ctx, host)
	if ctx.Err() != nil {
		return addrs // ran out of time: do not remember it as unknown
	}
	if err != nil {
		addrs = nil
	}
	g.mu.Lock()
	if len(g.names) > 4096 {
		g.names = map[string]lookup{}
	}
	g.names[host] = lookup{addrs, time.Now()}
	g.mu.Unlock()
	return addrs
}

// interpreters run a script given as their first plain argument.
var interpreters = set(`python python2 python3 bash sh zsh dash ksh node deno bun perl ruby php lua source .`)

// listFlags name a file of targets in the usual scanners and clients.
var listFlags = set(`-iL -l -list --list -i --input-file -K --config -dL -targets --targets -M -a --arg-file -m --bulkfile`)

// fileRef is a file whose content decides where a command goes.
type fileRef struct {
	name string
	role fileRole
}

type fileRole int

const (
	targetFile fileRole = iota // a list of targets, or the input of a loop
	scriptFile                 // a script the command runs
	// scriptArg is a file handed to the script before it. It may be the script's
	// configuration, or results it only parses, so it counts when the script talks to
	// the network and the file is of the size people write by hand.
	scriptArg
)

var reNetwork = regexp.MustCompile(`(?i)\b(requests|urllib\d?|httpx|aiohttp|socket|http|https|fetch|axios|undici|playwright|puppeteer|selenium|paramiko|scapy|curl|wget|ncat|nc|nmap|ssh)\b`)

func referencedFiles(command, workDir string) []fileRef {
	dir := workDir
	var out []fileRef
	add := func(name string, role fileRole) {
		if name == "" || name == "-" || strings.Contains(name, "://") || len(out) >= maxFiles {
			return
		}
		if !filepath.IsAbs(name) {
			if dir == "" {
				return
			}
			name = filepath.Join(dir, name)
		}
		out = append(out, fileRef{name, role})
	}
	script := func(name string, args []string) {
		add(name, scriptFile)
		for _, a := range args {
			if a == "<" || a == ">" {
				break
			}
			if !strings.HasPrefix(a, "-") {
				add(a, scriptArg)
			}
		}
	}
	loop := false
	commands := shellCommands(command)
	for _, words := range commands {
		for _, w := range words {
			loop = loop || w == "while" || w == "for" || w == "xargs" || w == "parallel"
		}
	}
	for _, words := range commands {
		program, at := programOf(words)
		var args []string
		if at >= 0 {
			args = words[at+1:]
		}
		switch {
		case program == "cd" && len(args) > 0:
			if filepath.IsAbs(args[0]) {
				dir = args[0]
			} else if dir != "" {
				dir = filepath.Join(dir, args[0])
			}
			continue
		case interpreters[program]:
			for i, a := range args {
				if a == "-c" || a == "-e" || a == "-m" || a == "<" {
					break // the code is on the command line, or a module
				}
				if !strings.HasPrefix(a, "-") {
					script(a, args[i+1:])
					break
				}
			}
		case at >= 0 && strings.Contains(words[at], "/"):
			script(words[at], args)
		case program == "cat" && loop:
			for _, a := range args {
				if a == "<" || a == ">" {
					break
				}
				add(a, targetFile)
			}
		}
		for i, w := range words {
			flag, value, joined := strings.Cut(w, "=")
			switch {
			case joined && listFlags[flag]:
				add(value, targetFile)
			case listFlags[w] && i+1 < len(words), w == "<" && i+1 < len(words) && (loop || interpreters[program]):
				add(words[i+1], targetFile)
			}
		}
	}
	return out
}

// readText returns the start of a text file, "" for anything else. Only regular
// files with a size are opened: a device or pipe could block.
func readText(name string) string {
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return ""
	}
	f, err := os.Open(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes))
	if err != nil || bytes.IndexByte(data[:min(len(data), 1024)], 0) >= 0 {
		return ""
	}
	return string(data)
}
