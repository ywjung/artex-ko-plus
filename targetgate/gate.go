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
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	rulesTTL     = 5 * time.Second
	lookupTTL    = time.Minute
	lookupBudget = 2 * time.Second
	requestWait  = 11 * time.Second // as long as the connection itself waits for a name server
	maxLookups   = 16
	maxFiles     = 8
	maxFileBytes = 2 << 20
	maxArgBytes  = 64 << 10
)

const (
	msgRulesUnread = "자산 차단 규칙을 읽지 못해 대상이 있는 실행을 막았습니다"
	msgNameUnread  = "자산 차단 규칙에 걸리는 대상인지 확인하지 못해 막았습니다. 이름 서버가 답하지 않습니다. 잠시 뒤에 다시 시도하세요"
	ruleNameUnread = "이름 서버가 답하지 않음"
	msgTarget      = " · 대상: "
	msgAlias       = " (별칭이 가리키는 이름: "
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
	look      func(ctx context.Context, host string) (addrs []netip.Addr, aliases []string, err error)

	mu     sync.Mutex
	rules  []db.AssetInterceptRule
	readAt time.Time
	names  map[string]lookup
	silent map[string]bool // services without an answer, and whether one is asked for now

	changed func() // see OnChange

	ownList func() []Endpoint // see ProtectOwn
	own     []Endpoint
	ownAt   time.Time
}

// New builds a gate. remoteDNS may be nil when there is no egress proxy.
func New(source RuleSource, remoteDNS func() bool) *Gate {
	if remoteDNS == nil {
		remoteDNS = func() bool { return false }
	}
	return &Gate{source: source, remoteDNS: remoteDNS, look: look, names: map[string]lookup{}, silent: map[string]bool{}}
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
		return g.check(ByEnvironment(ctx, in.URL), taskID, func() []target { return looseURL(in.URL) })
	}
	if strings.HasPrefix(tool, "mcp__") {
		var value any
		if g == nil || json.Unmarshal(input, &value) != nil {
			return Verdict{}
		}
		if v := g.checkOwn(ctx, jsonTargets("", withoutTyped("", value))); v.Blocked {
			return v
		}
		return g.checkRules(ctx, taskID, false, func() []target { return jsonTargets("", value) })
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
	return g.checkRules(ctx, taskID, false, func() []target {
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
	return g.checkRules(ctx, taskID, false, func() []target {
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
		out = append(out, urlsIn(apart(v))...)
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

// check is for what the app requests itself, and what passes the recording proxy. It is safe
// on a nil Gate, which blocks nothing (an app without a database).
func (g *Gate) check(ctx context.Context, taskID int64, find func() []target) Verdict {
	if g == nil {
		return Verdict{}
	}
	targets := find()
	if v := g.checkOwn(ctx, targets); v.Blocked {
		return v
	}
	return g.checkRules(ctx, taskID, true, func() []target { return targets })
}

// checkRules applies the block rules. find is only called when there are any. aliases is
// set for requests of the app, which looks names up itself: where these are aliases of
// others, the rules about names hold for those too. The lookups of agents' programs are
// judged in package netguard.
func (g *Gate) checkRules(ctx context.Context, taskID int64, aliases bool, find func() []target) Verdict {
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
	byAddress, byName := false, false
	for _, r := range rules {
		byAddress = byAddress || addressRule(r)
		byName = byName || aliases && nameRule(r)
		for _, t := range targets {
			if matches(r, t) {
				return blocked(r, t.text)
			}
		}
	}
	if !byAddress && !byName || g.remoteDNS() {
		return Verdict{}
	}
	// What another proxy looks up is asked for here as well, but may be unknown to our name
	// server. What the app connects to itself it has to know.
	direct := aliases && ctx.Value(relayed{}) == nil
	wait := lookupBudget
	if direct {
		wait = requestWait
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	asked := map[string]bool{}
	for _, t := range targets {
		if !t.lookup || t.weak || asked[t.host] || len(asked) >= maxLookups {
			continue
		}
		asked[t.host] = true
		found := g.lookup(ctx, t.host, direct)
		if byName {
			for _, alias := range t.aliases(found.aliases) {
				for _, r := range rules {
					if nameRule(r) && matches(r, alias) {
						return blocked(r, alias.text)
					}
				}
			}
		}
		for _, a := range found.addrs {
			for _, r := range rules {
				if addressRule(r) && matches(r, target{span: oneAddr(a), text: t.text}) {
					return blocked(r, t.text+" ("+a.Unmap().String()+")")
				}
			}
		}
		// The connection asks the name server once more, and may be told what we were not.
		if direct && found.unsure && (byName || len(found.addrs) == 0) {
			return Verdict{Blocked: true, Reason: msgNameUnread + msgTarget + t.host, RuleName: ruleNameUnread}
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

// HasURLRules says whether there are rules about URLs for a task. Where the rules cannot be
// read there may be.
func (g *Gate) HasURLRules(taskID int64) bool {
	if g == nil {
		return false
	}
	rules, err := g.blockRules(taskID)
	return err != nil || slices.ContainsFunc(rules, func(r db.AssetInterceptRule) bool {
		return r.Kind == "exact_url" || r.Kind == "fuzzy_url"
	})
}

func addressRule(r db.AssetInterceptRule) bool {
	return r.Kind == "exact_ip" || r.Kind == "fuzzy_ip" || r.Kind == "cidr"
}

func nameRule(r db.AssetInterceptRule) bool {
	return r.Kind == "exact_domain" || r.Kind == "fuzzy_domain"
}

// known returns the names and the addresses that a destination goes by.
func (t target) known() (names, addrs []string) {
	for _, name := range []string{t.host, asciiName(t.host), unicodeName(t.host)} {
		if name != "" {
			names = append(names, name)
		}
	}
	if a, ok := t.span.single(); ok {
		addrs = append(addrs, a.String())
	}
	return names, addrs
}

var reScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// Spellings returns everything by which a request to this name or URL is judged, so that a rule
// keeps an asset out however the address of either is written. The scheme may be missing.
func Spellings(address string) (names, addrs, urls []string) {
	address = strings.TrimSpace(address)
	var t target
	var ok bool
	switch {
	case reScheme.MatchString(address):
		t, ok = parseURL(address)
	case strings.ContainsAny(address, `/?#\`):
		t, ok = parseURL("https://" + strings.TrimPrefix(address, "//"))
	default:
		host, _ := splitPort(address)
		t, ok = hostTarget(host)
	}
	if !ok {
		return nil, nil, nil
	}
	names, addrs = t.known()
	return names, addrs, t.urls
}

// matches applies one rule to one destination. Names, URLs and single addresses go
// through the matcher that also guards asset registration, so a rule means the same
// in both places; address ranges are only met here.
func matches(r db.AssetInterceptRule, t target) bool {
	if r.Builtin && t.web && (referenceHosts[t.host] || referenceHosts[t.asked]) {
		return false
	}
	if t.weak && r.Kind != "exact_domain" {
		return false
	}
	names, addrs := t.known()
	if _, _, hit := db.MatchAssetInterceptRules([]db.AssetInterceptRule{r}, names, addrs, t.urls); hit {
		return true
	}
	if !t.span.valid() {
		return false
	}
	return slices.ContainsFunc(rulePrefixes(r), t.span.overlaps)
}

// rulePrefixes are the address blocks a rule stands for.
func rulePrefixes(r db.AssetInterceptRule) []netip.Prefix {
	pattern := strings.TrimSpace(r.Pattern)
	switch r.Kind {
	case "cidr":
		if p, err := netip.ParsePrefix(pattern); err == nil {
			return []netip.Prefix{p.Masked()}
		}
	case "exact_ip":
		if a, err := netip.ParseAddr(pattern); err == nil {
			a = a.Unmap()
			return []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
		}
	case "fuzzy_ip":
		if strings.Contains(pattern, ":") {
			return partialV6(pattern)
		}
		return partialV4(pattern)
	}
	return nil
}

// partialV4 are the blocks of the addresses that start with a pattern. The last number may
// go on, as it does where the pattern is compared as text: "10.0.5.1" is in 10.0.5.12, too.
// A pattern from the middle of an address (".5.9") stands for no block.
func partialV4(pattern string) (out []netip.Prefix) {
	whole := strings.Split(pattern, ".")
	last := whole[len(whole)-1]
	whole = whole[:len(whole)-1]
	if len(whole) > 4 || len(whole) == 4 && last != "" {
		return nil
	}
	var a [4]byte
	for i, part := range whole {
		n, err := strconv.ParseUint(part, 10, 8)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return nil
		}
		a[i] = byte(n)
	}
	if last == "" {
		return []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4(a), 8*len(whole))}
	}
	for n := range 256 {
		if strings.HasPrefix(strconv.Itoa(n), last) {
			a[len(whole)] = byte(n)
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(a), 8*len(whole)+8))
		}
	}
	return out
}

// partialV6 is partialV4 for "2001:db8:", "2001:db8" and "fe80::1". Where a "::" stands for
// zeros in the middle, the pattern is taken to reach the end of the address.
func partialV6(pattern string) (out []netip.Prefix) {
	head, tail, gap := strings.Cut(pattern, "::")
	last, whole := "", strings.Split(head, ":")
	bits := 0 // up to the last number
	var a [16]byte
	switch {
	case gap && tail != "":
		full, err := netip.ParseAddr(pattern)
		if err != nil || full.Zone() != "" || strings.Contains(tail, ".") {
			return nil
		}
		a, bits, last, whole = full.As16(), 112, tail[strings.LastIndex(tail, ":")+1:], nil
	case gap:
		bits = 32 // two of them at least
	default:
		last, whole = whole[len(whole)-1], whole[:len(whole)-1]
	}
	if len(whole) > 8 || len(whole) == 8 && last != "" {
		return nil
	}
	for i, part := range whole {
		n, err := strconv.ParseUint(part, 16, 16)
		if err != nil || len(part) > 4 {
			return nil
		}
		a[2*i], a[2*i+1] = byte(n>>8), byte(n)
	}
	bits = min(bits+16*len(whole), 128)
	if last == "" {
		return []netip.Prefix{netip.PrefixFrom(netip.AddrFrom16(a), bits)}
	}
	n, err := strconv.ParseUint(last, 16, 16)
	if err != nil || len(last) > 4 || last[0] == '0' && len(last) < 4 && last != "0" {
		return nil
	}
	for more := 0; len(last)+more <= 4; more++ { // digits that may follow
		v := n << (4 * more)
		a[bits/8], a[bits/8+1] = byte(v>>8), byte(v)
		out = append(out, netip.PrefixFrom(netip.AddrFrom16(a), bits+16-4*more))
		if n == 0 {
			break
		}
	}
	return out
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
