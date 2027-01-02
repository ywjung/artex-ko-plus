package targetgate

import (
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// target is one destination found in a tool call or an HTTP request.
type target struct {
	text   string   // what to show the user and the agent; never carries credentials
	host   string   // lower-case name without the trailing dot, "" for an address
	asked  string   // the name that was written, when host is one it is an alias of
	urls   []string // the forms a URL rule may have been written in
	span   span     // the addresses it covers, when it is written as an address
	port   int      // written or implied by the scheme, 0 when unknown
	web    bool     // a read over http(s), see referenceHosts
	lookup bool     // certainly a host name, so it may be resolved
	weak   bool     // looks like a file name: only an exact rule counts
}

// span is a set of addresses: one address, a CIDR block, a "from-to" pair or the
// octet ranges scanners accept (10.0.0-3.*).
type span struct {
	octets [4][2]uint8
	ranged bool // octets is in use
	lo, hi netip.Addr
	prefix netip.Prefix
}

func (s span) valid() bool { return s.ranged || s.lo.IsValid() || s.prefix.IsValid() }

// single returns the address when the span is exactly one.
func (s span) single() (netip.Addr, bool) {
	return s.lo, s.lo.IsValid() && s.lo == s.hi
}

func (s span) overlaps(p netip.Prefix) bool {
	switch {
	case s.prefix.IsValid():
		return s.prefix.Overlaps(p)
	case s.lo.IsValid():
		if s.lo.Is4() != p.Addr().Is4() {
			return false
		}
		return p.Contains(s.lo) || p.Contains(s.hi) || (s.lo.Compare(p.Addr()) <= 0 && s.hi.Compare(p.Addr()) >= 0)
	case s.ranged && p.Addr().Is4():
		// Both sides are a product of octet ranges, so they meet exactly when every
		// octet does.
		base := p.Masked().Addr().As4()
		for i := range base {
			free := uint8(0xff)
			if bits := p.Bits() - 8*i; bits >= 8 {
				free = 0
			} else if bits > 0 {
				free = 0xff >> bits
			}
			if s.octets[i][1] < base[i] || s.octets[i][0] > base[i]|free {
				return false
			}
		}
		return true
	}
	return false
}

func oneAddr(a netip.Addr) span {
	a = a.Unmap().WithZone("")
	return span{lo: a, hi: a}
}

const octet = `(?:\d{1,3}(?:-\d{1,3})?(?:,\d{1,3}(?:-\d{1,3})?)*|\*|\$\{?\w+\}?|\{[^{}\s]*\}|\[[^\[\]\s]*\]|%[ds])`

var (
	reURL = regexp.MustCompile("(?i)[a-z][a-z0-9+.\\-]{1,30}://[^\\s\"'<>`|]+")
	// reNextURL finds the next URL of a list: behind a comma, a semicolon, or a line break or a
	// tab that is written as \n or \t.
	reNextURL  = regexp.MustCompile(`(?i)(?:[,;]|\\[nrt])+([a-z][a-z0-9+.\-]{1,30}://)`)
	reLastLine = regexp.MustCompile(`(?:\\[nrt])+(["'\s]|$)`)
	reDevTCP   = regexp.MustCompile(`/dev/(?:tcp|udp)/([^/\s"']+)/`)
	reAddrPair = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\s?-\s?(\d{1,3}(?:\.\d{1,3}){3})`)
	reIPv4     = regexp.MustCompile(`(\d{1,3}(?:-\d{1,3})?)\.(` + octet + `)\.(` + octet + `)\.(` + octet + `)(/\d{1,2})?`)
	reIPv6     = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\d{1,3}(?:\.\d{1,3}){3})?(?:/\d{1,3})?`)
	reName     = regexp.MustCompile(`[\p{L}\p{N}_][\p{L}\p{N}_\-]*(?:\.[\p{L}\p{N}_][\p{L}\p{N}_\-]*)+\.?`)
	reNamePort = regexp.MustCompile(`([\p{L}_][\p{L}\p{N}_\-]*):\d{2,5}\b`)
	reLogin    = regexp.MustCompile(`[\w.\-]+@([\p{L}\p{N}_][\p{L}\p{N}_.\-]*)`)
	reNumbers  = regexp.MustCompile(`\d+`)
	reWord     = regexp.MustCompile(`^[\p{L}_][\p{L}\p{N}_\-]*$`)
)

// parseURL reads scheme://[user@]host[:port]/path the way clients do, which is
// more lenient than net/url: shell variables, curl globs and percent-encoded
// hosts all have to be seen.
func parseURL(raw string) (target, bool) {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return target{}, false
	}
	scheme = strings.ToLower(scheme)
	authority, tail := rest, ""
	if i := strings.IndexAny(rest, `/?#\`); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		authority = authority[i+1:]
	}
	host, port := splitPort(authority)
	if strings.Contains(host, "%") {
		if plain, err := url.PathUnescape(host); err == nil {
			host = plain
		}
	}
	t, ok := hostTarget(host)
	if !ok {
		return target{}, false
	}
	t.web = scheme == "http" || scheme == "https"
	t.port = urlPort(scheme, port)
	t.lookup = t.host != ""

	name := strings.ToLower(host)
	if t.host != "" {
		name = t.host
	} else if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	if port != "" && urlPort(scheme, port) != urlPort(scheme, "") {
		name += ":" + port
	}
	tail, _, _ = strings.Cut(tail, "#")
	bases := []string{scheme + "://" + name}
	for _, other := range []string{asciiName(t.host), unicodeName(t.host)} {
		if other != "" {
			bases = append(bases, scheme+"://"+other+strings.TrimPrefix(name, t.host))
		}
	}
	// A WebSocket is opened by a request for a page.
	if page := map[string]string{"ws": "http", "wss": "https"}[scheme]; page != "" {
		for _, base := range bases {
			bases = append(bases, page+strings.TrimPrefix(base, scheme))
		}
	}
	t.urls = []string{raw}
	for _, base := range bases {
		t.urls = append(t.urls, base+tail)
		trimmed := strings.TrimRight(tail, ".,;:)]}&")
		if trimmed != tail {
			t.urls = append(t.urls, base+trimmed)
		}
		switch trimmed {
		case "":
			t.urls = append(t.urls, base+"/")
		case "/":
			t.urls = append(t.urls, base)
		}
	}
	shown, _, _ := strings.Cut(tail, "?")
	t.text = clip(scheme + "://" + name + shown)
	return t, true
}

// upToSign cuts a text at the first sign that ends a word in a command or a list: one of
// ";)&,", or a bracket that closes what was opened before the text.
func upToSign(s string) string {
	open := 0
	for i, r := range s {
		switch r {
		case ';', ')', '&', ',':
			return s[:i]
		case '[', '{':
			open++
		case ']', '}':
			if open--; open < 0 {
				return s[:i]
			}
		}
	}
	return s
}

// apart puts a space between the URLs of a list and behind the last one, so that each of them is
// found as it is.
func apart(text string) string {
	return reLastLine.ReplaceAllString(reNextURL.ReplaceAllString(text, " $1"), " $1")
}

// urlsIn reads the URLs in a text that went through apart.
func urlsIn(text string) (out []target) {
	for _, at := range reURL.FindAllStringIndex(text, -1) {
		out = append(out, urlTargets(text, at[0], at[1])...)
	}
	return out
}

// quoted reports whether what stands from start to end has quotes of its own around it, and the
// word ends with them. In "$(curl http://a)" and "id;curl http://a;id" there is more in them.
func quoted(text string, start, end int) bool {
	if start == 0 || end >= len(text) || text[end] != '"' && text[end] != '\'' || text[start-1] != text[end] {
		return false
	}
	return end+1 == len(text) || strings.ContainsRune(" \t\r\n,;:|&<>()[]{}", rune(text[end+1])) // not "exam"ple.com
}

// urlTargets reads the URL at start in a text. The text may go on right behind it
// ("http://a; next", "$(curl http://a)", "http://a/b,c"), or these signs belong to it
// ("{a,b}", "$(x)", "?a=1&b=2"), so both readings count. In quotes of its own they do belong to
// it, except in the place of the host, which may still be a list ("http://a,b").
func urlTargets(text string, start, end int) (out []target) {
	raw := text[start:end]
	if t, ok := parseURL(raw); ok {
		out = append(out, t)
	}
	scheme, rest, _ := strings.Cut(raw, "://")
	authority := rest
	if i := strings.IndexAny(rest, `/?#\`); i >= 0 {
		authority = rest[:i]
	}
	at := strings.LastIndex(authority, "@") + 1
	short := upToSign(rest[at:])
	if len(short) >= len(authority)-at && quoted(text, start, end) {
		return out
	}
	if short != "" && short != rest[at:] {
		if t, ok := parseURL(scheme + "://" + rest[:at] + short); ok {
			out = append(out, t)
		}
	}
	return out
}

func urlPort(scheme, port string) int {
	if port != "" {
		n, _ := strconv.Atoi(port) // 0 for a variable or a range
		return n
	}
	switch scheme {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	case "postgres", "postgresql":
		return pgPort
	}
	return 0
}

// splitPort separates host and port, taking the brackets off an IPv6 host.
func splitPort(s string) (host, port string) {
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i > 0 && strings.Contains(s[:i], ":") {
			return s[1:i], strings.TrimPrefix(s[i+1:], ":")
		}
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && strings.Count(s, ":") == 1 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// hostTarget classifies the host part of a URL or a command argument that is
// known to be a host.
func hostTarget(host string) (target, bool) {
	if strings.HasPrefix(host, "[") {
		host = strings.Trim(host, "[]")
	}
	if host == "" {
		return target{}, false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return target{text: clip(host), span: oneAddr(a)}, true
	}
	if m := reIPv4.FindStringSubmatch(host); m != nil && m[0] == host {
		if s, ok := octetSpan(m); ok {
			return target{text: clip(host), span: s}, true
		}
	}
	if a, ok := legacyIPv4(host); ok {
		return target{text: clip(host), span: oneAddr(a)}, true
	}
	return target{text: clip(host), host: normalName(host)}, true
}

func normalName(host string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
}

// legacyIPv4 reads the number forms inet_aton accepts (2130706433, 0x7f.1,
// 0177.0.0.1). curl and browsers follow them, so a block on the dotted form has to
// hold for them too.
func legacyIPv4(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var value uint64
	for i, part := range parts {
		if part == "" {
			return netip.Addr{}, false
		}
		n, err := strconv.ParseUint(part, 0, 32)
		if err != nil || strings.ContainsAny(part, "_bBoO") {
			return netip.Addr{}, false
		}
		if i < len(parts)-1 {
			if n > 255 {
				return netip.Addr{}, false
			}
			value |= n << (8 * (3 - i))
			continue
		}
		if n >= 1<<(8*(4-i)) {
			return netip.Addr{}, false
		}
		value |= n
	}
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}), true
}

// octetSpan turns a reIPv4 match into addresses. An octet that is not a number (a
// loop variable, a wildcard) covers all 256 values.
func octetSpan(m []string) (span, bool) {
	s := span{ranged: true}
	exact := true
	for i := range s.octets {
		text := m[i+1]
		s.octets[i] = [2]uint8{0, 255}
		if strings.HasPrefix(text, "$") || !strings.ContainsAny(text, "0123456789") {
			exact = false
			continue
		}
		low, high := 256, -1
		for _, digits := range reNumbers.FindAllString(text, -1) {
			n, err := strconv.Atoi(digits)
			if err != nil || n > 255 {
				return span{}, false
			}
			low, high = min(low, n), max(high, n)
		}
		s.octets[i] = [2]uint8{uint8(low), uint8(high)}
		exact = exact && low == high
	}
	if !exact {
		return s, true
	}
	a, ok := legacyIPv4(strings.Join(m[1:5], ".")) // 012.0.5.9 is 10.0.5.9 to ping and curl
	if !ok {
		a = netip.AddrFrom4([4]byte{s.octets[0][0], s.octets[1][0], s.octets[2][0], s.octets[3][0]})
	}
	if m[5] == "" {
		return oneAddr(a), true
	}
	bits, err := strconv.Atoi(m[5][1:])
	if err != nil || bits > 32 {
		return oneAddr(a), true // "10.0.0.5/80" is a path, not a block
	}
	return span{prefix: netip.PrefixFrom(a, bits).Masked()}, true
}

// fileSuffixes are last labels that name a file far more often than a host.
var fileSuffixes = set(`txt json jsonl py sh md html htm js mjs ts css log csv tsv xml yaml yml toml ini conf cfg env
	php jsp asp aspx jar war class zip gz tgz tar bz2 xz 7z pem key crt cer der p12 pfx db sql sqlite png jpg jpeg
	gif svg pdf doc docx xls xlsx out err bak tmp old orig nse rb pl go c h cpp hpp so o a exe dll bin wasm pcap har
	lock pid sock service rules yar yara lst list`)

// loginTools take user@host as a destination. Elsewhere that shape is an e-mail
// address, usually test data in a request body.
var loginTools = set(`ssh scp sftp rsync sshpass mosh ftp lftp smbclient git evil-winrm psql mysql mongosh`)

// netTools take a bare host name as an argument, so a one-word name such as a
// container name counts as a destination.
var netTools = set(`ssh scp sftp rsync sshpass mosh telnet ftp lftp nc ncat netcat socat nmap masscan rustscan naabu
	ping ping6 fping hping3 traceroute tracepath mtr dig host nslookup dnsx smbclient smbmap enum4linux crackmapexec
	nxc netexec rpcclient ldapsearch snmpwalk snmpget mysql psql redis-cli mongo mongosh hydra medusa ncrack nikto
	whatweb wafw00f gobuster ffuf feroxbuster dirb dirsearch wfuzz sqlmap nuclei httpx amass curl wget http https xh
	openssl testssl testssl.sh sslscan showmount xfreerdp evil-winrm nbtscan`)

func set(words string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(words) {
		out[w] = true
	}
	return out
}

// textTargets finds every destination written in a command line, or in the text of
// a script or target list (file). Only their one-word names differ: an argument of a
// network tool in a command, a line of its own in a list.
func textTargets(text string, file bool) []target {
	words := strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("\"'`;|&()<>=,", r)
	})
	login, net := false, false
	for _, w := range words {
		w = path.Base(w)
		login, net = login || loginTools[w], net || netTools[w]
	}

	var out []target
	seen := map[string]bool{}
	add := func(t target, ok bool) {
		key := t.text + "|" + strings.Join(t.urls, "|")
		if ok && !seen[key] {
			seen[key] = true
			out = append(out, t)
		}
	}
	for _, m := range reDevTCP.FindAllStringSubmatch(text, -1) {
		add(hostTarget(m[1]))
	}

	// What one pattern consumed is blanked, so the next does not read the pieces.
	rest := apart(text)
	take := func(re *regexp.Regexp, use func(m []string, start, end int) bool) {
		var b strings.Builder
		last := 0
		for _, at := range re.FindAllStringSubmatchIndex(rest, -1) {
			m := make([]string, len(at)/2)
			for i := range m {
				if at[2*i] >= 0 {
					m[i] = rest[at[2*i]:at[2*i+1]]
				}
			}
			if !use(m, at[0], at[1]) {
				continue
			}
			b.WriteString(rest[last:at[0]])
			b.WriteByte(' ')
			last = at[1]
		}
		b.WriteString(rest[last:])
		rest = b.String()
	}
	take(reURL, func(_ []string, start, end int) bool {
		for _, t := range urlTargets(rest, start, end) {
			add(t, true)
		}
		return true
	})
	take(reAddrPair, func(m []string, _, _ int) bool {
		lo, err1 := netip.ParseAddr(m[1])
		hi, err2 := netip.ParseAddr(m[2])
		if err1 != nil || err2 != nil || hi.Less(lo) {
			return false
		}
		add(target{text: clip(m[0]), span: span{lo: lo, hi: hi}}, true)
		return true
	})
	take(reIPv4, func(m []string, start, end int) bool {
		if start > 0 && isNameByte(rest[start-1]) || inPath(rest, start) {
			return false
		}
		if end < len(rest) && (isWordByte(rest[end]) || rest[end] == '.' && end+1 < len(rest) && isWordByte(rest[end+1])) {
			return false // a longer dotted number, or a name that starts with digits
		}
		s, ok := octetSpan(m)
		t := target{text: clip(m[0]), span: s}
		t.urls = pathURLs(rest, start, end)
		add(t, ok)
		return ok
	})
	take(reIPv6, func(m []string, start, end int) bool {
		if start > 0 && isNameByte(rest[start-1]) || end < len(rest) && isWordByte(rest[end]) {
			return false
		}
		if p, err := netip.ParsePrefix(m[0]); err == nil {
			add(target{text: m[0], span: span{prefix: p.Masked()}}, true)
			return true
		}
		a, err := netip.ParseAddr(m[0])
		if err != nil || a.IsUnspecified() {
			return false // times, MAC addresses, "::"
		}
		add(target{text: m[0], span: oneAddr(a)}, true)
		return true
	})
	if login {
		take(reLogin, func(m []string, _, _ int) bool {
			add(hostTarget(m[1]))
			return true
		})
	}
	take(reName, func(m []string, start, end int) bool {
		if start > 0 && (rest[start-1] == '@' || isNameByte(rest[start-1]) && rest[start-1] != '.') || inPath(rest, start) {
			return true
		}
		if end < len(rest) && rest[end] == '(' {
			return true // a method call in a script
		}
		name := normalName(m[0])
		suffix := name[strings.LastIndex(name, ".")+1:]
		if !strings.ContainsFunc(suffix, unicode.IsLetter) || strings.Contains(suffix, "_") {
			return true // a version number, or a field in a script
		}
		add(target{text: clip(name), host: name, urls: pathURLs(rest, start, end), lookup: net, weak: fileSuffixes[suffix]}, true)
		return true
	})
	for _, m := range reNamePort.FindAllStringSubmatch(rest, -1) {
		add(target{text: clip(m[0]), host: normalName(m[1]), lookup: net}, true)
	}
	var single []string
	if file {
		single = strings.Split(rest, "\n")
	} else if net {
		single = strings.FieldsFunc(rest, func(r rune) bool {
			return unicode.IsSpace(r) || strings.ContainsRune("\"'`;|&()<>=,", r)
		})
	}
	for _, w := range single {
		if w, _, _ = strings.Cut(strings.TrimSpace(w), "/"); reWord.MatchString(w) {
			add(target{text: clip(w), host: normalName(w)}, true)
		}
	}
	return out
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= 0x80
}
func isNameByte(b byte) bool { return isWordByte(b) || b == '.' || b == '-' }

// inPath reports whether the token at start is a directory or file inside a path
// ("out/example.com.html"), as opposed to the host of "//example.com/share".
func inPath(s string, start int) bool {
	if start == 0 || s[start-1] != '/' && s[start-1] != '\\' {
		return false
	}
	return start < 2 || s[start-2] != s[start-1]
}

// pathURLs gives a URL written without its scheme ("curl host/admin") the forms a
// URL rule can match. A token without a path is left alone: it may be a file.
func pathURLs(s string, start, end int) []string {
	stop := end
	for stop < len(s) && !strings.ContainsRune(" \t\r\n\"'<>|;&`", rune(s[stop])) {
		stop++
	}
	tail := s[end:stop]
	if !strings.Contains(tail, "/") || tail[0] != '/' && tail[0] != ':' {
		return nil
	}
	written := s[start:stop]
	return []string{written, "http://" + written, "https://" + written}
}

// localTools only read or write text on this machine. A command made of nothing
// else reaches no target, whatever names it mentions.
var localTools = set(`echo printf cat grep egrep fgrep rg head tail wc sort uniq cut tr jq ls less diff cmp tee true
	false cd pwd mkdir touch rm cp mv chmod stat file test [ sleep base64 md5sum sha1sum sha256sum basename dirname date`)

// commandTargets returns the destinations of a shell command.
func commandTargets(command string) []target {
	out := textTargets(command, false)
	// The shell joins what quotes and backslashes split ("exam"ple.com). A URL that stands whole
	// in its quotes has been read, and must not be taken for one that the next command cuts off.
	rest, text, last := strings.Builder{}, apart(command), 0
	for _, at := range reURL.FindAllStringIndex(text, -1) {
		if quoted(text, at[0], at[1]) && !strings.Contains(text[at[0]:at[1]], `\`) {
			rest.WriteString(text[last:at[0]])
			last = at[1]
		}
	}
	rest.WriteString(text[last:])
	if joined := unquote.Replace(rest.String()); joined != command {
		out = append(out, textTargets(joined, false)...)
	}
	return out
}

var unquote = strings.NewReplacer("\\\n", "", `\`, "", `"`, "", `'`, "")

var reHeredoc = regexp.MustCompile(`<<-?\s*['"]?(\w+)['"]?`)

// localOnly reports whether every program in the command is a text tool. The body
// of a here-document handed to cat or tee is text being saved, not commands.
func localOnly(command string) bool {
	var kept []string
	end := ""
	for _, line := range strings.Split(command, "\n") {
		if end != "" {
			if strings.TrimSpace(line) == end {
				end = ""
			} else if strings.Contains(line, "$(") || strings.Contains(line, "`") {
				return false // an unquoted here-document runs these
			}
			continue
		}
		if m := reHeredoc.FindStringSubmatch(line); m != nil {
			end = m[1]
		}
		kept = append(kept, line)
	}
	text := strings.Join(kept, "\n")
	for _, risky := range []string{"$(", "`", "<(", ">(", "/dev/tcp/", "/dev/udp/"} {
		if strings.Contains(text, risky) {
			return false
		}
	}
	found := false
	for _, words := range shellCommands(text) {
		program, _ := programOf(words)
		if program == "" {
			continue
		}
		if !localTools[program] {
			return false
		}
		found = true
	}
	return found
}

// shellCommands splits a command line into simple commands and their words,
// honoring quotes. Redirections stay as the words "<" and ">".
func shellCommands(s string) [][]string {
	var out [][]string
	var words []string
	var word strings.Builder
	open := false
	flush := func() {
		if open {
			words = append(words, word.String())
			word.Reset()
			open = false
		}
	}
	next := func() {
		flush()
		if len(words) > 0 {
			out = append(out, words)
			words = nil
		}
	}
	quote := rune(0)
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			escaped = false
			if r != '\n' {
				word.WriteRune(r)
				open = true
			}
		case quote != 0:
			if r == quote {
				quote = 0
			} else if r == '\\' && quote == '"' {
				escaped = true
			} else {
				word.WriteRune(r)
			}
		case r == '\\':
			escaped = true
		case r == '\'' || r == '"':
			quote, open = r, true
		case r == '\n' || r == ';' || r == '|' || r == '&' || r == '(' || r == ')' || r == '`':
			next()
		case r == '<' || r == '>':
			flush()
			words = append(words, string(r))
		case unicode.IsSpace(r):
			flush()
		default:
			word.WriteRune(r)
			open = true
		}
	}
	next()
	return out
}

// wrappers run the command that follows them.
var wrappers = set(`sudo doas env nohup time stdbuf nice ionice exec command do then else if while until ! {
	proxychains proxychains4 xargs parallel`)

var reAssign = regexp.MustCompile(`^\w+=`)

// programOf returns the base name of the program a simple command runs and the
// index of its word.
func programOf(words []string) (string, int) {
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch {
		case w == "timeout":
			for i+1 < len(words) && strings.HasPrefix(words[i+1], "-") {
				i++
			}
			i++ // the duration
		case w == "sshpass":
			for i+1 < len(words) && strings.HasPrefix(words[i+1], "-") {
				if i++; len(words[i]) == 2 && strings.Contains("pfdP", words[i][1:]) {
					i++ // the password, or where it is
				}
			}
		case wrappers[w]:
			for i+1 < len(words) && strings.HasPrefix(words[i+1], "-") {
				i++
			}
		case reAssign.MatchString(w):
		case w == "<" || w == ">":
			i++
		default:
			return path.Base(w), i
		}
	}
	return "", -1
}

// asciiName returns the punycode form of an internationalized name, "" when it is
// the same or not a valid name.
func asciiName(name string) string {
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil || ascii == name {
		return ""
	}
	return ascii
}

func unicodeName(name string) string {
	if !strings.Contains(name, "xn--") {
		return ""
	}
	plain, err := idna.ToUnicode(name)
	if err != nil || plain == name {
		return ""
	}
	return plain
}

func clip(s string) string {
	runes := []rune(s)
	if len(runes) <= 160 {
		return s
	}
	return string(runes[:160]) + "…"
}
