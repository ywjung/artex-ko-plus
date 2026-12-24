package targetgate

import (
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// An address a command only sends as data (an SSRF payload names localhost) is not
// where the command goes. This file tells the two apart for ARTEX's own services,
// whose protection has no rule the user could switch off. When it cannot tell, the
// address counts as a destination.

// sentFlags are the options whose value goes to the target as part of the request.
var sentFlags = map[string]map[string]bool{
	"curl": set(`-d --data --data-raw --data-binary --data-ascii --data-urlencode --json --url-query -F --form
		--form-string -H --header -b --cookie -A --user-agent -e --referer`),
	"wget":        set(`--post-data --body-data --header -U --user-agent --referer`),
	"sqlmap":      set(`--data --cookie -H --header --headers -A --user-agent --referer --host`),
	"ffuf":        set(`-d -H -b`),
	"wfuzz":       set(`-d -H -b`),
	"gobuster":    set(`-H --headers -c --cookies -a --useragent`),
	"feroxbuster": set(`-H --headers --data --data-json --data-urlencoded -b --cookies -a --user-agent`),
	"nuclei":      set(`-H -header -V -var`),
	"httpx":       set(`-H -header -body`),
	// Where a tunnel ends is looked up on the far side.
	"ssh": set(`-L -W`),
}

// curlValueFlags are curl's short options that take a value. The others can be
// written together with them: -sd '…' is -s -d '…'.
const curlValueFlags = "AbcCdDeEFhHKmoPQrtTuUwxXyYz"

// httpieItem is a header, field or query item of an httpie command line.
var httpieItem = regexp.MustCompile(`^(?:[\w.\[\]\-]+(?::=|==|=)@?|[\w.\[\]\-]+@|[A-Za-z][\w\-]*:[^\d/])`)

// portTools take the port in an option and the host as a plain word, so the two do not
// stand side by side.
type portTool struct {
	port  map[string]bool
	value map[string]bool // options whose value is not a host
	first bool            // only the first plain word is the host
}

var (
	scanner = portTool{
		port: set(`-p --ports --port -port -ports`),
		value: set(`-oN -oX -oG -oA -oS -o -oJ -oL -e -S -D -g --source-port --script --script-args --exclude --excludefile
			--exclude-ports --exclude-file --proxies -sI --dns-servers -iL -l -list -H -a`),
	}
	bruteForcer = portTool{port: set(`-s`), value: set(`-l -L -p -P -C -e -o -b -t -T -w -W -c -m -M -x`), first: true}
	netcat      = portTool{value: set(`-w -s -p -e -c -x -X -q -i -I -O -T -g -G -m -o -d --proxy --proxy-type`), first: true}
	sshClient   = portTool{
		port:  set(`-p`),
		value: set(`-b -B -c -D -E -e -F -I -i -J -L -l -m -O -o -Q -R -S -W -w`), first: true,
	}
	rustscan = portTool{port: scanner.port, value: set(`-b -t -u --ulimit --scripts -g -o`)}

	portTools = map[string]portTool{
		"nmap": scanner, "masscan": scanner, "naabu": scanner, "hping3": scanner, "nping": scanner, "httpx": scanner,
		"rustscan": rustscan, "hydra": bruteForcer,
		"medusa": {port: set(`-n`), value: set(`-u -U -p -P -C -M -m -O -e -t -T -H`), first: true},
		"nc":     netcat, "ncat": netcat, "netcat": netcat, "telnet": netcat,
		"ssh": sshClient, "sftp": {port: set(`-P`), value: sshClient.value, first: true},
	}
)

var (
	shells     = set(`bash sh zsh dash ksh`)
	reShellRun = regexp.MustCompile(`\b(?:ba|z|da|k)?sh\b`)
	reHereDoc  = regexp.MustCompile(`(?:^|[^<])<<-?\s*['"]?([A-Za-z_]\w*)['"]?`)
	reStdin    = regexp.MustCompile(`@-(?:['"\s]|$)`)
	reShellVar = regexp.MustCompile(`\$\{?(\w+)`)
	reFeeds    = regexp.MustCompile(`\b(?:xargs|parallel|read|httpx|(?:ba|z|da|k)?sh)\b`)
	reHostIs   = regexp.MustCompile(`(?i)(?:^|\s)((?:pg)?host)=(` + hostIPv6 + `|` + hostWord + `)`)
	rePortIs   = regexp.MustCompile(`(?i)(?:^|\s)(?:pg)?port=(\d{2,5})(?:\D|$)`)
)

// shellScript reports whether a file holds shell commands.
func shellScript(name, text string) bool {
	line, _, _ := strings.Cut(text, "\n")
	switch filepath.Ext(name) {
	case ".sh", ".bash", ".zsh":
		return true
	}
	return strings.HasPrefix(line, "#!") && reShellRun.MatchString(line)
}

const (
	maxNested = 4 // scripts inside scripts
	maxPasses = 8 // variables that carry variables
	maxValue  = 8 << 10
)

// ownInShell finds the destinations in a shell command or script.
func (g *Gate) ownInShell(command string) []target { return g.ownInNested(command, 0) }

func (g *Gate) ownInNested(command string, depth int) []target {
	f := g.newOwnFound()
	if len(f.ports) == 0 {
		return nil
	}
	if depth > maxNested {
		f.text(command)
		return f.out
	}
	command, docs := hereDocs(command)
	for _, d := range docs {
		switch {
		case reStdin.MatchString(d.intro) || g.runsElsewhere(d.intro):
		case reShellRun.MatchString(d.intro) || shellScript("", d.body):
			f.out = append(f.out, g.ownInNested(d.body, depth+1)...)
		default:
			f.out = append(f.out, g.ownInScript(d.body)...)
		}
	}

	var kept [][]string
	sent := map[string]bool{} // variables that went out as data
	for _, words := range shellCommands(command) {
		program, at := programOf(words)
		if at >= 0 && interpreters[program] {
			for i := at + 1; i+1 < len(words); i++ {
				inline := words[i] == "-c" || words[i] == "-e" || shells[program] && strings.HasPrefix(words[i], "-") && strings.HasSuffix(words[i], "c")
				if !inline {
					continue
				}
				if shells[program] {
					f.out = append(f.out, g.ownInNested(words[i+1], depth+1)...)
				} else {
					f.out = append(f.out, g.ownInScript(words[i+1])...)
				}
				words = append(words[:i:i], words[i+2:]...)
				break
			}
		}
		if at >= 0 {
			if far := remoteCommand(words[at:]); far > 0 && !g.ownHost(words[at+far-1]) {
				words = words[:at+far]
			}
		}
		words, data := splitSent(program, at, words)
		noteVars(sent, data)
		kept = append(kept, words)
	}
	kept = withoutSentVars(kept, sent, reFeeds.MatchString(command))

	var all strings.Builder
	for _, words := range kept {
		line := strings.Join(words, " ")
		f.text(line)
		f.plainHosts(words)
		all.WriteString(line)
		all.WriteByte('\n')
	}
	// HOST=…; PORT=…; tool "$HOST" "$PORT"
	text := all.String()
	ports, found := f.givenPorts(rePortIs, text)
	for _, h := range reHostIs.FindAllStringSubmatch(text, -1) {
		for _, port := range ports {
			f.add(h[2], port)
		}
		if !found && strings.EqualFold(h[1], "pghost") {
			f.add(h[2], pgPort)
		}
	}
	return f.out
}

// plainHosts adds the hosts of a tool that takes the port in an option. Only ports
// written out count: a sweep over a range is how a host is scanned, and the host may
// well be a target.
func (f *ownFound) plainHosts(words []string) {
	program, at := programOf(words)
	tool, ok := portTools[program]
	if !ok {
		return
	}
	var hosts, ports []string
	args := words[at+1:]
	for i := 0; i < len(args); i++ {
		w := args[i]
		flag, value, joined := strings.Cut(w, "=")
		switch {
		case tool.port[w]:
			if i++; i < len(args) {
				ports = append(ports, args[i])
			}
		case joined && tool.port[flag]:
			ports = append(ports, value)
		case len(w) > 2 && tool.port[w[:2]] && w[2] >= '0' && w[2] <= '9': // -p8787
			ports = append(ports, w[2:])
		case tool.value[w]:
			i++
		case w == "<" || w == ">":
			i++
		case strings.HasPrefix(w, "-"):
		case reDigits.MatchString(w):
			if tool.port == nil {
				ports = append(ports, w) // nc -v host -w 3 8787
			}
		case !tool.first || len(hosts) == 0:
			hosts = append(hosts, w)
		}
	}
	for _, h := range hosts {
		if _, rest, ok := strings.Cut(h, "://"); ok {
			h, _, _ = strings.Cut(rest, "/")
		}
		h, _ = splitPort(h[strings.LastIndex(h, "@")+1:])
		for _, list := range ports {
			for _, p := range strings.Split(list, ",") {
				port, err := strconv.Atoi(p[strings.LastIndex(p, ":")+1:]) // T:8787
				if err == nil {
					f.add(h, port)
				}
			}
		}
	}
}

// remoteCommand returns the index after the host in the words of an ssh call, where
// the command for the other machine starts, or 0.
func remoteCommand(words []string) int {
	if path.Base(words[0]) != "ssh" {
		return 0
	}
	for i := 1; i < len(words); i++ {
		switch {
		case sshClient.port[words[i]] || sshClient.value[words[i]]:
			i++
		case !strings.HasPrefix(words[i], "-"):
			return i + 1
		}
	}
	return 0
}

// ownHost reports whether an ssh destination is a machine ARTEX's services run on.
func (g *Gate) ownHost(login string) bool {
	host := normalName(login[strings.LastIndex(login, "@")+1:])
	t, _ := hostTarget(host)
	if a, ok := t.span.single(); ok && thisMachine(a, localAddresses()) || localName(host) {
		return true
	}
	for _, e := range g.ownEndpoints() {
		if host == normalName(e.Host) {
			return true
		}
	}
	return false
}

// runsElsewhere reports whether a command line hands its input to another machine.
func (g *Gate) runsElsewhere(line string) bool {
	for _, words := range shellCommands(line) {
		if _, at := programOf(words); at >= 0 {
			if far := remoteCommand(words[at:]); far > 0 {
				return !g.ownHost(words[at+far-1])
			}
		}
	}
	return false
}

type hereDoc struct{ intro, body string }

// hereDocs takes the here-documents out of a command.
func hereDocs(command string) (string, []hereDoc) {
	if !strings.Contains(command, "<<") {
		return command, nil
	}
	var kept strings.Builder
	var docs []hereDoc
	var body strings.Builder
	end := ""
	finish := func() {
		docs[len(docs)-1].body = body.String()
		body.Reset()
		end = ""
	}
	for _, line := range strings.Split(command, "\n") {
		if end != "" {
			if strings.TrimSpace(line) == end {
				finish()
			} else {
				body.WriteString(line)
				body.WriteByte('\n')
			}
			continue
		}
		if m := reHereDoc.FindStringSubmatch(line); m != nil {
			end = m[1]
			docs = append(docs, hereDoc{intro: line})
		}
		kept.WriteString(line)
		kept.WriteByte('\n')
	}
	if end != "" {
		finish()
	}
	return kept.String(), docs
}

// splitSent separates the words of a command from the request data among them.
func splitSent(program string, at int, words []string) (kept, data []string) {
	httpie := program == "http" || program == "https" || program == "xh"
	flags := sentFlags[program]
	if at < 0 || flags == nil && !httpie {
		return words, nil
	}
	kept = append(kept, words[:at+1]...)
	drop := func(value string) {
		if strings.Contains(value, "$(") || strings.Contains(value, "`") {
			kept = append(kept, value) // a command of its own
			return
		}
		data = append(data, value)
	}
	for i := at + 1; i < len(words); i++ {
		w := words[i]
		flag, value, joined := strings.Cut(w, "=")
		next := i+1 < len(words)
		switch {
		case httpie && httpieItem.MatchString(w):
			drop(w)
		case !strings.HasPrefix(w, "-") || len(w) < 2:
			kept = append(kept, w)
		case flags[w]:
			if i++; next {
				drop(words[i])
			}
		case joined && flags[flag]:
			drop(value)
		case w[1] != '-' && program == "curl":
			j := strings.IndexAny(w[1:], curlValueFlags) + 1
			if j == 0 || !flags["-"+w[j:j+1]] {
				kept = append(kept, w)
			} else if j+1 < len(w) {
				drop(w[j+1:]) // -d'{"a":1}'
			} else if i++; next {
				drop(words[i]) // -sd '{"a":1}'
			}
		case w[1] != '-' && len(w) > 2 && flags[w[:2]] && !strings.HasPrefix(w, "-header") && !strings.HasPrefix(w, "-body"):
			drop(w[2:])
		default:
			kept = append(kept, w)
		}
	}
	return kept, data
}

func noteVars(names map[string]bool, words []string) {
	for _, w := range words {
		for _, m := range reShellVar.FindAllStringSubmatch(w, -1) {
			names[m[1]] = true
		}
	}
}

// withoutSentVars drops the values of variables that were only sent as data:
// P='{"u":"http://localhost"}'; curl -d "$P" … Printing one is no other use, unless
// the command feeds what it prints to a program (feeds).
func withoutSentVars(commands [][]string, sent map[string]bool, feeds bool) [][]string {
	for pass, again := 0, len(sent) > 0; again && pass < maxPasses; pass++ {
		again = false
		used := map[string]bool{}
		for _, words := range commands {
			if program, _ := programOf(words); feeds || program != "echo" && program != "printf" {
				noteVars(used, words)
			}
		}
		for n, words := range commands {
			if len(words) > 3 && words[0] == "for" && words[2] == "in" && sent[words[1]] && !used[words[1]] {
				noteVars(sent, words[3:])
				commands[n], again = words[:3], true
				continue
			}
			for i, w := range words {
				name, value, ok := strings.Cut(w, "=")
				if ok && value != "" && sent[name] && !used[name] && !strings.Contains(value, "$(") && !strings.Contains(value, "`") {
					noteVars(sent, []string{value})
					words[i], again = name+"=", true
				}
			}
		}
	}
	return commands
}

const sentNames = `(?:data|json|params|files|headers|cookies|body|content|auth)`

var (
	// post(url, data={…}), fetch(url, {body: …})
	reSentArg = regexp.MustCompile(`[(,{]\s*` + sentNames + `\s*[=:]`)
	// What these are given ends up inside a request or on the screen.
	reSentCall = regexp.MustCompile(`\b(?:dumps|stringify|urlencode|quote|quote_plus|encodeURIComponent|sendall|sendto|send|fill)\s*\(`)
	rePrint    = regexp.MustCompile(`\b(?:print|log|info|debug|warn|warning|error)\s*\(`)
	rePost     = regexp.MustCompile(`\.(?:post|put|patch)\s*\(`)
	reKeyword  = regexp.MustCompile(`^\s*\w+\s*=[^=]`)
	// A call that goes out itself is not data, wherever it stands.
	reGoesOut = regexp.MustCompile(`(?i)\b(?:get|post|put|patch|delete|head|options|request|urlopen|urlretrieve|fetch|goto|open|connect|create_connection|system|run|popen|check_output|call|exec|spawn)\s*\(`)
	reSet     = regexp.MustCompile(`(?m)(?:^|;)[ \t]*(?:(?:const|let|var)\s+)?(\w+)\s*=`)
	reEach    = regexp.MustCompile(`\bfor\b\s*\(?\s*(?:(?:const|let|var)\s+)?[(\[]?([\w \t,]+?)[)\]]?\s+(?:in|of)\s`)
	reIdent   = regexp.MustCompile(`[A-Za-z_]\w*`)
)

// withoutSent blanks what a script sends as request data: the arguments that carry a
// body, a header or a query, and the variables used for nothing else. A longer text
// than people write by hand is left as it is.
func withoutSent(code string) string {
	if len(code) > maxArgBytes {
		return code
	}
	out := []byte(code)
	sent := map[string]bool{}
	blank := func(from, to int, names bool) bool {
		part := string(out[from:to])
		if reGoesOut.MatchString(part) {
			return false
		}
		if names {
			for _, n := range reIdent.FindAllString(part, -1) {
				sent[n] = true
			}
		}
		for i := from; i < to; i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
		return true
	}
	arguments := func(at int, names bool) {
		for at < len(code) {
			end := valueEnd(code, at, false)
			blank(at, end, names)
			if end >= len(code) || code[end] != ',' {
				return
			}
			at = end + 1
		}
	}
	for _, at := range reSentArg.FindAllStringIndex(code, -1) {
		if blank(at[1], valueEnd(code, at[1], false), true) {
			blank(at[0]+1, at[1], false) // headers=headers uses the variable once
		}
	}
	for _, at := range reSentCall.FindAllStringIndex(code, -1) {
		if strings.HasPrefix(code[at[0]:], "sendto") {
			blank(at[1], valueEnd(code, at[1], false), true) // the address comes after the data
			continue
		}
		arguments(at[1], true)
	}
	for _, at := range rePost.FindAllStringIndex(code, -1) {
		first := valueEnd(code, at[1], false)
		if first < len(code) && code[first] == ',' && !reKeyword.MatchString(code[first+1:]) {
			blank(first+1, valueEnd(code, first+1, false), true)
		}
	}
	for _, at := range rePrint.FindAllStringIndex(code, -1) {
		arguments(at[1], false)
	}
	if len(sent) == 0 {
		return string(out)
	}

	type binding struct {
		names    []string
		from, to int
	}
	var bindings []binding
	bound := map[string]int{} // how often a name is written where it gets its value
	bind := func(re *regexp.Regexp, loop bool) {
		for _, at := range re.FindAllStringSubmatchIndex(code, -1) {
			if !loop && at[1] < len(code) && code[at[1]] == '=' {
				continue // ==
			}
			names := reIdent.FindAllString(code[at[2]:at[3]], -1)
			for _, n := range names {
				bound[n]++
			}
			bindings = append(bindings, binding{names, at[1], valueEnd(code, at[1], loop)})
		}
	}
	bind(reSet, false)
	bind(reEach, true)
	for pass, again := 0, true; again && pass < maxPasses; pass++ {
		again = false
		seen := map[string]int{}
		for _, n := range reIdent.FindAllString(string(out), -1) {
			seen[n]++
		}
		for i, b := range bindings {
			carries, used := false, b.from >= b.to
			for _, n := range b.names {
				carries = carries || sent[n]
				used = used || seen[n] > bound[n]
			}
			if carries && !used && blank(b.from, b.to, true) {
				bindings[i].to, again = b.from, true
			}
		}
	}
	return string(out)
}

// valueEnd returns where the expression at i ends: at the comma, the closing bracket
// or the end of the line that is not inside brackets or quotes of its own. The list of
// a Python loop also ends at the colon. It looks no further than maxValue.
func valueEnd(s string, i int, loop bool) int {
	s = s[:min(len(s), i+maxValue)]
	depth := 0
	for started := false; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\'', '`':
			i = stringEnd(s, i)
			started = true
		case '(', '[', '{':
			depth++
			started = true
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ',', ';':
			if depth == 0 {
				return i
			}
		case ':':
			if depth == 0 && loop {
				return i
			}
		case '\n':
			if depth == 0 && started {
				return i
			}
		case ' ', '\t', '\r':
		default:
			started = true
		}
	}
	return len(s)
}

// stringEnd returns the index of the quote that closes the string opened at i, or the
// last index of an unterminated one.
func stringEnd(s string, i int) int {
	quote := s[i : i+1]
	if strings.HasPrefix(s[i:], strings.Repeat(quote, 3)) {
		if end := strings.Index(s[i+3:], strings.Repeat(quote, 3)); end >= 0 {
			return i + 3 + end + 2
		}
		return len(s) - 1
	}
	for j := i + 1; j < len(s); j++ {
		switch {
		case s[j] == '\\':
			j++
		case s[j] == quote[0]:
			return j
		case s[j] == '\n' && quote != "`":
			return j - 1 // an apostrophe in a comment
		}
	}
	return len(s) - 1
}

// withoutTyped drops what a browser tool types into a page or sends from it.
func withoutTyped(key string, value any) any {
	switch v := value.(type) {
	case string:
		if key == "function" || key == "code" || key == "expression" || key == "script" {
			return withoutSent(v)
		}
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = withoutTyped(key, item)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, item := range v {
			if k != "text" && k != "value" {
				out[k] = withoutTyped(k, item)
			}
		}
		return out
	}
	return value
}
