package investigation

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// The client chooses how to write a path and an access log keeps it: "." may
// come as %2e, as %252e, as IIS's %u002e, or as \x2e from a logger that does
// not print the byte. pathRepeat is what a server drops: "//" and "/./".
var (
	pathEscape = regexp.MustCompile(`(?i)[%\\]u[0-9a-f]{4}|\\x[0-9a-f]{2}|%[0-9a-f]{2}`)
	pathRepeat = regexp.MustCompile(`/(?:\.?/)+`)
	pathParams = regexp.MustCompile(`;[^/]*`)
	pathOrigin = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://[^/?#]*`)

	requestLine = regexp.MustCompile(`^[A-Za-z][A-Za-z-]+ +(.+?)(?: +HTTP/[0-9.]+)?$`)
	pathHole    = regexp.MustCompile(`/(?:\{\w+\}|:[A-Za-z_]\w*)`) // /basket/{id}, /basket/:id
)

const pathDecodes = 5 // how many times over a path may be encoded

// plainPath writes a logged path, or text to look for in one, as lower-case
// text with "/" between its parts. Bytes that are no UTF-8 become U+FFFD. It is
// not decoded when it is still encoded after pathDecodes rounds.
func plainPath(s string) (text string, decoded bool) {
	for range pathDecodes + 1 {
		next := pathEscape.ReplaceAllStringFunc(s, func(escape string) string {
			digits := strings.TrimLeft(escape, `%\uUxX`)
			code, _ := strconv.ParseUint(digits, 16, 32)
			if len(digits) == 4 {
				return string(rune(code))
			}
			return string([]byte{byte(code)})
		})
		if decoded = next == s; decoded {
			break
		}
		s = next
	}
	s = strings.ToLower(strings.ToValidUTF8(foldOverlong(s), "\uFFFD"))
	return strings.NewReplacer(`\`, "/", "+", " ").Replace(s), decoded
}

// foldOverlong reads the needlessly long forms some decoders accept, such as
// %c0%af for "/". UTF-8 forbids them, so they are no letter of their own.
func foldOverlong(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		size := 0
		switch {
		case s[i] == 0xc0 || s[i] == 0xc1:
			size = 2
		case s[i] == 0xe0 && i+1 < len(s) && s[i+1] < 0xa0:
			size = 3
		case s[i] == 0xf0 && i+1 < len(s) && s[i+1] < 0x90:
			size = 4
		}
		code := rune(s[i] & 0x1f) // only the first of two bytes holds a part of the letter
		if size != 2 {
			code = 0
		}
		whole := size > 0 && i+size <= len(s)
		for _, next := range []byte(s[i+1 : min(i+max(size, 1), len(s))]) {
			whole = whole && next&0xc0 == 0x80
			code = code<<6 | rune(next&0x3f)
		}
		if !whole {
			b.WriteByte(s[i])
			i++
			continue
		}
		b.WriteRune(code)
		i += size
	}
	return b.String()
}

// PlainText is a record the way TextContains reads it, for a caller that looks for
// many texts in the same records.
func PlainText(record string) string {
	text, _ := plainPath(record)
	return text
}

// TextContains reports whether a record shows one of the texts, whatever case,
// encoding or repeated separators it is written with.
func TextContains(record string, texts ...string) bool {
	plain, _ := plainPath(record)
	short := pathRepeat.ReplaceAllString(plain, "/")
	return slices.ContainsFunc(texts, func(text string) bool {
		text, _ = plainPath(text)
		return strings.Contains(plain, text) || strings.Contains(short, text)
	})
}

// written is what a logged path or a record counts as showing, in the letters that
// plainPath writes. It is made once for all the texts that are looked for.
type written struct {
	texts   []string
	decoded bool // no part of it stays encoded
	foreign bool // it has letters of another charset
}

func (w written) shows(text string) bool {
	if !w.decoded || w.foreign && beyondASCII(text) {
		return true
	}
	text, _ = plainPath(text)
	return slices.ContainsFunc(w.texts, func(t string) bool { return strings.Contains(t, text) })
}

// writtenPath adds the paths a server may have read. One that knows no parameters
// takes the ";" in "/admin/;/../users" for a name, so ".." is followed with and
// without them.
func writtenPath(logged string) written {
	plain, decoded := plainPath(logged)
	w := written{texts: []string{plain, pathRepeat.ReplaceAllString(plain, "/")}, decoded: decoded, foreign: strings.ContainsRune(plain, utf8.RuneError)}
	if !strings.Contains(plain, ";") && !strings.Contains(plain, "..") {
		return w
	}
	query := ""
	if end := strings.IndexAny(logged, "?#"); end >= 0 {
		logged, query = logged[:end], logged[end:]
	}
	whole, _ := plainPath(logged)
	query, _ = plainPath(query)
	bare := pathParams.ReplaceAllString(whole, "")
	for _, p := range []string{bare, climbed(bare), pathParams.ReplaceAllString(climbed(whole), "")} {
		w.texts = append(w.texts, p+query)
	}
	return w
}

// climbed is where a path leads once its ".." are followed.
func climbed(p string) string {
	if start := strings.IndexByte(p, '/'); start >= 0 {
		return path.Clean(p[start:]) // not into what is written in front of the path
	}
	return p
}

// writtenRecord is a whole record, which may hold paths in any place.
func writtenRecord(raw string) written {
	plain, _ := plainPath(raw)
	w := written{texts: []string{plain, pathRepeat.ReplaceAllString(plain, "/")}, decoded: true}
	if !strings.Contains(plain, ";") && !strings.Contains(plain, "..") {
		return w
	}
	for _, word := range strings.FieldsFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || r == '"' || r == '\'' }) {
		if strings.ContainsAny(word, `;%\`) || strings.Contains(word, "..") {
			w.texts = append(w.texts, writtenPath(word).texts[2:]...) // the first two are in the record as they are
		}
	}
	return w
}

// PathContains is TextContains for a logged path. Callers use it to say that
// something was not requested, so what cannot be compared counts too: a path
// that stays encoded, and letters of another charset when the text has letters
// outside ASCII. So does the path a server may have read in it: /admin/users in
// "/admin;x=1/users" and in "/admin/x/../users".
func PathContains(logged string, texts ...string) bool {
	return slices.ContainsFunc(texts, writtenPath(logged).shows)
}

// ShowsPath is PathContains for a record. One without a path has to show the
// text somewhere in its original.
//
// A text may be written as a pattern: "/search?q=", "/uploads/*.php",
// "/basket/{id}". A path field ends before its query and holds no "*", so the
// pieces are looked for, those behind the "?" in the original.
func (e Event) ShowsPath(texts ...string) bool {
	record := sync.OnceValue(func() written { return writtenRecord(e.Raw) })
	where := record
	if e.Path != "" {
		where = sync.OnceValue(func() written { return writtenPath(e.Path) })
	}
	return slices.ContainsFunc(texts, func(text string) bool {
		if where().shows(text) {
			return true
		}
		inPath, inQuery := patternPieces(text)
		return len(inPath)+len(inQuery) > 1 &&
			!slices.ContainsFunc(inPath, func(piece string) bool { return !where().shows(piece) }) &&
			!slices.ContainsFunc(inQuery, func(piece string) bool { return !record().shows(piece) })
	})
}

func patternPieces(text string) (inPath, inQuery []string) {
	before, query, found := strings.Cut(pathHole.ReplaceAllString(text, "/*"), "?")
	if found {
		inQuery = strings.Split(query, "*")
	}
	return strings.Split(before, "*"), inQuery
}

// UnderPath reports whether a logged request belongs to a path scope, however
// the client wrote it: a server may take "//admin", "/%61dmin", "/x/../admin"
// and "/admin;x=1" for "/admin". A request that starts inside the scope and
// climbs out of it belongs to it too. A path that cannot be read is neither
// inside nor outside.
func UnderPath(logged, prefix string) (under, readable bool) {
	prefix = scopePath(prefix)
	if prefix == "/" {
		return true, true
	}
	if logged == "" {
		return false, false
	}
	for _, logged := range requestPaths(logged) {
		text, decoded := plainPath("/" + logged)
		if !decoded || strings.ContainsRune(text, utf8.RuneError) && beyondASCII(prefix) {
			return false, false
		}
		text = pathRepeat.ReplaceAllString(text, "/")
		bare := pathParams.ReplaceAllString(text, "")
		under = under || slices.ContainsFunc([]string{text, bare, path.Clean(bare), pathParams.ReplaceAllString(path.Clean(text), "")}, func(p string) bool { return beneath(p, prefix) })
	}
	return under, true
}

// PathWithin reports whether one path scope lies inside another. Both are read
// the way UnderPath reads them, so /search/../admin is /admin and no part of
// /search.
func PathWithin(inner, outer string) bool { return beneath(scopePath(inner), scopePath(outer)) }

// scopePath is the path a scope names, "/" for one that names none.
func scopePath(prefix string) string {
	prefix, _ = plainPath("/" + prefix)
	return path.Clean(prefix)
}

func beneath(p, prefix string) bool {
	return prefix == "/" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

// requestPaths lists what a path field may hold, without the query: some logs
// put quotes around the path, keep the whole request line, or write the host in
// front of it.
func requestPaths(field string) []string {
	field = strings.Trim(field, " \t\"'")
	paths := []string{field}
	if line := requestLine.FindStringSubmatch(field); line != nil {
		paths = append(paths, line[1])
	}
	for i, p := range paths {
		p = pathOrigin.ReplaceAllString(p, "")
		if end := strings.IndexAny(p, "?#"); end >= 0 {
			p = p[:end]
		}
		paths[i] = p
		if host, rest, ok := strings.Cut(p, "/"); ok && strings.ContainsAny(host, ".:") {
			paths = append(paths, rest)
		}
	}
	return paths
}

func beyondASCII(text string) bool {
	text, _ = plainPath(text)
	return strings.ContainsFunc(text, func(r rune) bool { return r >= utf8.RuneSelf })
}

func pathEscaped(codes string) string { return `[%\\](?:25)*(?:u00|x)?(?:` + codes + `)` }

const pathOctet = `[%\\](?:25)*x?`

var (
	// pathPuzzle finds what a regular expression cannot follow and leaves it to
	// PathContains and UnderPath: an escape that is itself written in escapes
	// (%%32%65, %5cx2e, \x252e), a path encoded too many times over, and the long
	// forms foldOverlong reads.
	pathPuzzle = `(?:` + strings.Join([]string{
		`[%\\](?:25)*(?:[ux]?[0-9a-f]?|u[0-9a-f]{2,3})` + pathEscaped("3[0-9]|[46][1-6]|[57][58]"),
		pathEscaped("5c") + `(?:[ux]|` + pathEscaped("[57][58]") + `)`,
		`[%\\](?:25)*(?:u00|x)25`,
		`%(?:25){5}`,
		pathOctet + `(?:c[01]|e0` + pathOctet + `[89]|f0` + pathOctet + `8)`,
	}, "|") + `)`

	pathSeparator = `(?:[/\\]|` + pathEscaped("2f|5c") + `)`
	pathDot       = `(?:\.|` + pathEscaped("2e") + `)`
	pathSemicolon = `(?:;|` + pathEscaped("3b") + `)`
	pathSlashes   = pathSeparator + `(?:` + pathDot + `?` + pathSeparator + `)*`
	pathParam     = `(?:` + pathSemicolon + `[^/?#]*)?`

	// pathClimb finds a path with a part that a server leaves out, in a field or in
	// one of the words of a record.
	pathClimb = `(?:^[^?#]*|[\s"'][^?#\s"']*)` + pathSeparator + `(?:` + pathDot + `?` + pathSemicolon + `|` + pathDot + pathDot + `(?:` + pathSemicolon + `|` + pathSeparator + `|[?#]|$))`
	// pathForeign finds letters of another charset.
	pathForeign = "(?:\uFFFD|" + pathOctet + `[89a-f][0-9a-f])`
)

// spellings matches a letter of a plain path as a client may write it.
func spellings(c rune) string {
	switch {
	case c == '/':
		return pathSlashes
	case c == ' ':
		return `(?:[ +]|` + pathEscaped("20|2b") + `)`
	case c < utf8.RuneSelf:
		return fmt.Sprintf(`(?:%s|%s)`, regexp.QuoteMeta(string(c)), pathEscaped(fmt.Sprintf("%02x|%02x", c, unicode.ToUpper(c))))
	}
	forms := []string{regexp.QuoteMeta(string(c)), fmt.Sprintf(`[%%\\](?:25)*u%04x`, c)}
	for _, form := range []rune{c, unicode.ToUpper(c)} {
		octets := ""
		for _, octet := range []byte(string(form)) {
			octets += fmt.Sprintf(`%s%02x`, pathOctet, octet)
		}
		forms = append(forms, octets)
	}
	return `(?:` + strings.Join(forms, "|") + `)`
}

// PathPattern is a regular expression, the same in RE2 and PCRE, that finds the
// paths PathContains finds text in, and the originals TextContains does. A log
// platform that cannot decode a path narrows a search with it; ShowsPath then
// decides. Of a pattern, the longest piece is looked for.
func PathPattern(text string) string {
	if pieces, query := patternPieces(text); len(pieces)+len(query) > 1 {
		text = slices.MaxFunc(pieces, func(a, b string) int { return len(a) - len(b) })
	}
	text, decoded := plainPath(text)
	if !decoded || strings.ContainsRune(text, utf8.RuneError) {
		return `(?s).*`
	}
	var b strings.Builder
	b.WriteString(`(?i)` + pathPuzzle + `|` + pathClimb + `|`)
	if beyondASCII(text) {
		b.WriteString(pathForeign + `|`)
	}
	for _, c := range text {
		switch c {
		case '/':
			b.WriteString(pathParam)
		case '?', '#': // the path may end with a "/" that a server leaves out
			b.WriteString(pathParam + `(?:` + pathSlashes + pathDot + `?)?`)
		}
		b.WriteString(spellings(c))
	}
	return b.String()
}

// PrefixPattern is PathPattern for UnderPath: it finds every path that may lie
// in the scope, or that cannot be read, by the names in the scope and their
// order. A long scope is narrowed by its beginning only.
func PrefixPattern(prefix string) string {
	const inPath = `[^?#]*`
	prefix = scopePath(prefix)
	if prefix == "/" {
		return `(?s).*`
	}
	var b strings.Builder
	b.WriteString(`(?i)^` + inPath + pathPuzzle + `|`)
	if beyondASCII(prefix) {
		b.WriteString(`^` + inPath + pathForeign + `|`)
	}
	b.WriteString(`^[\s"']*(?:[a-z][a-z-]+ +)?(?:` + inPath + pathSeparator + `)?`)
	left := 200 // letters
	for i, name := range strings.Split(strings.Trim(prefix, "/"), "/") {
		if i > 0 {
			b.WriteString(`(?:` + pathSemicolon + `|` + pathSeparator + `)(?:` + inPath + pathSeparator + `)?`)
		}
		for _, c := range name {
			if left--; left < 0 {
				return b.String()
			}
			b.WriteString(spellings(c))
		}
	}
	return b.String() + `(?:$|[?#\s"']|` + pathSemicolon + `|` + pathSeparator + `)`
}
