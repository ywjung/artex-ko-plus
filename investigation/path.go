package investigation

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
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
	pathOrigin = regexp.MustCompile(`(?i)^https?://[^/?#]*`)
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

// PathContains is TextContains for a logged path. Callers use it to say that
// something was not requested, so what cannot be compared counts too: a path
// that stays encoded, and letters of another charset when the text has letters
// outside ASCII.
func PathContains(path string, texts ...string) bool {
	plain, decoded := plainPath(path)
	return !decoded || strings.ContainsRune(plain, utf8.RuneError) && slices.ContainsFunc(texts, beyondASCII) || TextContains(path, texts...)
}

// ShowsPath is PathContains for a record. One without a path has to show the
// text somewhere in its original.
func (e Event) ShowsPath(texts ...string) bool {
	if e.Path == "" {
		return TextContains(e.Raw, texts...)
	}
	return PathContains(e.Path, texts...)
}

// UnderPath reports whether a logged request belongs to a path scope, however
// the client wrote it: a server may take "//admin", "/%61dmin", "/x/../admin"
// and "/admin;x=1" for "/admin". A request that starts inside the scope and
// climbs out of it belongs to it too. A path that cannot be read is neither
// inside nor outside.
func UnderPath(logged, prefix string) (under, readable bool) {
	if strings.Trim(prefix, "/") == "" {
		return true, true
	}
	if logged == "" {
		return false, false
	}
	logged = pathOrigin.ReplaceAllString(logged, "")
	if end := strings.IndexAny(logged, "?#"); end >= 0 {
		logged = logged[:end]
	}
	text, decoded := plainPath("/" + logged)
	if !decoded || strings.ContainsRune(text, utf8.RuneError) && beyondASCII(prefix) {
		return false, false
	}
	prefix, _ = plainPath(prefix)
	prefix = path.Clean(prefix)
	text = pathRepeat.ReplaceAllString(text, "/")
	bare := pathParams.ReplaceAllString(text, "")
	return slices.ContainsFunc([]string{text, bare, path.Clean(bare)}, func(p string) bool {
		return p == prefix || strings.HasPrefix(p, prefix+"/")
	}), true
}

func beyondASCII(text string) bool {
	text, _ = plainPath(text)
	return strings.ContainsFunc(text, func(r rune) bool { return r >= utf8.RuneSelf })
}

// What a regular expression cannot follow is left to PathContains and UnderPath:
// an escape whose own digits are escaped (%%32%65), a path encoded too many
// times over, and the long forms foldOverlong reads.
const (
	pathOctet  = `[%\\](?:25)*x?`
	pathPuzzle = `(?:%(?:25)*[0-9a-f]?%(?:25)*[346][0-9a-f]|%(?:25){5}|` + pathOctet + `(?:c[01]|e0` + pathOctet + `[89]|f0` + pathOctet + `8))`
)

func pathEscaped(codes string) string { return `[%\\](?:25)*(?:u00|x)?(?:` + codes + `)` }

var pathSeparator = `(?:[/\\]|` + pathEscaped("2f|5c") + `)`

// spellings matches a letter of a plain path as a client may write it.
func spellings(c rune) string {
	switch {
	case c == '/':
		return pathSeparator + `(?:(?:\.|` + pathEscaped("2e") + `)?` + pathSeparator + `)*`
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
// paths TextContains finds text in. A log platform that cannot decode a path
// narrows a search with it; PathContains then decides.
func PathPattern(text string) string {
	text, decoded := plainPath(text)
	if !decoded || strings.ContainsRune(text, utf8.RuneError) {
		return `(?s).*`
	}
	var b strings.Builder
	b.WriteString(`(?i)` + pathPuzzle + `|`)
	for _, c := range text {
		b.WriteString(spellings(c))
	}
	return b.String()
}

// PrefixPattern is PathPattern for UnderPath: it finds every path that may lie
// in the scope, or that cannot be read, by the names in the scope and their
// order. A long scope is narrowed by its beginning only.
func PrefixPattern(prefix string) string {
	const inPath = `[^?#]*`
	if strings.Trim(prefix, "/") == "" {
		return `(?s).*`
	}
	prefix, _ = plainPath(prefix)
	var b strings.Builder
	b.WriteString(`(?i)^` + inPath + pathPuzzle + `|`)
	if beyondASCII(prefix) {
		b.WriteString(`^` + inPath + "(?:\uFFFD|" + pathOctet + `[89a-f][0-9a-f])|`)
	}
	b.WriteString(`^(?:` + inPath + pathSeparator + `)?`)
	left := 200 // letters
	for i, name := range strings.Split(strings.Trim(path.Clean(prefix), "/"), "/") {
		if i > 0 {
			b.WriteString(`(?:;|` + pathEscaped("3b") + `|` + pathSeparator + `)(?:` + inPath + pathSeparator + `)?`)
		}
		for _, c := range name {
			if left--; left < 0 {
				return b.String()
			}
			b.WriteString(spellings(c))
		}
	}
	return b.String() + `(?:$|[?#;]|` + pathEscaped("3b") + `|` + pathSeparator + `)`
}
