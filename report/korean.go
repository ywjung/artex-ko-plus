package report

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	hanRun     = regexp.MustCompile(`\p{Han}+`)
	mdLead     = regexp.MustCompile(`^[ \t]*(?:#{1,6}[ \t]+|[-*+>][ \t]+|[0-9]+[.)][ \t]+)*`)
	mdSpan     = regexp.MustCompile("``[^`].*?``|`[^`]+`")
	mdQuote    = regexp.MustCompile(`"[^"]*"|'[^']*'|“[^”]*”|‘[^’]*’|「[^」]*」`)
	hangul     = regexp.MustCompile(`\p{Hangul}`)
	webAddress = regexp.MustCompile(`https?://[^\s<>()\p{Hangul}\p{Han}]+`)
	// A run of ASCII with a digit or one of _/@= in it: a number, a version, a
	// hash, a path, an account, name=value.
	asciiName = regexp.MustCompile(`[!-~]*[0-9_/@=][!-~]*`)
	mdMark    = regexp.MustCompile(`\*\*|\|`)
)

// InKorean has the Chinese words the report agent's model left in a detail
// report put into Korean by fix, one line at a time. What quotes the target
// stays: code blocks, `code`, and Chinese alone between quotation marks. An
// answer is taken only if it has less Chinese and the same quotes, addresses,
// numbers and marks as the line; after two that do not, the line stays as it
// is. It gives the report, how many lines it changed and how many still hold
// Chinese.
func InKorean(text string, fix func(line string) string) (out string, fixed, left int) {
	text = koreanSections(text)
	lines := strings.Split(text, "\n")
	code, _ := fencedLines(lines)
	for i, line := range lines {
		if code[i] || chinese(line) == 0 {
			continue
		}
		lead := mdLead.FindString(line)
		body := strings.TrimSpace(line[len(lead):])
		for range 2 {
			if answer := strings.TrimSpace(fix(body)); sameLine(body, answer) {
				lines[i] = lead + answer
				fixed++
				break
			}
		}
		if chinese(lines[i]) > 0 {
			left++
		}
	}
	return strings.Join(lines, "\n"), fixed, left
}

// chinese counts a line's Chinese words outside its quotes.
func chinese(line string) int {
	_, line = quotes(line)
	return len(hanRun.FindAllString(line, -1))
}

// quotes takes the `code` and the Chinese quotations out of a line. Words that
// are Korean in part are the report's own, quotation marks or not.
func quotes(line string) (found []string, rest string) {
	take := func(part string) string {
		found = append(found, part)
		return " "
	}
	line = mdSpan.ReplaceAllStringFunc(line, take)
	return found, mdQuote.ReplaceAllStringFunc(line, func(part string) string {
		if hanRun.MatchString(part) && !hangul.MatchString(part) {
			return take(part)
		}
		return part
	})
}

func sameLine(line, answer string) bool {
	was, is := utf8.RuneCountInString(line), utf8.RuneCountInString(answer)
	return answer != "" && !strings.Contains(answer, "\n") && is*2 >= was && is <= was*2+20 &&
		chinese(answer) < chinese(line) && slices.Equal(fixedParts(line), fixedParts(answer))
}

// fixedParts are what a change of words leaves alone, in sorted order: Korean
// may put them in another one.
func fixedParts(line string) []string {
	parts, line := quotes(line)
	take := func(re *regexp.Regexp) {
		line = re.ReplaceAllStringFunc(line, func(part string) string {
			parts = append(parts, part)
			return " "
		})
	}
	take(webAddress)
	take(mdMark)
	for _, name := range asciiName.FindAllString(line, -1) {
		if name = strings.Trim(name, `.,:;!?'"()[]{}<>~*-`); name != "" {
			parts = append(parts, name)
		}
	}
	slices.Sort(parts)
	return parts
}
