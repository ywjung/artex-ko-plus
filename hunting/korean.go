package hunting

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/investigation"
)

var (
	sentenceEnd = regexp.MustCompile(`[.!?。！？]+\s+|\n\s*`)
	spaced      = regexp.MustCompile(`\S+`)
	// Chinese and Japanese marks count as the ones they stand for.
	plainMarks = strings.NewReplacer("。", ".", "，", ",", "、", ",", "：", ":", "；", ";", "（", "(", "）", ")", "？", "?", "！", "!")
	// What a Chinese word denies, a Korean one has to deny: as a word of its own,
	// or as the first letter of one. Some Chinese words only look like a denial.
	hanDenial  = regexp.MustCompile(`[非不未无無没沒]`)
	hanNoDeny  = strings.NewReplacer("不同", "", "非常", "", "无论", "", "不断", "", "不斷", "")
	hanLacking = regexp.MustCompile(`[否缺]`)
	denial     = regexp.MustCompile(`아[니닌닐님닙]|않|없|못|모[르른를름릅]`)
	denialPart = regexp.MustCompile(`(?:^| )[비미불무부]|불[가능]`)
	korean     = regexp.MustCompile(`^[\p{Hangul}.,:;()?!'"]+$`)
)

// wordingTries is how often the same words are asked for. A local model copies a
// sentence or explains itself now and then instead of correcting it.
const wordingTries = 2

// InKorean has the words that the model left in another script, such as Chinese
// or Japanese, put into Korean by fix, one sentence at a time. It goes through
// what the model wrote of the design, the observations and the verdicts;
// records, references, field names and the research stay. So does a word that
// stands in a record the hunt read, in what a stage looked for, or in quotes.
//
// Of an answer only the places of those words are taken, each for itself, and
// only if the numbers, paths, Latin words, marks, denials and the words next to it
// are the same. A place without such an answer stays as it was. InKorean gives the
// number of sentences it has put right, and of those that still hold such a word.
func InKorean(result *Result, fix func(sentence string, words []string) string, quotes ...string) (fixed, left int) {
	for _, stage := range result.Design.Stages { // what the records were searched for
		quotes = append(quotes, slices.Concat(stage.PathContains, stage.EventKinds)...)
	}
	quoted := quotedWords(result.Investigation.Collections, quotes)
	done := map[string]string{} // the same sentence stands in several places
	for _, text := range result.written() {
		if words, _ := foreignWords(*text, quoted); len(words) == 0 {
			continue
		}
		var out strings.Builder
		for _, part := range sentences(*text) {
			sentence := strings.TrimSpace(part)
			words, _ := foreignWords(sentence, quoted)
			if len(words) == 0 {
				out.WriteString(part)
				continue
			}
			answer, known := done[sentence]
			if !known {
				answer = corrected(sentence, fix, quoted)
				done[sentence] = answer
				if words, _ = foreignWords(answer, quoted); len(words) == 0 {
					fixed++
				} else {
					left++
				}
			}
			out.WriteString(strings.Replace(part, sentence, answer, 1))
		}
		*text = out.String()
	}
	return fixed, left
}

// written is every text of the result that a model put into its own words.
func (r *Result) written() []*string {
	out := []*string{&r.Design.Title, &r.Design.Summary}
	list := func(texts []string) {
		for i := range texts {
			out = append(out, &texts[i])
		}
	}
	for i := range r.Design.Stages {
		stage := &r.Design.Stages[i]
		out = append(out, &stage.AttackDescription, &stage.DetectionQuestion, &stage.SuccessCriteria)
		list(stage.BenignAlternatives)
	}
	out = append(out, &r.Investigation.Summary)
	for i := range r.Investigation.Observations {
		seen := &r.Investigation.Observations[i]
		out = append(out, &seen.Summary)
		list(seen.Alternatives)
		list(seen.NextSteps)
	}
	list(r.Investigation.Gaps)
	list(r.Investigation.NextSteps)
	out = append(out, &r.Verification.Summary)
	for i := range r.Verification.Stages {
		verdict := &r.Verification.Stages[i]
		out = append(out, &verdict.Summary)
		list(verdict.Reasons)
		list(verdict.Alternatives)
		list(verdict.NextSteps)
	}
	list(r.Verification.Warnings)
	return out
}

// sentences cuts a text without losing a letter of it.
func sentences(text string) []string {
	out, at := []string{}, 0
	for _, end := range sentenceEnd.FindAllStringIndex(text, -1) {
		out = append(out, text[at:end[1]])
		at = end[1]
	}
	return append(out, text[at:])
}

// foreignLetter is a letter that no Korean text needs. Greek ones are units and
// symbols.
func foreignLetter(r rune) bool {
	if r < 0x250 {
		return false
	}
	if unicode.Is(unicode.Han, r) || r == 'ー' {
		return true
	}
	return (unicode.IsLetter(r) || unicode.IsMark(r)) && !unicode.In(r, unicode.Hangul, unicode.Latin, unicode.Greek, unicode.Common, unicode.Inherited)
}

// foreignWords are the runs of foreign letters in a text that quote nobody, and
// rest is the text without them.
func foreignWords(text string, quoted func(string) bool) (words []string, rest string) {
	var kept strings.Builder
	for text != "" {
		end := strings.IndexFunc(text, foreignLetter)
		if end < 0 {
			end = len(text)
		}
		kept.WriteString(text[:end])
		text = text[end:]
		if end = strings.IndexFunc(text, func(r rune) bool { return !foreignLetter(r) }); end < 0 {
			end = len(text)
		}
		if word := text[:end]; word != "" && quoted(word) {
			kept.WriteString(word)
		} else if word != "" {
			words = append(words, word)
		}
		text = text[end:]
	}
	return words, kept.String()
}

// quotedWords tells whether a word stands in an original of the hunt, however it
// is encoded there.
func quotedWords(collections []investigation.Collection, quotes []string) func(word string) bool {
	known, originals := map[string]bool{}, []string(nil)
	return func(word string) bool {
		if answer, ok := known[word]; ok {
			return answer
		}
		if originals == nil {
			for _, quote := range quotes {
				originals = append(originals, investigation.PlainText(quote))
			}
			for _, collection := range collections {
				for _, event := range collection.Events {
					originals = append(originals, investigation.PlainText(event.Raw))
				}
			}
		}
		plain := investigation.PlainText(word)
		known[word] = slices.ContainsFunc(originals, func(text string) bool { return strings.Contains(text, plain) })
		return known[word]
	}
}

// corrected asks for the whole sentence, and then for each place that stayed
// alone with the two words on either side: a short text is rarely copied.
func corrected(sentence string, fix func(string, []string) string, quoted func(string) bool) string {
	foreign := func(text string) []string {
		words, _ := foreignWords(text, quoted)
		return words
	}
	ask := func(text string) string {
		for range wordingTries {
			words := foreign(text)
			if len(words) == 0 {
				break
			}
			text = takeWording(text, fix(text, words), quoted)
		}
		return text
	}
	sentence = ask(sentence)
	// A place has another turn when a word next to it has changed since.
	asked := map[string]bool{}
	for range 2 * len(foreign(sentence)) {
		places := spaced.FindAllStringIndex(sentence, -1)
		for i := len(places) - 1; i >= 0; i-- {
			if len(foreign(sentence[places[i][0]:places[i][1]])) == 0 {
				continue
			}
			from, to := places[max(0, i-2)][0], places[min(len(places)-1, i+2)][1]
			if part := sentence[from:to]; !asked[part] {
				asked[part] = true
				sentence = sentence[:from] + ask(part) + sentence[to:]
				break
			}
		}
	}
	return sentence
}

// takeWording puts the answer's words into the text where the foreign ones
// stood, and leaves everything else of it. A model that explains itself ends with
// what it means, so the last line goes first, and what follows an arrow is looked
// at as well.
func takeWording(text, answer string, quoted func(string) bool) string {
	lines := strings.Split(answer, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		whole, arrow := lines[i], strings.Split(lines[i], "→")
		for _, line := range []string{whole, arrow[len(arrow)-1]} {
			if out := takeLine(text, line, quoted); out != text {
				return out
			}
		}
	}
	return text
}

func takeLine(text, answer string, quoted func(string) bool) string {
	if utf8.RuneCountInString(answer) > 3*utf8.RuneCountInString(text)+200 {
		return text
	}
	places, next := spaced.FindAllStringIndex(text, -1), strings.Fields(answer)
	words := make([]string, len(places))
	for i, place := range places {
		words[i] = text[place[0]:place[1]]
	}
	var out strings.Builder
	at := 0
	for _, change := range changes(words, next) {
		foreign := 0
		for _, word := range words[change.from:change.to] {
			if found, _ := foreignWords(word, quoted); len(found) > 0 {
				foreign++
			}
		}
		// A change elsewhere is the model's taste, which nobody asked for.
		if foreign == 0 || change.to-change.from > 3*foreign {
			continue
		}
		start, end := places[change.from][0], places[change.to-1][1]
		if is := strings.Join(next[change.newFrom:change.newTo], " "); sameMeaningParts(text[start:end], is, quoted) {
			out.WriteString(text[at:start] + is)
			at = end
		}
	}
	return out.String() + text[at:]
}

// sameMeaningParts compares what can be compared of some words and their
// correction: no foreign word is left, all numbers, paths, Latin words, marks and
// quotations are the same, the Korean words next to the foreign ones are still
// there, there is more Korean than before, if not too much, and it denies as much
// as before.
func sameMeaningParts(was, is string, quoted func(string) bool) bool {
	was, is = plainMarks.Replace(was), strings.Join(strings.Fields(plainMarks.Replace(is)), " ")
	words, rest := foreignWords(was, quoted)
	if left, _ := foreignWords(is, quoted); len(words) == 0 || len(left) > 0 {
		return false
	}
	split := func(text string) (fixed string, hangul int) {
		fixed = strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Hangul, r) {
				hangul++
				return -1
			}
			return r
		}, strings.Join(strings.Fields(text), ""))
		return fixed, hangul
	}
	wasFixed, wasHangul := split(rest)
	isFixed, isHangul := split(is)
	added, kept := addedWords(was, is, quoted)
	if !kept || wasFixed != isFixed || isHangul <= wasHangul || utf8.RuneCountInString(is) > 3*utf8.RuneCountInString(was)+12 {
		return false
	}
	chinese := hanNoDeny.Replace(strings.Join(words, " "))
	before, after := len(denial.FindAllString(rest, -1)), len(denial.FindAllString(is, -1))
	switch {
	case hanDenial.MatchString(chinese):
		return after > before || after == before && denialPart.MatchString(added)
	case hanLacking.MatchString(chinese) || strings.ContainsFunc(chinese, func(r rune) bool { return r != ' ' && !unicode.Is(unicode.Han, r) }):
		return after >= before
	}
	return after == before
}

// addedWords looks for the Korean that stood next to the foreign words in their
// correction, in the same order, and gives what is new there. What followed a
// foreign word without a space is mostly an ending, which changes with the word.
// So does the ending of a longer word of its own.
func addedWords(was, is string, quoted func(string) bool) (added string, kept bool) {
	at, from := 0, 0
	for _, word := range strings.Fields(was) {
		foreign, _ := foreignWords(word, quoted)
		if len(foreign) > 0 {
			word = word[:strings.Index(word, foreign[0])]
		} else if korean.MatchString(word) {
			if letters := []rune(word); len(letters) > 2 {
				word = string(letters[:len(letters)-2])
			}
		}
		if word == "" {
			continue
		}
		next := strings.Index(is[at:], word)
		if next < 0 {
			return "", false
		}
		if next += at; next > from {
			added += is[from:next] + " "
		}
		at = next + len(word)
		if from = at; len(foreign) == 0 {
			if end := strings.IndexByte(is[at:], ' '); end >= 0 {
				from += end
			} else {
				from = len(is)
			}
		}
	}
	return added + is[from:], true
}

// wordChange is a run of words that another one has taken the place of.
type wordChange struct{ from, to, newFrom, newTo int }

// changes are the places where two rows of words differ, by their longest common
// subsequence.
func changes(a, b []string) []wordChange {
	common := make([][]int, len(a)+1)
	for i := range common {
		common[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	out := []wordChange{}
	for i, j := 0, 0; i < len(a) || j < len(b); {
		if i < len(a) && j < len(b) && a[i] == b[j] {
			i, j = i+1, j+1
			continue
		}
		change := wordChange{from: i, newFrom: j}
		for (i < len(a) || j < len(b)) && (i == len(a) || j == len(b) || a[i] != b[j]) {
			if j == len(b) || i < len(a) && common[i+1][j] >= common[i][j+1] {
				i++
			} else {
				j++
			}
		}
		change.to, change.newTo = i, j
		out = append(out, change)
	}
	return out
}
