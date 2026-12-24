package agent

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// cweArg reads the class number of a finding the way models write it: as text, as a
// bare number, or as a list of either, of which the first number counts. unread is what
// was written when there is no number in it, so the caller can say so.
func cweArg(raw json.RawMessage) (cwe, unread string) {
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		items = []json.RawMessage{raw}
	}
	var written []string
	for _, item := range items {
		var s string
		if json.Unmarshal(item, &s) != nil {
			s = string(item) // 89
		}
		if cwe := db.NormalizeCWE(s); cwe != "" {
			return cwe, ""
		}
		if s = strings.TrimSpace(s); s != "" {
			written = append(written, s)
		}
	}
	return "", shortArg(strings.Join(written, ", "))
}

// cvssArg reads a finding's vector. unread is what was written when it is not one.
func cvssArg(raw json.RawMessage) (vector, unread string) {
	var s string
	if len(raw) == 0 || string(raw) == "null" {
		return "", ""
	}
	if json.Unmarshal(raw, &s) != nil {
		s = string(raw) // 9.8
	}
	vector, err := db.NormalizeCVSS(s)
	if err != nil {
		return "", shortArg(strings.TrimSpace(s))
	}
	return vector, ""
}

func shortArg(s string) string {
	if r := []rune(s); len(r) > 80 {
		return string(r[:80]) + "…"
	}
	return s
}
