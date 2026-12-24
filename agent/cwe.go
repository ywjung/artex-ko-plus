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
	unread = strings.Join(written, ", ")
	if r := []rune(unread); len(r) > 80 {
		unread = string(r[:80]) + "…"
	}
	return "", unread
}
