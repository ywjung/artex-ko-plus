package agent

import "strings"

// normalizeConfidence keeps a finding's reproduction strength to the two values the
// UI understands (observed | inferred); anything else (including empty) stays unset
// so the finding shows no marker rather than a made-up one. "reproduced"/"verified"
// and "guess"/"suspected" are accepted as the words a model tends to reach for.
func normalizeConfidence(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "observed", "reproduced", "verified", "confirmed":
		return "observed"
	case "inferred", "guess", "guessed", "suspected", "assumed", "theoretical":
		return "inferred"
	default:
		return ""
	}
}
