package agent

import "testing"

// normalizeConfidence 는 모델이 보내는 재현 여부 표현을 observed|inferred 두 값으로만
// 정규화하고, 알 수 없거나 빈 값은 "지어내지 않고" 빈 문자열로 둔다(confidence.go 설계).
func TestNormalizeConfidence(t *testing.T) {
	cases := map[string]string{
		// observed 계열
		"observed":    "observed",
		"reproduced":  "observed",
		"verified":    "observed",
		"confirmed":   "observed",
		"OBSERVED":    "observed",
		"  observed ": "observed",
		// inferred 계열
		"inferred":    "inferred",
		"guess":       "inferred",
		"guessed":     "inferred",
		"suspected":   "inferred",
		"assumed":     "inferred",
		"theoretical": "inferred",
		// 모르는 값·빈 값은 지어내지 않고 빈 문자열
		"":      "",
		"maybe": "",
		"high":  "",
	}
	for in, want := range cases {
		if got := normalizeConfidence(in); got != want {
			t.Errorf("normalizeConfidence(%q) = %q, want %q", in, got, want)
		}
	}
}
