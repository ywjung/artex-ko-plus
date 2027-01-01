package investigation

import (
	"encoding/json"
	"strings"
	"testing"
)

func quoted(text string) string { b, _ := json.Marshal(text); return string(b) }

// An AI reads within a budget, and as text within text each quote of a log line takes more
// room with every layer. What the record says has to stay as it is.
func TestOriginalIsGivenWithoutItsWrapping(t *testing.T) {
	line := `{"uri":"/a/%2e%2e/b?x=1&y=2","bytes":12345678901234567890,"ratio":1.10,"uri":"again","agent":"{\"a\":1}"}`
	document := `{"path":"/a/%2e%2e/b","path_norm":"/b","path_sql":"/a/%2e%2e/b","query":"x=1&y=2","query_norm":"x=1&y=2","message":` + quoted(line) + `,"event":{"kind":"web"}}`
	for _, test := range []struct{ name, raw, want string }{
		{"a search engine's record", `{"_id":"7","_raw":` + quoted(document) + `,"index":"web"}`,
			`{"_id":"7","_raw":{"path":"/a/%2e%2e/b","path_norm":"/b","query":"x=1&y=2","message":` + line + `,"event":{"kind":"web"}},"index":"web"}`},
		{"a line of JSON", line, line},
		{"derived from a field that is not there", `{"path_norm":"/b"}`, `{"path_norm":"/b"}`},
		{"a message that is text", `{"message":"{ok} GET /"}`, `{"message":"{ok} GET /"}`},
		{"a message with more behind the object", `{"message":"{\"a\":1} GET /"}`, `{"message":"{\"a\":1} GET /"}`},
	} {
		content, size := Original(test.raw)
		got, isJSON := content.(json.RawMessage)
		if !isJSON || string(got) != test.want || size != len(test.want) {
			t.Errorf("%s: %d bytes\n got %s\nwant %s", test.name, size, got, test.want)
		}
	}
	for _, raw := range []string{"", `203.0.113.24 - - "GET /a HTTP/1.1" 200 12`, `["a"]`, `{"a":1} x`, `{"a":`, `{"a" 1}`} {
		if content, size := Original(raw); content != raw || size != len(raw) {
			t.Errorf("%q became %v (%d bytes)", raw, content, size)
		}
	}
	// Nobody wraps a record a hundred times but to keep a reader busy.
	deep := `{"a":1}`
	for range 12 {
		deep = `{"message":` + quoted(deep) + `}`
	}
	if content, _ := Original(deep); !strings.Contains(string(content.(json.RawMessage)), `\\\"message\\\"`) {
		t.Errorf("unwrapped to the end: %.200s", content)
	}
}
