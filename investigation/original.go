package investigation

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
)

// Original is a stored original as an investigating AI is given it, and its size in bytes.
// One that is JSON is given as such, and so is the log line that a search engine's record
// holds as text. Everything it says stays, in its order; only what collection has derived
// from a field is left out where it repeats the field.
func Original(raw string) (content any, size int) {
	if object, ok := unwrapped([]byte(raw), 4); ok {
		return object, len(object)
	}
	return raw, len(raw)
}

// unwrapped is the object with the texts in it that are records themselves as objects, so
// many layers deep.
func unwrapped(object []byte, layers int) (json.RawMessage, bool) {
	type field struct {
		name  string
		value json.RawMessage
	}
	in := json.NewDecoder(bytes.NewReader(object))
	if start, err := in.Token(); err != nil || start != json.Delim('{') {
		return nil, false
	}
	var fields []field
	for in.More() {
		name, err := in.Token()
		if err != nil {
			return nil, false
		}
		f := field{name: name.(string)}
		if in.Decode(&f.value) != nil {
			return nil, false
		}
		var text string
		if (f.name == "_raw" || f.name == "message") && layers > 1 && json.Unmarshal(f.value, &text) == nil {
			if inner, ok := unwrapped([]byte(text), layers-1); ok {
				f.value = inner
			}
		}
		fields = append(fields, f)
	}
	if _, err := in.Token(); err != nil { // the closing brace
		return nil, false
	}
	if _, err := in.Token(); err != io.EOF {
		return nil, false
	}
	out := []byte{'{'}
	for _, f := range fields {
		base, derived := strings.CutSuffix(f.name, "_norm")
		if !derived {
			base, derived = strings.CutSuffix(f.name, "_sql")
		}
		if derived && slices.ContainsFunc(fields, func(of field) bool { return of.name == base && bytes.Equal(of.value, f.value) }) {
			continue
		}
		if len(out) > 1 {
			out = append(out, ',')
		}
		name, _ := json.Marshal(f.name)
		out = append(append(append(out, name...), ':'), f.value...)
	}
	return append(out, '}'), true
}
