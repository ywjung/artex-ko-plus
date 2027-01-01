package hunting

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/investigation"
)

const loggedFieldsListed = 80 // fields reported

var (
	// loggedName is a field ValidateDesign lets a design ask for, except those
	// the log platform adds under a leading underscore.
	loggedName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,99}$`)
	// platformName is what a search result row holds besides the record itself.
	platformName = regexp.MustCompile(`^(index|sourcetype|punct|linecount|timestartpos|timeendpos|splunk_server.*|date_.*)$`)
)

// original is a record's own fields, parsed once for any number of lookups. A
// search result row can hold the logged line as text besides what was
// extracted from it.
type original struct{ row, line map[string]any }

func parseOriginal(event investigation.Event) (out original) {
	if json.Unmarshal([]byte(event.Raw), &out.row) == nil {
		if line, ok := out.row["_raw"].(string); ok {
			_ = json.Unmarshal([]byte(line), &out.line)
		}
	}
	return out
}

func (o original) present(name string) bool {
	value, ok := rawLookup(o.row, name)
	if !ok {
		value, ok = rawLookup(o.line, name)
	}
	return ok && scalarPresent(value)
}

// names lists what present can find, nested fields by their dotted path.
func (o original) names() map[string]bool {
	out := map[string]bool{}
	var walk func(prefix string, fields map[string]any)
	walk = func(prefix string, fields map[string]any) {
		for key, value := range fields {
			if nested, ok := value.(map[string]any); ok {
				walk(prefix+key+".", nested)
			} else if name := prefix + key; loggedName.MatchString(name) {
				out[name] = true
			}
		}
	}
	walk("", o.row)
	for name := range out {
		if platformName.MatchString(name) {
			delete(out, name)
		}
	}
	walk("", o.line)
	return out
}

// logOf names the log a record was kept in: its sourcetype, or else its index
// without the date or number it rolls over with, and the kind of record.
func logOf(event investigation.Event) string {
	var source []string // file, sourcetype, source, host, index
	name := ""
	if json.Unmarshal([]byte(event.Source), &source) == nil && len(source) > 4 {
		if name = source[1]; name == "" {
			name = strings.TrimRight(source[4], "0123456789.-_")
		}
	}
	return name + "\n" + event.EventKind
}

// fieldWitnesses returns the records that show which fields the logs keep for
// outside requests. ARTEX's own requests are never evidence, but they do show
// what a log records, for a log that holds outside requests too. When nobody
// else left a record, they are all there is to go by.
func fieldWitnesses(events []investigation.Event) []investigation.Event {
	logs := map[string]bool{}
	for _, event := range events {
		if !event.KnownARTEX {
			logs[logOf(event)] = true
		}
	}
	if len(logs) == 0 {
		return events
	}
	return slices.DeleteFunc(slices.Clone(events), func(event investigation.Event) bool { return event.KnownARTEX && !logs[logOf(event)] })
}

// LoggedFields counts in how many of the collected records each field has a
// value, by the names a design may ask for and by the rules Verify accepts a
// field with. It is nil when there is no record to go by.
func LoggedFields(collection investigation.Collection) *investigation.LoggedFields {
	witnesses := fieldWitnesses(collection.Events)
	if len(witnesses) == 0 {
		return nil
	}
	common := map[string]bool{} // reported by these names, whatever the logs call them
	mapped := map[string]bool{}
	counts := map[string]int{}
	for _, event := range witnesses {
		for _, field := range canonicalFields(event, collection.Mapping) {
			common[field.name], mapped[field.mapped] = true, true
			if field.present {
				counts[field.name]++
			}
		}
		record := parseOriginal(event)
		for name := range record.names() {
			if !common[name] && !mapped[name] && record.present(name) {
				counts[name]++
			}
		}
	}
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int {
		if common[a] != common[b] {
			if common[a] {
				return -1
			}
			return 1
		}
		return cmp.Or(counts[b]-counts[a], cmp.Compare(a, b))
	})
	out := &investigation.LoggedFields{Records: len(witnesses), Fields: map[string]int{}, LeftOut: max(0, len(names)-loggedFieldsListed)}
	for _, name := range names[:min(len(names), loggedFieldsListed)] {
		out.Fields[name] = counts[name]
	}
	return out
}
