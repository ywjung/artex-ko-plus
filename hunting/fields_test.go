package hunting

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/investigation"
)

// What a design is told about a field and what Verify accepts as present must
// be the same thing, or a question is designed that no record can answer.
func TestLoggedFieldsCountsWhatVerifyAccepts(t *testing.T) {
	req := testRequest()
	in := testInvestigation(req)
	collection := in.Collections[0]
	collection.Mapping.Bytes = "response_bytes"
	base := collection.Events[0]
	collection.Events = nil
	size := int64(12)
	for i, raw := range []string{
		`{"path":"/a","user":"","empty":"","gone":null,"process":{"Image":"php","args":["a","b"]},"tags":["one"],"http.version":"1.1","ok":false}`,
		`{"path":"/b","process.Image":"sh","response_bytes":12,"nested":{"deep":{"value":3}},"objects":[{"a":1}],"1bad":"x"}`,
	} {
		row, _ := json.Marshal(map[string]any{"_id": fmt.Sprint(i), "index": "web-1", "sourcetype": "access", "date_hour": "3", "extracted": "x", "_raw": raw})
		e := base
		e.Ref, e.Raw = fmt.Sprintf("ref-%d", i), string(row)
		if i == 1 {
			e.Bytes = &size
		}
		collection.Events = append(collection.Events, e)
	}
	out := LoggedFields(collection)
	if out == nil || out.Records != 2 || out.LeftOut != 0 {
		t.Fatalf("%+v", out)
	}
	for name, count := range map[string]int{
		"timestamp": 2, "event_id": 2, "target": 2, "path": 2, "event_kind": 2, "bytes": 1,
		"process.Image": 2, "tags": 1, "http.version": 1, "ok": 1, "nested.deep.value": 1, "extracted": 2,
	} {
		if out.Fields[name] != count {
			t.Errorf("%s: %d, want %d", name, out.Fields[name], count)
		}
	}
	for _, name := range []string{"user", "empty", "gone", "process", "process.args", "objects", "1bad", "response_bytes", "_id", "index", "date_hour"} {
		if n, ok := out.Fields[name]; ok {
			t.Errorf("%s is listed with %d", name, n)
		}
	}
	for name, count := range out.Fields {
		present := 0
		for _, e := range collection.Events {
			if fieldPresent(e, collection.Mapping, name) {
				present++
			}
		}
		if present != count {
			t.Errorf("%s: %d records, Verify finds %d", name, count, present)
		}
	}
	collection.Events = nil
	if LoggedFields(collection) != nil {
		t.Error("no records, yet a list of fields")
	}
}

// A wide log must not push out the fields every design needs, and the design
// has to know that the list is not whole.
func TestLoggedFieldsSaysWhatItLeavesOut(t *testing.T) {
	collection := testInvestigation(testRequest()).Collections[0]
	wide := map[string]any{"rare": "x"}
	for i := range 100 {
		wide[fmt.Sprintf("a%03d", i)] = "x"
	}
	first := collection.Events[0]
	raw, _ := json.Marshal(wide)
	first.Raw = string(raw)
	delete(wide, "rare")
	raw, _ = json.Marshal(wide)
	second := first
	second.Ref, second.Path, second.Raw = "sha256:source:2", "", string(raw)
	collection.Events = []investigation.Event{first, second}
	out := LoggedFields(collection)
	if len(out.Fields) != loggedFieldsListed || out.Fields["path"] != 1 || out.Fields["target"] != 2 || out.Fields["rare"] != 0 {
		t.Fatalf("%d fields: %v", len(out.Fields), out.Fields)
	}
	if total := 101 + 5; out.LeftOut != total-loggedFieldsListed { // timestamp, event_id, target, path, event_kind
		t.Fatalf("left out %d of %d", out.LeftOut, total)
	}
}

// What ARTEX's own requests leave in a log that holds nobody else's says
// nothing about the logs outside requests are kept in.
func TestLoggedFieldsIgnoresLogsWithoutOutsideRecords(t *testing.T) {
	collection := testInvestigation(testRequest()).Collections[0]
	own := collection.Events[0]
	own.Ref, own.KnownARTEX, own.EventKind, own.Raw = "sha256:source:2", true, "audit", `{"body_fields":"email=a@lab.example"}`
	collection.Events = append(collection.Events, own)
	if out := LoggedFields(collection); out.Records != 1 || out.Fields["body_fields"] != 0 {
		t.Fatalf("%+v", out)
	}
	// With nobody else's records at all, they are all there is to go by.
	collection.Events = []investigation.Event{own}
	if out := LoggedFields(collection); out.Records != 1 || out.Fields["body_fields"] != 1 {
		t.Fatalf("%+v", out)
	}
}
