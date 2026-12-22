package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

func TestSIEMTriageValues(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	valid := func() siemTriageRequest {
		var in siemTriageRequest
		in.Status, in.Verdict, in.Note = securitysource.TriageClosed, "false_positive", "  사내 점검  "
		in.Groups = append(in.Groups, siemTriageGroupInput{"SQL injection attempt", "10.0.0.7", now.Add(-time.Minute)})
		return in
	}
	groups, note, msg := siemTriageValues(valid(), now)
	if msg != "" || note != "사내 점검" || len(groups) != 1 || groups[0].SourceIP != "10.0.0.7" {
		t.Fatalf("valid save: %+v %q %q", groups, note, msg)
	}
	in := valid()
	in.Status, in.Verdict, in.Note = securitysource.TriageInProgress, "", "첫 줄\n둘째 줄"
	in.Groups[0].SourceIP = "" // documents without a source address
	if _, _, msg := siemTriageValues(in, now); msg != "" {
		t.Fatalf("in progress, no source: %q", msg)
	}
	for name, change := range map[string]func(*siemTriageRequest){
		"no groups":         func(in *siemTriageRequest) { in.Groups = nil },
		"odd status":        func(in *siemTriageRequest) { in.Status = "resolved" },
		"close, no verdict": func(in *siemTriageRequest) { in.Verdict = "" },
		"odd verdict":       func(in *siemTriageRequest) { in.Verdict = "maybe" },
		"long note":         func(in *siemTriageRequest) { in.Note = strings.Repeat("가", siemTriageNoteMax+1) },
		"note control":      func(in *siemTriageRequest) { in.Note = "a\x00b" },
		"no rule":           func(in *siemTriageRequest) { in.Groups[0].Rule = "" },
		"rule break":        func(in *siemTriageRequest) { in.Groups[0].Rule = "a\nb" },
		"long source":       func(in *siemTriageRequest) { in.Groups[0].SourceIP = strings.Repeat("1", siemTriageSourceMax+1) },
		"no time":           func(in *siemTriageRequest) { in.Groups[0].ReviewedThrough = time.Time{} },
		"future":            func(in *siemTriageRequest) { in.Groups[0].ReviewedThrough = now.Add(time.Hour) },
		"twice":             func(in *siemTriageRequest) { in.Groups = append(in.Groups, in.Groups[0]) },
	} {
		in := valid()
		change(&in)
		if _, _, msg := siemTriageValues(in, now); msg == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	in = valid()
	for i := range siemTriageMaxGroups {
		g := in.Groups[0]
		g.SourceIP = fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)
		in.Groups = append(in.Groups, g)
	}
	if _, _, msg := siemTriageValues(in, now); msg == "" {
		t.Errorf("%d groups accepted", len(in.Groups))
	}
}

// The overview's groups take their reviews, go in queue order, and each rule
// counts its closed groups' verdicts, also those outside the range.
func TestApplySIEMTriage(t *testing.T) {
	at := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	d := &securitysource.OverviewDetections{
		Rules: []securitysource.OverviewRule{{Name: "SQL injection"}, {Name: "Scanner"}},
		Groups: []securitysource.OverviewDetectionGroup{
			{Rule: "SQL injection", Level: "high", SourceIP: "10.0.0.7", Count: 1, Last: at, State: securitysource.TriageStateNew},
			{Rule: "SQL injection", Level: "high", SourceIP: "10.0.0.8", Count: 1, Last: at, State: securitysource.TriageStateNew},
			{Rule: "Scanner", Level: "low", SourceIP: "10.0.0.8", Count: 1, Last: at, State: securitysource.TriageStateNew},
		},
	}
	applySIEMTriage(d, []*db.SIEMDetectionTriage{
		{Rule: "SQL injection", SourceIP: "10.0.0.7", Status: "closed", Verdict: "true_positive", ReviewedThrough: at},
		{Rule: "SQL injection", SourceIP: "10.0.0.9", Status: "closed", Verdict: "false_positive", ReviewedThrough: at},
		{Rule: "Scanner", SourceIP: "10.0.0.8", Status: "in_progress", Note: "확인 중", ReviewedThrough: at},
	})
	var got []string
	for _, g := range d.Groups {
		got = append(got, g.Rule+"/"+g.SourceIP+"/"+g.State)
	}
	want := []string{"SQL injection/10.0.0.8/new", "Scanner/10.0.0.8/in_progress", "SQL injection/10.0.0.7/closed"}
	if strings.Join(got, " ") != strings.Join(want, " ") || d.Groups[1].Triage.Note != "확인 중" {
		t.Fatalf("groups = %v", got)
	}
	if v := d.Rules[0].Verdicts; v["true_positive"] != 1 || v["false_positive"] != 1 || d.Rules[1].Verdicts != nil {
		t.Fatalf("verdicts = %v %v", d.Rules[0].Verdicts, d.Rules[1].Verdicts)
	}
}

func TestSIEMFalsePositives(t *testing.T) {
	at := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	got := siemFalsePositives([]*db.SIEMDetectionTriage{
		{Rule: "SQL injection", SourceIP: "10.0.0.7", Status: "closed", Verdict: "false_positive", ReviewedThrough: at},
		{Rule: "SQL injection", SourceIP: "10.0.0.8", Status: "closed", Verdict: "true_positive", ReviewedThrough: at},
		{Rule: "SQL injection", SourceIP: "10.0.0.9", Status: "open", ReviewedThrough: at},
		{Rule: "Scanner", SourceIP: "10.0.0.10", Status: "closed", Verdict: "false_positive", ReviewedThrough: at},
	}, "SQL injection")
	if len(got) != 1 || !got["10.0.0.7"].Equal(at) {
		t.Fatalf("false positives = %v", got)
	}
}

// TestSIEMTriage saves and lists reviews through the API.
func TestSIEMTriage(t *testing.T) {
	f := newNotifyFixture(t)
	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "탐지 분류 연결", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "audit"}}}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	base := fmt.Sprintf("/api/purple/sources/%d/triage", source.ID)
	through := time.Now().Add(-time.Minute).UTC().Truncate(time.Second).Format(time.RFC3339)

	body := `{"groups":[{"rule":"SQL injection","source_ip":"10.0.0.7","reviewed_through":"` + through + `"},` +
		`{"rule":"SQL injection","source_ip":"","reviewed_through":"` + through + `"}],"status":"closed","verdict":"true_positive","note":"차단 요청함"}`
	r := f.request("PUT", base, body)
	var saved []db.SIEMDetectionTriage
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &saved) != nil || len(saved) != 2 || saved[0].Verdict != "true_positive" || saved[1].Note != "차단 요청함" {
		t.Fatalf("save: %d %s", r.Code, r.Body)
	}
	// Reopening keeps the note and drops the verdict.
	r = f.request("PUT", base, `{"groups":[{"rule":"SQL injection","source_ip":"10.0.0.7","reviewed_through":"`+through+`"}],"status":"open","verdict":"true_positive","note":"다시 볼 것"}`)
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"status":"open"`) || strings.Contains(r.Body.String(), "verdict") {
		t.Fatalf("reopen: %d %s", r.Code, r.Body)
	}
	for body, code := range map[string]int{
		`{"groups":[],"status":"closed","verdict":"benign"}`:                               400,
		`{"groups":[{"rule":"x","reviewed_through":"` + through + `"}],"status":"closed"}`: 400,
		`{"groups":[`: 400,
	} {
		if r := f.request("PUT", base, body); r.Code != code {
			t.Errorf("PUT %s: %d %s", body, r.Code, r.Body)
		}
	}
	if r := f.request("PUT", "/api/purple/sources/999999999/triage", body); r.Code != 404 {
		t.Fatalf("unknown connection: %d %s", r.Code, r.Body)
	}
	r = f.request("GET", base, "")
	var list []db.SIEMDetectionTriage
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &list) != nil || len(list) != 2 || list[0].SourceIP != "" || list[1].Status != "open" {
		t.Fatalf("list: %d %s", r.Code, r.Body)
	}
}
