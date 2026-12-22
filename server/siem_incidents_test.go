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

func TestSIEMIncidentValues(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	valid := func() siemIncidentRequest {
		var in siemIncidentRequest
		if err := json.Unmarshal([]byte(`{"source_ip":"10.0.0.7","start":"2026-12-22T11:00:00Z","end":"2026-12-22T11:30:00Z",
"rules":[{"rule":"SQL injection","last":"2026-12-22T11:30:00Z"},{"rule":"Scanner","last":"2026-12-22T11:05:00Z"}],
"status":"closed","verdict":"true_positive","note":" 차단함 "}`), &in); err != nil {
			t.Fatal(err)
		}
		return in
	}
	review, groups, msg := siemIncidentValues(valid(), now)
	if msg != "" || review.Note != "차단함" || review.Verdict != "true_positive" || !review.ReviewedThrough.Equal(now.Add(-30*time.Minute)) ||
		len(groups) != 2 || groups[1].SourceIP != "10.0.0.7" || !groups[1].ReviewedThrough.Equal(now.Add(-55*time.Minute)) {
		t.Fatalf("valid save: %+v %+v %q", review, groups, msg)
	}
	in := valid()
	in.Status = securitysource.TriageInProgress // keeps no verdict
	if review, _, msg := siemIncidentValues(in, now); msg != "" || review.Verdict != "" {
		t.Fatalf("in progress: %+v %q", review, msg)
	}
	for name, change := range map[string]func(*siemIncidentRequest){
		"no address":        func(in *siemIncidentRequest) { in.SourceIP = "" },
		"no start":          func(in *siemIncidentRequest) { in.Start = time.Time{} },
		"ends first":        func(in *siemIncidentRequest) { in.End = in.Start.Add(-time.Second) },
		"future":            func(in *siemIncidentRequest) { in.End = now.Add(time.Hour) },
		"no rules":          func(in *siemIncidentRequest) { in.Rules = nil },
		"rule outside":      func(in *siemIncidentRequest) { in.Rules[0].Last = in.End.Add(time.Second) },
		"close, no verdict": func(in *siemIncidentRequest) { in.Verdict = "" },
		"long note":         func(in *siemIncidentRequest) { in.Note = strings.Repeat("가", siemTriageNoteMax+1) },
	} {
		in := valid()
		change(&in)
		if _, _, msg := siemIncidentValues(in, now); msg == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestSIEMIncident saves an incident's review through the API and joins it,
// and the triage groups it set, to an overview.
func TestSIEMIncident(t *testing.T) {
	f := newNotifyFixture(t)
	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "사건 분류 연결", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "audit"}}}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	base := fmt.Sprintf("/api/purple/sources/%d/incidents", source.ID)
	end := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	start := end.Add(-10 * time.Minute)
	body := fmt.Sprintf(`{"source_ip":"10.0.0.7","start":%q,"end":%q,"rules":[{"rule":"SQL injection","last":%q}],"status":"closed","verdict":"test","note":"점검"}`,
		start.Format(time.RFC3339), end.Format(time.RFC3339), end.Format(time.RFC3339))
	r := f.request("PUT", base, body)
	var saved db.SIEMIncidentReview
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &saved) != nil || saved.Verdict != "test" || saved.Note != "점검" {
		t.Fatalf("save: %d %s", r.Code, r.Body)
	}
	incident := func(ip string, start, end time.Time) securitysource.OverviewIncident {
		return securitysource.OverviewIncident{SourceIP: ip, Start: start, End: end, Stage: securitysource.StageAttempt, State: securitysource.TriageStateNew,
			Rules: []securitysource.IncidentRule{{Rule: "SQL injection", First: start, Last: end}}}
	}
	out := &securitysource.Overview{Start: end.Add(-24 * time.Hour), End: end.Add(time.Hour), Detections: &securitysource.OverviewDetections{
		Incidents: []securitysource.OverviewIncident{
			incident("10.0.0.7", start, end),
			incident("10.0.0.8", start, end),
			// Earlier and unreviewed: closing the later one does not close it.
			incident("10.0.0.7", start.Add(-3*time.Hour), start.Add(-2*time.Hour)),
		}}}
	f.s.joinSIEMIncidents(t.Context(), source.ID, out)
	var got []string
	for _, i := range out.Detections.Incidents {
		got = append(got, fmt.Sprintf("%s/%s/%v", i.SourceIP, i.State, i.ByGroups))
	}
	if want := "10.0.0.8/new/false 10.0.0.7/new/false 10.0.0.7/closed/false"; strings.Join(got, " ") != want || len(out.Warnings) != 0 {
		t.Fatalf("joined = %v, warnings %v", got, out.Warnings)
	}
	// The save and the overview both tell when it was closed.
	var handled struct {
		History  []securitysource.IncidentChange  `json:"history"`
		Handling *securitysource.IncidentHandling `json:"handling"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &handled); err != nil || len(handled.History) != 1 || handled.History[0].Verdict != "test" ||
		handled.History[0].Note != "점검" || handled.Handling == nil || !handled.Handling.Detected.Equal(start) ||
		handled.Handling.Closed == nil || !handled.Handling.Closed.Equal(saved.UpdatedAt) {
		t.Fatalf("saved handling = %s", r.Body)
	}
	for _, i := range out.Detections.Incidents {
		closed := i.State == securitysource.TriageStateClosed
		if (i.Handling != nil) != closed || closed && (!i.Handling.Closed.Equal(saved.UpdatedAt) || len(i.History) != 1) {
			t.Fatalf("%s from %s: handling %+v, history %+v", i.SourceIP, i.Start, i.Handling, i.History)
		}
	}
	if r := f.request("PUT", base, `{"source_ip":"10.0.0.7"}`); r.Code != 400 {
		t.Fatalf("no times: %d %s", r.Code, r.Body)
	}
	if r := f.request("PUT", "/api/purple/sources/999999999/incidents", body); r.Code != 404 {
		t.Fatalf("unknown connection: %d %s", r.Code, r.Body)
	}
}
