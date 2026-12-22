package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

func TestSIEMIncidentReviews(t *testing.T) {
	d, _ := purpleDB(t)
	source, err := d.SaveSecuritySource(t.Context(), 0, 0, "siem incident fixture", securitysource.Config{Type: securitysource.TypeOpenSearch,
		BaseURL: "https://opensearch.example.invalid:9200", Streams: []securitysource.LogStream{{Index: "logs-*", Kind: "audit"}}},
		true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	base := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)
	at := func(minutes int) time.Time { return base.Add(time.Duration(minutes) * time.Minute) }
	save := func(ip string, start, through int, status, verdict string, rules ...SIEMTriageGroup) *SIEMIncidentReview {
		t.Helper()
		r, err := d.SaveSIEMIncidentReview(t.Context(), SIEMIncidentReview{SourceID: source.ID, SourceIP: ip, StartedAt: at(start),
			ReviewedThrough: at(through), Status: status, Verdict: verdict, Note: "메모"}, rules)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	rule := func(name string, last int) SIEMTriageGroup {
		return SIEMTriageGroup{Rule: name, ReviewedThrough: at(last)}
	}
	triage := func() map[string]*SIEMDetectionTriage {
		t.Helper()
		list, err := d.ListSIEMTriage(t.Context(), source.ID)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]*SIEMDetectionTriage{}
		for _, r := range list {
			out[r.Rule+"/"+r.SourceIP] = r
		}
		return out
	}

	first := save("10.0.0.7", 0, 30, "closed", "true_positive", rule("SQL injection", 30), rule("Scanner", 10))
	if first.Status != "closed" || first.Note != "메모" || !first.StartedAt.Equal(at(0)) {
		t.Fatalf("first = %+v", first)
	}
	// Its groups in the triage queue take the same review.
	if g := triage(); len(g) != 2 || g["Scanner/10.0.0.7"].Verdict != "true_positive" || !g["Scanner/10.0.0.7"].ReviewedThrough.Equal(at(10)) {
		t.Fatalf("groups = %+v", g)
	}
	// The incident went on, seen from its middle: one review, covering both.
	again := save("10.0.0.7", 20, 80, "in_progress", "", rule("SQL injection", 80))
	if again.Status != "in_progress" || !again.StartedAt.Equal(at(0)) || !again.ReviewedThrough.Equal(at(80)) {
		t.Fatalf("again = %+v", again)
	}
	// An hour's pause makes another incident, and another address its own.
	save("10.0.0.7", 140, 150, "closed", "test", rule("SQL injection", 150))
	save("10.0.0.8", 20, 80, "closed", "benign", rule("SQL injection", 80))
	list, err := d.ListSIEMIncidentReviews(t.Context(), source.ID, at(-60))
	if err != nil || len(list) != 3 || !list[0].StartedAt.Equal(at(140)) {
		t.Fatalf("list = %+v, %v", list, err)
	}
	// Reviewing the earlier incident now leaves the group the later one set.
	save("10.0.0.7", 0, 80, "closed", "false_positive", rule("SQL injection", 80), rule("Scanner", 10))
	if g := triage(); g["SQL injection/10.0.0.7"].Verdict != "test" || !g["SQL injection/10.0.0.7"].ReviewedThrough.Equal(at(150)) ||
		g["Scanner/10.0.0.7"].Verdict != "false_positive" {
		t.Fatalf("groups after the earlier incident = %+v", g)
	}
	if list, err := d.ListSIEMIncidentReviews(t.Context(), source.ID, at(80)); err != nil || len(list) != 1 || list[0].Verdict != "test" {
		t.Fatalf("since = %+v, %v", list, err)
	}
	// Every save stays in the history, in order, also of the reviews replaced.
	saves := func() string {
		t.Helper()
		list, err := d.ListSIEMIncidentHistory(t.Context(), source.ID, at(-60))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, h := range list {
			out = append(out, fmt.Sprintf("%s %d-%d %s/%s", h.SourceIP[7:], int(h.StartedAt.Sub(base).Minutes()),
				int(h.ReviewedThrough.Sub(base).Minutes()), h.Status, h.Verdict))
		}
		return strings.Join(out, ", ")
	}
	const kept = "7 0-30 closed/true_positive, 7 0-80 in_progress/, 7 140-150 closed/test, 8 20-80 closed/benign, 7 0-80 closed/false_positive"
	if got := saves(); got != kept {
		t.Fatalf("history = %s\nwant %s", got, kept)
	}
	if list, err := d.ListSIEMIncidentHistory(t.Context(), source.ID, at(80)); err != nil || len(list) != 1 || list[0].Verdict != "test" ||
		list[0].Note != "메모" || list[0].UpdatedAt.IsZero() {
		t.Fatalf("history since = %+v, %v", list, err)
	}
	// Opening the database again adds what is left of reviews saved before the
	// history was kept, once.
	if _, err := d.Exec(`DELETE FROM siem_incident_history WHERE source_id = $1 AND source_ip = '10.0.0.8'`, source.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := d.Exec(schemaSQL); err != nil {
			t.Fatal(err)
		}
	}
	if got := saves(); got != kept {
		t.Fatalf("history after the schema ran again = %s\nwant %s", got, kept)
	}
	// A refused save changes nothing, its groups included.
	if _, err := d.SaveSIEMIncidentReview(t.Context(), SIEMIncidentReview{SourceID: source.ID, SourceIP: "10.0.0.7", StartedAt: at(0),
		ReviewedThrough: at(80), Status: "closed"}, nil); err == nil {
		t.Error("closed without a verdict")
	}
	if list, err := d.ListSIEMIncidentReviews(t.Context(), source.ID, at(-60)); err != nil || len(list) != 3 || saves() != kept {
		t.Fatalf("after a refused save = %+v, %v, %s", list, err, saves())
	}
	if _, err := d.SaveSIEMIncidentReview(t.Context(), SIEMIncidentReview{SourceID: 999_999_999, SourceIP: "x", StartedAt: at(0), ReviewedThrough: at(1),
		Status: "open"}, nil); !errors.Is(err, ErrSecuritySourceNotFound) {
		t.Fatalf("unknown connection: %v", err)
	}
	if err := d.DeleteSecuritySource(t.Context(), source.ID, source.Revision); err != nil {
		t.Fatal(err)
	}
	if list, err := d.ListSIEMIncidentReviews(t.Context(), source.ID, at(-60)); err != nil || len(list) != 0 {
		t.Fatalf("after deleting the connection: %+v, %v", list, err)
	}
	if got := saves(); got != "" {
		t.Fatalf("history after deleting the connection: %s", got)
	}
}
