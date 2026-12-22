package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

func TestSIEMDetectionTriage(t *testing.T) {
	d, _ := purpleDB(t)
	source, err := d.SaveSecuritySource(t.Context(), 0, 0, "siem triage fixture", securitysource.Config{Type: securitysource.TypeOpenSearch,
		BaseURL: "https://opensearch.example.invalid:9200", Streams: []securitysource.LogStream{{Index: "logs-*", Kind: "audit"}}},
		true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

	saved, err := d.SaveSIEMTriage(t.Context(), source.ID, []SIEMTriageGroup{
		{Rule: "SQL injection", SourceIP: "10.0.0.7", ReviewedThrough: at},
		{Rule: "SQL injection", SourceIP: "", ReviewedThrough: at},
	}, "closed", "true_positive", "차단 요청함")
	if err != nil || len(saved) != 2 || saved[0].Status != "closed" || !saved[1].ReviewedThrough.Equal(at) || saved[1].SourceIP != "" {
		t.Fatalf("save = %+v, %v", saved, err)
	}
	// Saving the same group again replaces its review.
	later := at.Add(30 * time.Minute)
	again, err := d.SaveSIEMTriage(t.Context(), source.ID, []SIEMTriageGroup{{Rule: "SQL injection", SourceIP: "10.0.0.7", ReviewedThrough: later}},
		"in_progress", "", "")
	if err != nil || again[0].Status != "in_progress" || again[0].Verdict != "" || !again[0].ReviewedThrough.Equal(later) ||
		!again[0].UpdatedAt.After(saved[0].UpdatedAt.Add(-time.Second)) {
		t.Fatalf("save again = %+v, %v", again, err)
	}
	// The table keeps a verdict exactly on closed reviews, and a failed group
	// leaves the others of its save unwritten.
	for name, c := range map[string][2]string{"closed, no verdict": {"closed", ""}, "verdict while open": {"open", "benign"}} {
		if _, err := d.SaveSIEMTriage(t.Context(), source.ID, []SIEMTriageGroup{{Rule: "Scanner", SourceIP: "10.0.0.9", ReviewedThrough: at},
			{Rule: "Scanner", SourceIP: "10.0.0.8", ReviewedThrough: at}}, c[0], c[1], ""); err == nil {
			t.Errorf("%s: saved", name)
		}
	}
	if _, err := d.SaveSIEMTriage(t.Context(), 999_999_999, []SIEMTriageGroup{{Rule: "x", ReviewedThrough: at}}, "open", "", ""); !errors.Is(err, ErrSecuritySourceNotFound) {
		t.Fatalf("unknown connection: %v", err)
	}
	list, err := d.ListSIEMTriage(t.Context(), source.ID)
	if err != nil || len(list) != 2 || list[0].SourceIP != "" || list[1].Status != "in_progress" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	// Reviews go with their connection.
	if err := d.DeleteSecuritySource(t.Context(), source.ID, source.Revision); err != nil {
		t.Fatal(err)
	}
	if list, err := d.ListSIEMTriage(t.Context(), source.ID); err != nil || len(list) != 0 {
		t.Fatalf("after deleting the connection: %+v, %v", list, err)
	}
}
