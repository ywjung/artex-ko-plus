package db

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/securitysource"
)

// The Dashboards address changes no search, but saving it alone must still
// store it: the unchanged-save shortcut once dropped it silently.
func TestSaveSecuritySourceDashboardsURL(t *testing.T) {
	d, _ := purpleDB(t)
	cfg := securitysource.Config{Type: securitysource.TypeOpenSearch, BaseURL: "https://opensearch.example.invalid:9200",
		Streams: []securitysource.LogStream{{Index: "logs-*", Kind: "audit"}}}
	source, err := d.SaveSecuritySource(t.Context(), 0, 0, "dashboards fixture", cfg, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })

	cfg.DashboardsURL = "http://127.0.0.1:5602/"
	saved, err := d.SaveSecuritySource(t.Context(), source.ID, source.Revision, source.Name, cfg, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	source = saved
	got, err := d.GetSecuritySource(t.Context(), source.ID)
	if err != nil || got.Config.DashboardsURL != "http://127.0.0.1:5602" || got.Revision != 2 {
		t.Fatalf("after adding the address: revision %d, %q, %v", got.Revision, got.Config.DashboardsURL, err)
	}

	// Saving the same again changes nothing.
	again, err := d.SaveSecuritySource(t.Context(), source.ID, source.Revision, source.Name, cfg, true, nil)
	if err != nil || again.Revision != 2 {
		t.Fatalf("unchanged save: revision %d, %v", again.Revision, err)
	}

	// Clearing it is a change too.
	cfg.DashboardsURL = ""
	cleared, err := d.SaveSecuritySource(t.Context(), source.ID, source.Revision, source.Name, cfg, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	source = cleared
	if cleared.Revision != 3 || cleared.Config.DashboardsURL != "" {
		t.Fatalf("after clearing: revision %d, %q", cleared.Revision, cleared.Config.DashboardsURL)
	}
}
