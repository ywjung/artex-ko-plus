package server

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An upgraded database still holds the Chinese default reporter trigger message.
// It becomes Korean once; a message the user edited is kept as written.
func TestLocalizeReporterTriggerMessage(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is required for isolated PostgreSQL integration tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	s := &Server{m: &Manager{pg: pg}}
	if a, _ := pg.GetAgentByKey("reporter"); a == nil {
		if _, err := pg.CreateAgent("reporter", reporterAgentName, reporterAgentDescription); err != nil {
			t.Fatal(err)
		}
	}
	if err := pg.SetSetting(reporterTriggerKoFlag, ""); err != nil {
		t.Fatal(err)
	}
	create := func(message string) *db.AgentTrigger {
		tr, err := pg.CreateTrigger(&db.AgentTrigger{AgentKey: "reporter", Enabled: true, OnToolCall: true, ToolNames: []string{"report_finding"}, ToolCallMessage: message})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteTrigger(tr.ID) })
		return tr
	}
	stale := create(reporterToolCallMessageZhV2)
	oldest := create(reporterToolCallMessageV1)
	edited := create("사용자가 고친 보고서 지시")

	s.localizeReporterTriggerMessage()
	triggers, err := pg.ListTriggersFor("reporter")
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]string{}
	for _, tr := range triggers {
		got[tr.ID] = tr.ToolCallMessage
	}
	if got[stale.ID] != reporterToolCallMessage || got[oldest.ID] != reporterToolCallMessage {
		t.Fatalf("default Chinese messages not localized: %q / %q", got[stale.ID], got[oldest.ID])
	}
	if got[edited.ID] != "사용자가 고친 보고서 지시" {
		t.Fatalf("user-edited message changed: %q", got[edited.ID])
	}
	if v, _, _ := pg.GetSetting(reporterTriggerKoFlag); v != "true" {
		t.Fatal("migration must run only once")
	}
}
