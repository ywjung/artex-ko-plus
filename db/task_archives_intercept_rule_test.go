package db

import (
	"database/sql"
	"encoding/json"
	"testing"
)

// An archive keeps the rule id an approval matched. Archiving removes the live
// row, so ON DELETE SET NULL cannot clear that id when the rule is deleted later.
func TestRestoreInterceptRowsAfterRuleDeleted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	for _, ruleDeleted := range []bool{true, false} {
		rule, err := d.CreateInterceptRule("restore-rule-test", "tool_name", "string", "Write", "deny", "blocked", 0, true, false, 60, "deny")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID) })
		id, err := d.CreateDecidedIntercept(rule.ID, 0, "restore-rule-test", "test", "Write", []byte(`{"path":"report.md"}`), "denied", "blocked")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		var raw []byte
		if err := d.QueryRow(`SELECT json_agg(row_to_json(ip)) FROM intercept_pending ip WHERE id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}

		tx, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if ruleDeleted {
			if _, err := tx.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID); err != nil {
				t.Fatal(err)
			}
		}
		if err := restoreInterceptRows(tx, json.RawMessage(raw)); err != nil {
			t.Fatalf("rule deleted=%t: restore failed: %v", ruleDeleted, err)
		}
		var ruleID sql.NullInt64
		var status, source string
		if err := tx.QueryRow(`SELECT rule_id, status, decision_source FROM intercept_pending WHERE id=$1`, id).Scan(&ruleID, &status, &source); err != nil {
			t.Fatal(err)
		}
		if status != "denied" || source != "rule" {
			t.Fatalf("rule deleted=%t: restored %s/%s, want denied/rule", ruleDeleted, status, source)
		}
		if ruleDeleted && ruleID.Valid {
			t.Fatalf("restored row still points at deleted rule %d", ruleID.Int64)
		}
		if !ruleDeleted && (!ruleID.Valid || ruleID.Int64 != rule.ID) {
			t.Fatalf("restored row lost its live rule: %+v, want %d", ruleID, rule.ID)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
	}
}
