package db

import (
	"fmt"
	"testing"
	"time"
)

func TestNormalizeCWE(t *testing.T) {
	for in, want := range map[string]string{
		"CWE-89":                 "CWE-89",
		"cwe-89":                 "CWE-89",
		" CWE 89 ":               "CWE-89",
		"CWE-089":                "CWE-89",
		"CWE89":                  "CWE-89",
		"89":                     "CWE-89",
		"CWE-89: SQL Injection":  "CWE-89",
		"CWE-79, CWE-80":         "CWE-79",
		"CWE-1395":               "CWE-1395",
		"SQL Injection (CWE-89)": "CWE-89",
		"SQL 주입(CWE-089)":        "CWE-89",
		"SQL 주입CWE-89":           "CWE-89",
		"[CWE-79](https://cwe.mitre.org/data/definitions/79.html)": "CWE-79",
		"https://cwe.mitre.org/data/definitions/352.html":          "CWE-352",
		"CWE\u201389":                  "CWE-89", // en dash
		"CWE\u201189":                  "CWE-89", // non-breaking hyphen
		"CWE \u2014 89":                "CWE-89", // em dash
		"CWE\u221289":                  "CWE-89", // minus sign
		"CWE\u00a089":                  "CWE-89", // non-breaking space
		"CWE ID: 89":                   "CWE-89",
		"A03:2021 (CWE-12345, CWE-89)": "CWE-89",
		"":                             "",
		"SQL Injection":                "",
		"CWE-":                         "",
		"CWE-0":                        "",
		"CWE-12345":                    "",
		"2021-A03":                     "",
		"89 SQL Injection":             "",
		"CVE-2021-44228":               "",
		"A03:2021":                     "",
		"CWE Top 25":                   "",
		"SQL Injection (89)":           "",
		"MYCWE-89":                     "",
	} {
		if got := NormalizeCWE(in); got != want {
			t.Errorf("NormalizeCWE(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFindingCWEIsStoredFilteredAndCounted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("finding cwe", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	vc := fmt.Sprintf("__test_finding_cwe_%d__", time.Now().UnixNano())
	defer d.Exec(`DELETE FROM findings WHERE vulnclass=$1`, vc)

	var first *RecordedFinding
	for _, cwe := range []string{"CWE-9989", "CWE-9989", "CWE-9979", ""} {
		f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: vc, Severity: SeverityHigh, Summary: "s", CWE: cwe})
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = f
		}
	}
	for filter, want := range map[string]int{"CWE-9989": 2, "CWE-9979": 1, "CWE-9999": 0, "": 4} {
		items, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, CWE: filter}, 1, 50)
		if err != nil {
			t.Fatal(err)
		}
		if total != want {
			t.Errorf("cwe=%q total=%d, want %d", filter, total, want)
		}
		for _, f := range items {
			if filter != "" && f.CWE != filter {
				t.Errorf("cwe=%q returned %q", filter, f.CWE)
			}
		}
	}
	if _, total, err := d.ListFindingsPage(FindingFilter{VulnClass: vc, Query: "cwe-9979"}, 1, 50); err != nil || total != 1 {
		t.Errorf("search by number: total=%d err=%v", total, err)
	}
	st, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, opt := range st.CWEs {
		counts[opt.CWE] = opt.Count
	}
	if counts["CWE-9989"] != 2 || counts["CWE-9979"] != 1 {
		t.Errorf("stats = %v", st.CWEs)
	}
	if _, ok := counts[""]; ok {
		t.Error("findings without a number must not become a filter option")
	}

	// 작업 화면은 탐색 노드를 읽으므로 고친 번호가 노드에도 가야 한다.
	if n, err := d.SetFindingCWE(first.FindingID, "CWE-9979"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	var row, node string
	if err := d.QueryRow(`SELECT f.cwe, n.payload->>'cwe' FROM findings f JOIN exploration_nodes n ON n.id=f.node_id WHERE f.id=$1`, first.FindingID).Scan(&row, &node); err != nil {
		t.Fatal(err)
	}
	if row != "CWE-9979" || node != "CWE-9979" {
		t.Errorf("row %q, node %q", row, node)
	}
}
