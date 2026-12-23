package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cvecheck"
)

// cveScan is a small Trivy result: lodash at a version, with its CVEs.
func cveScan(at, artifact, lodash string, cves ...string) string {
	found := []string{}
	for _, id := range cves {
		found = append(found, fmt.Sprintf(`{"VulnerabilityID":%q,"PkgName":"lodash","InstalledVersion":%q,"FixedVersion":"4.17.21","Severity":"HIGH","Title":"a < b"}`, id, lodash))
	}
	return fmt.Sprintf(`{"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"CreatedAt":%q,"ArtifactType":%q,"Results":[{"Type":"npm",
"Packages":[{"Name":"lodash","Version":%q}],"Vulnerabilities":[%s]}]}`, at, artifact, lodash, strings.Join(found, ","))
}

func TestCVEChecksAPI(t *testing.T) {
	s, finding, request := trafficEvidenceServer(t)
	var task int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id = $1`, finding.FindingID).Scan(&task); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET summary = 'CVE-2020-8203 재현' WHERE id = $1`, finding.FindingID); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/tasks/%d/cve-checks", task)
	add := func(target, version, report string) string {
		return fmt.Sprintf(`{"target":%q,"version":%q,"note":"lodash를\n올림","db_updated_at":"2026-12-23T01:45:15Z","report":%s}`, target, version, report)
	}
	first := cveScan("2026-12-23T03:00:00Z", "filesystem", "4.17.4", "CVE-2020-8203", "CVE-2019-10744")

	w := request("POST", path, add(" app ", "1.0", first))
	if w.Code != 201 {
		t.Fatalf("first: %d %s", w.Code, w.Body)
	}
	type added struct {
		ID            int64          `json:"id"`
		Target        string         `json:"target"`
		Number        int            `json:"number"`
		Rounds        int            `json:"rounds"`
		PreviousTotal *int           `json:"previous_total"`
		Round         cvecheck.Round `json:"round"`
	}
	var got added
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Target != "app" || got.Number != 1 || got.PreviousTotal != nil || got.Round.Total != 2 || got.Round.Note != "lodash를 올림" {
		t.Fatalf("first = %s, %v", w.Body, err)
	}
	firstID := got.ID
	// The same scan, spaced and escaped another way.
	if w = request("POST", path, add("app", "1.0", strings.ReplaceAll(first, "a < b", `a \u003c b`)+" ")); w.Code != 409 {
		t.Fatalf("again: %d %s", w.Code, w.Body)
	}
	if w = request("POST", path, add("app", "1.1", cveScan("2026-12-23T04:00:00Z", "container_image", "4.17.21"))); w.Code != 409 {
		t.Fatalf("an image after a folder: %d %s", w.Code, w.Body)
	}
	w = request("POST", path, add("app", "1.1", cveScan("2026-12-23T04:00:00Z", "filesystem", "4.17.21")))
	got = added{}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 201 || got.Number != 2 || got.PreviousTotal == nil || *got.PreviousTotal != 2 || got.Round.Total != 0 || len(got.Round.Gone) != 2 {
		t.Fatalf("second = %d %s, %v", w.Code, w.Body, err)
	}

	w = request("GET", path, "")
	var list struct {
		Targets  []cvecheck.Progress `json:"targets"`
		Findings map[string][]struct {
			ID int64 `json:"id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 || len(list.Targets) != 1 || len(list.Targets[0].Rounds) != 2 ||
		len(list.Targets[0].Vulnerabilities) != 2 || list.Targets[0].Vulnerabilities[0].Open || len(list.Findings["CVE-2020-8203"]) != 1 || list.Findings["CVE-2020-8203"][0].ID != finding.FindingID {
		t.Fatalf("list = %d %s, %v", w.Code, w.Body, err)
	}

	for name, tc := range map[string]struct {
		body string
		code int
	}{
		"no target":     {add("  ", "", first), 400},
		"long version":  {add("app", strings.Repeat("가", 101), first), 400},
		"nothing found": {add("app", "", `{"SchemaVersion":2,"ArtifactType":"filesystem"}`), 400},
		"another file":  {add("app", "", `{"a":1}`), 400},
		"no report":     {`{"target":"app"}`, 400},
		"not json":      {`{`, 400},
	} {
		if w := request("POST", path, tc.body); w.Code != tc.code || !strings.Contains(w.Body.String(), "error") {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, tc.code)
		}
	}
	if w := request("POST", "/api/tasks/999999999/cve-checks", add("app", "", first)); w.Code != 404 {
		t.Errorf("no such task: %d", w.Code)
	}

	if w := request("DELETE", fmt.Sprintf("%s/%d", path, firstID), ""); w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if w := request("DELETE", fmt.Sprintf("%s/%d", path, firstID), ""); w.Code != 404 {
		t.Fatalf("delete again: %d %s", w.Code, w.Body)
	}
}

// A scan's time orders it among the others: none is later than now.
func TestCVECheckTime(t *testing.T) {
	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)
	for at, want := range map[string]time.Time{
		"2026-12-22T00:00:00Z": time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC),
		"2027-12-22T00:00:00Z": now,
		"":                     now,
	} {
		c, err := cveCheckInput{Target: "app", Report: json.RawMessage(cveScan(at, "filesystem", "1"))}.check(now)
		if err != nil || !c.ScannedAt.Equal(want) {
			t.Errorf("%q: %v, %v, want %v", at, c.ScannedAt, err, want)
		}
	}
}
