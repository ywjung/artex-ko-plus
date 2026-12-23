package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cvecheck"
)

func cveCheck(target, version string, at time.Time, ids ...string) cvecheck.Check {
	c := cvecheck.Check{Target: target, Version: version, Note: "고친 내용", ScannedAt: at, Report: cvecheck.Report{Scanner: "Trivy 0.77.0",
		Artifact: "filesystem", ScannedAt: at, Packages: []cvecheck.Package{{Kind: "npm", Name: "lodash", Versions: []string{"4.17.4"}}}}}
	for _, id := range ids {
		c.Report.Vulnerabilities = append(c.Report.Vulnerabilities, cvecheck.Vulnerability{ID: id, Severity: "high", Title: "nul \x00 안",
			Affected: []cvecheck.Affected{{Kind: "npm", Name: "lodash", Installed: "4.17.4", Fixed: "4.17.21"}}})
	}
	return c
}

func cveSum(n int) string { return fmt.Sprintf("%064x", n) }

func TestCVEChecks(t *testing.T) {
	d, _ := purpleDB(t)
	ctx := t.Context()
	task, err := d.CreateTaskWithOptions("cve check fixture", "goal", TaskCreateOptions{Name: "cve"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	at := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)
	advisories := at.Add(-2 * time.Hour)

	// Put in out of order: the scans line up by when they were made.
	second := cveCheck("app", "1.1", at.Add(time.Hour))
	second.DBUpdatedAt = &advisories
	if _, err := d.AddCVECheck(ctx, task.ID, second, cveSum(2)); err != nil {
		t.Fatal(err)
	}
	first, err := d.AddCVECheck(ctx, task.ID, cveCheck("app", "1.0", at, "CVE-2020-8203"), cveSum(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddCVECheck(ctx, task.ID, cveCheck("other", "", at.Add(2*time.Hour)), cveSum(1)); err != nil {
		t.Fatal(err)
	}
	groups, err := d.ListCVEChecks(ctx, task.ID, "")
	if err != nil || len(groups) != 2 || groups[0][0].Target != "other" || len(groups[1]) != 2 {
		t.Fatalf("groups = %+v, %v", groups, err)
	}
	app := groups[1]
	if app[0].ID != first || app[0].Version != "1.0" || app[0].DBUpdatedAt != nil || !app[1].DBUpdatedAt.Equal(advisories) || !app[1].ScannedAt.Equal(at.Add(time.Hour)) ||
		app[0].Report.Vulnerabilities[0].Affected[0].Fixed != "4.17.21" || app[0].Report.Packages[0].Name != "lodash" {
		t.Fatalf("app = %+v", app)
	}
	if one, err := d.ListCVEChecks(ctx, task.ID, "app"); err != nil || len(one) != 1 || len(one[0]) != 2 {
		t.Fatalf("one target = %+v, %v", one, err)
	}

	if _, err := d.AddCVECheck(ctx, task.ID, cveCheck("app", "1.0", at), cveSum(1)); !errors.Is(err, ErrCVECheckDuplicate) {
		t.Fatalf("same file again: %v", err)
	}
	image := cveCheck("app", "1.2", at)
	image.Report.Artifact = "container_image"
	if _, err := d.AddCVECheck(ctx, task.ID, image, cveSum(3)); !errors.Is(err, ErrCVECheckArtifact) {
		t.Fatalf("an image after folders: %v", err)
	}
	if _, err := d.AddCVECheck(ctx, 1<<60, cveCheck("app", "1.0", at), cveSum(4)); !errors.Is(err, ErrCVECheckTask) {
		t.Fatalf("no such task: %v", err)
	}

	if err := d.DeleteCVECheck(ctx, task.ID+1, first); !errors.Is(err, ErrCVECheckNotFound) {
		t.Fatalf("another task's scan: %v", err)
	}
	if err := d.DeleteCVECheck(ctx, task.ID, first); err != nil {
		t.Fatal(err)
	}
	if left, err := d.ListCVEChecks(ctx, task.ID, "app"); err != nil || len(left[0]) != 1 {
		t.Fatalf("after deleting = %+v, %v", left, err)
	}
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	if left, err := d.ListCVEChecks(ctx, task.ID, ""); err != nil || len(left) != 0 {
		t.Fatalf("after deleting the task = %+v, %v", left, err)
	}
}

func TestCVECheckLimit(t *testing.T) {
	d, _ := purpleDB(t)
	task, err := d.CreateTaskWithOptions("cve limit fixture", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`INSERT INTO task_cve_checks(task_id, target, artifact, scanned_at, sha256, report)
SELECT $1, 'app', 'filesystem', now(), lpad(to_hex(n), 64, '0'), '{}' FROM generate_series(1, $2) n`, task.ID, MaxCVEChecks); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddCVECheck(t.Context(), task.ID, cveCheck("new", "", time.Now()), cveSum(9999)); !errors.Is(err, ErrCVECheckLimit) {
		t.Fatalf("past the limit: %v", err)
	}
}

func TestCVEFindings(t *testing.T) {
	d, _ := purpleDB(t)
	task, err := d.CreateTaskWithOptions("cve findings fixture", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	id, err := d.AddFinding(task.ID, 0, "PROTOTYPE_POLLUTION", "lodash", "high", "cve-2020-8203 재현. CVE-2020-8203 과 CVE-2019-10744.", "XCVE-2021-1111", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFinding(id) })
	got, err := d.ListCVEFindings(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for cve, findings := range got {
		if len(findings) != 1 || findings[0].ID != id || findings[0].Status != "pending" || findings[0].Name != "lodash" {
			t.Fatalf("%s: %+v", cve, findings)
		}
		ids = append(ids, cve)
	}
	slices.Sort(ids)
	if strings.Join(ids, " ") != "CVE-2019-10744 CVE-2020-8203" {
		t.Fatalf("cves = %v", ids)
	}
}

// A task's scans go into its archive, leave the database, and come back.
func TestCVEChecksArchiveRoundTrip(t *testing.T) {
	d, _ := purpleDB(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("cve archive fixture", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id = $1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	if _, err := d.AddCVECheck(ctx, task.ID, cveCheck("app", "1.0", time.Now().UTC(), "CVE-2020-8203"), cveSum(1)); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Once queued, the package must not miss a scan.
	if _, err := d.AddCVECheck(ctx, task.ID, cveCheck("app", "1.1", time.Now().UTC()), cveSum(2)); !errors.Is(err, ErrCVECheckTask) {
		t.Fatalf("added while archiving: %v", err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state = $2 WHERE id = $1`, archive.ID, Archiving); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DataCounts["task_cve_checks"] != 1 {
		t.Fatalf("counts = %v", snapshot.DataCounts)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/not-used.tar.zst", cveSum(3), 1, 1); err != nil {
		t.Fatal(err)
	}
	if left, err := d.ListCVEChecks(ctx, task.ID, ""); err != nil || len(left) != 0 {
		t.Fatalf("left behind = %+v, %v", left, err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state = $2 WHERE id = $1`, archive.ID, Restoring); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	back, err := d.ListCVEChecks(ctx, task.ID, "app")
	if err != nil || len(back) != 1 || len(back[0]) != 1 || back[0][0].Report.Vulnerabilities[0].ID != "CVE-2020-8203" {
		t.Fatalf("restored = %+v, %v", back, err)
	}
}
