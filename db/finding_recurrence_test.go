package db

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

// TestRetestAgainstDecision: a finding closed as fixed that a retest reproduces is
// open again and told of once; any other decision, and one made while the retest
// ran, stands and is marked.
func TestRetestAgainstDecision(t *testing.T) {
	for name, tc := range map[string]struct {
		before, during, verdict, end string
		status, flag                 string
	}{
		"fixed, reproduced":               {before: FindingFixed, verdict: "reproduced", status: FindingConfirmed, flag: RetestRecurred},
		"resolved, reproduced":            {before: FindingResolved, verdict: "reproduced", status: FindingConfirmed, flag: RetestRecurred},
		"fixed, failed":                   {before: FindingFixed, verdict: "reproduced", end: "failed", status: FindingFixed},
		"fixed, stopped":                  {before: FindingFixed, verdict: "reproduced", end: "stopped", status: FindingFixed},
		"fixed, inconclusive":             {before: FindingFixed, verdict: "inconclusive", status: FindingFixed},
		"fixed, fixed":                    {before: FindingFixed, verdict: "fixed", status: FindingFixed},
		"open, reproduced":                {before: FindingPending, verdict: "reproduced", status: FindingPending},
		"false positive, reproduced":      {before: FindingFalsePositive, verdict: "reproduced", status: FindingFalsePositive, flag: RetestConflict},
		"accepted, reproduced":            {before: FindingRiskAccepted, verdict: "reproduced", status: FindingRiskAccepted, flag: RetestConflict},
		"duplicate, reproduced":           {before: FindingDuplicate, verdict: "reproduced", status: FindingDuplicate},
		"closed meanwhile, reproduced":    {before: FindingPending, during: FindingFixed, verdict: "reproduced", status: FindingFixed, flag: RetestConflict},
		"accepted meanwhile, fixed":       {before: FindingPending, during: FindingRiskAccepted, verdict: "fixed", status: FindingRiskAccepted},
		"taken up meanwhile, fixed":       {before: FindingPending, during: FindingInProgress, verdict: "fixed", status: FindingFixed},
		"opened meanwhile, reproduced":    {before: FindingFixed, during: FindingInProgress, verdict: "reproduced", status: FindingInProgress},
		"other decision, then reproduced": {before: FindingFixed, during: FindingIgnored, verdict: "reproduced", status: FindingIgnored, flag: RetestConflict},
	} {
		t.Run(name, func(t *testing.T) {
			d, fid := retestDB(t)
			t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fid) })
			set := func(status string) {
				t.Helper()
				if _, _, _, err := d.SetFindingStatusWithNotify(t.Context(), fid, status); err != nil {
					t.Fatal(err)
				}
			}
			set(tc.before)
			r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
				t.Fatal(err)
			}
			if err := d.RecordFindingRetestResult(t.Context(), c.ID, tc.verdict, "summary", "proof"); err != nil {
				t.Fatal(err)
			}
			if tc.during != "" {
				set(tc.during)
			}
			var from int64
			if err := d.QueryRow(`SELECT COALESCE(max(id),0) FROM notification_events`).Scan(&from); err != nil {
				t.Fatal(err)
			}
			end := nzString(tc.end, "completed")
			for range 2 { // the second is a replay
				if err := d.FinishFindingRetest(r.ID, end, ""); err != nil {
					t.Fatal(err)
				}
			}
			f, err := d.GetFinding(fid)
			if err != nil || f.Status != tc.status || f.RetestFlag != tc.flag {
				t.Fatalf("status %s, flag %q, %v; want %s, %q", f.Status, f.RetestFlag, err, tc.status, tc.flag)
			}
			if tc.flag != RetestRecurred {
				return
			}
			rows, err := d.Query(`SELECT snapshot FROM notification_events WHERE id>$1 AND kind=$2 AND finding_id=$3`, from, notify.EventFindingStatusChanged, fid)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			told := 0
			for rows.Next() {
				var raw []byte
				var snap notify.Snapshot
				if err := rows.Scan(&raw); err != nil || json.Unmarshal(raw, &snap) != nil {
					t.Fatal(err)
				}
				if told++; snap.FromStatus != tc.before || snap.ToStatus != FindingConfirmed || !strings.HasPrefix(snap.Summary, "수정 후 재현") {
					t.Errorf("told %+v", snap)
				}
			}
			if told != 1 {
				t.Errorf("told %d times", told)
			}
			// It stays marked while it is worked on, and is not once it is closed.
			for _, step := range []struct{ status, flag string }{{FindingInProgress, RetestRecurred}, {FindingFixed, ""}, {FindingInProgress, ""}} {
				set(step.status)
				if f, err := d.GetFinding(fid); err != nil || f.RetestFlag != step.flag {
					t.Fatalf("%s: flag %q, %v; want %q", step.status, f.RetestFlag, err, step.flag)
				}
			}
		})
	}
}

// TestRetestConflictIsSettled: deciding again, even the same, settles it.
func TestRetestConflictIsSettled(t *testing.T) {
	d, fid := retestDB(t)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fid) })
	for _, next := range []string{FindingFalsePositive, FindingConfirmed} {
		if _, err := d.Exec(`UPDATE findings SET status='false_positive',retest_flag='conflict' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := d.SetFindingStatusWithNotify(t.Context(), fid, next); err != nil {
			t.Fatal(err)
		}
		if f, err := d.GetFinding(fid); err != nil || f.Status != next || f.RetestFlag != "" {
			t.Errorf("%s: %s %q, %v", next, f.Status, f.RetestFlag, err)
		}
	}
}

// TestLastRetestVerdicts: a later retest that came to nothing does not hide the
// last verdict.
func TestLastRetestVerdicts(t *testing.T) {
	d, fid := retestDB(t)
	if _, err := d.Exec(`INSERT INTO finding_retests(finding_id,status,verdict,snapshot,finished_at) VALUES
		($1,'completed','reproduced','{}',now()-interval '2 hours'),($1,'completed','fixed','{}',now()-interval '1 hour'),($1,'failed','','{}',now())`, fid); err != nil {
		t.Fatal(err)
	}
	last, err := d.LastRetestVerdicts(t.Context(), []int64{fid})
	if err != nil || last[fid] == nil || last[fid].Verdict != "fixed" {
		t.Fatalf("verdict %+v, %v", last[fid], err)
	}
	if last, err = d.LastFindingRetests(t.Context(), []int64{fid}); err != nil || last[fid].Status != "failed" {
		t.Fatalf("last %+v, %v", last[fid], err)
	}
}

func nzString(s, other string) string {
	if s == "" {
		return other
	}
	return s
}
