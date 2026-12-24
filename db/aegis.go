package db

import (
	"context"
	"time"
)

// AegisOverview describes recorded work, never estimated detection accuracy.
// Performance ratios belong to a specific labeled closed-loop evaluation.
type AegisOverview struct {
	Offensive struct {
		Tasks       int64 `json:"tasks"`
		ActiveTasks int64 `json:"active_tasks"`
		Findings    int64 `json:"findings"`
		Assets      int64 `json:"assets"`
	} `json:"offensive"`
	Defensive struct {
		Cases          int64 `json:"cases"`
		ActiveRuns     int64 `json:"active_runs"`
		Sources        int64 `json:"sources"`
		ObservedEvents int64 `json:"observed_events"`
	} `json:"defensive"`
	ClosedLoop struct {
		Cycles int64 `json:"cycles"`
	} `json:"closed_loop"`
	// Flow counts how far the open findings (not closed, not dismissed) have come:
	// reproduced, then checked against the defense, then improved where it missed.
	// Each count is the total of the list it opens (FindingFilter, purpleFilters).
	Flow struct {
		Open       int64 `json:"open"`
		Reproduced int64 `json:"reproduced"`
		Checked    int64 `json:"checked"` // a run was compared with its logs
		Manual     int64 `json:"manual"`  // someone wrote down what they saw, and no later run says
		Missed     int64 `json:"missed"`  // by either
		// Retests against a decision (findings.retest_flag), of any state.
		Recurred int64 `json:"recurred"`
		Conflict int64 `json:"conflict"`
		// Overdue are open ones past their deadline, Regressed those the defense
		// noticed or stopped before and not in the last run.
		Overdue   int64 `json:"overdue"`
		Regressed int64 `json:"regressed"`
	} `json:"flow"`
	GeneratedAt time.Time `json:"generated_at"`
}

func (d *DB) GetAegisOverview(ctx context.Context) (*AegisOverview, error) {
	out := &AegisOverview{}
	// One statement provides a consistent MVCC snapshot across all engines.
	err := d.QueryRowContext(ctx, purpleOverviewCTE+` SELECT
 (SELECT count(*) FROM tasks WHERE deleted_at IS NULL AND archived_at IS NULL),
 (SELECT count(*) FROM tasks WHERE deleted_at IS NULL AND archived_at IS NULL AND status='running' AND NOT paused),
 (SELECT count(*) FROM findings),
 (SELECT count(*) FROM assets),
 (SELECT count(*) FROM defensive_cases),
 (SELECT count(*) FROM defensive_case_runs WHERE status IN ('queued','running')),
 (SELECT count(*) FROM security_sources WHERE enabled AND octet_length(secret_cipher)>0),
 (SELECT COALESCE(sum((payload#>>'{analysis,observed_count}')::bigint),0) FROM defensive_cases),
 (SELECT count(*) FROM closed_loop_iterations),
 (SELECT count(*) FROM findings WHERE status IN `+openFindingStatusSQL+`),
 (SELECT count(*) FROM findings WHERE status IN `+openFindingStatusSQL+` AND confidence='observed'),
 flow.checked,flow.manual,flow.missed,
 (SELECT count(*) FROM findings WHERE retest_flag='recurred'),
 (SELECT count(*) FROM findings WHERE retest_flag='conflict'),
 (SELECT count(*) FROM findings f WHERE `+findingDueSQL+`<now()),flow.regressed,
 statement_timestamp()
 FROM (SELECT count(*) FILTER(WHERE `+purpleFilters["checked"]+`) AS checked,count(*) FILTER(WHERE `+purpleFilters["manual"]+`) AS manual,
 count(*) FILTER(WHERE `+purpleFilters["missed"]+`) AS missed,count(*) FILTER(WHERE `+purpleFilters["regressed"]+`) AS regressed FROM overview) flow`).Scan(
		&out.Offensive.Tasks, &out.Offensive.ActiveTasks, &out.Offensive.Findings, &out.Offensive.Assets,
		&out.Defensive.Cases, &out.Defensive.ActiveRuns, &out.Defensive.Sources, &out.Defensive.ObservedEvents,
		&out.ClosedLoop.Cycles,
		&out.Flow.Open, &out.Flow.Reproduced, &out.Flow.Checked, &out.Flow.Manual, &out.Flow.Missed, &out.Flow.Recurred, &out.Flow.Conflict, &out.Flow.Overdue, &out.Flow.Regressed, &out.GeneratedAt,
	)
	if err != nil {
		return nil, err
	}
	return out, nil
}
