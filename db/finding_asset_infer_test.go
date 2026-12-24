package db

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

type findingAssetFixture struct {
	d                              *DB
	task                           *Task
	host                           string
	service, subdomain, login, api int64
}

// newFindingAssetFixture is a task on one host, the way a scan leaves it: a
// service, its subdomain and endpoints below it.
func newFindingAssetFixture(t *testing.T, withService bool) findingAssetFixture {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("자산 연결", "시험", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f := findingAssetFixture{d: d, task: task, host: fmt.Sprintf("app-%d.finding-asset.test", time.Now().UnixNano())}
	add := func(kind string, port any, url any, method any) int64 {
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,domain,port,url,method,service_type,task_ids) VALUES($1,$2,$3,$4,$5,CASE WHEN $1='service' THEN 'http' END,ARRAY[$6::bigint]) RETURNING id`,
			kind, f.host, port, url, method, task.ID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	f.subdomain = add("subdomain", nil, nil, nil)
	if withService {
		f.service = add("service", 3000, "http://"+f.host+":3000", nil)
	}
	f.login = add("endpoint", 3000, "http://"+f.host+":3000/login", "POST")
	f.api = add("endpoint", 3000, "http://"+f.host+":3000/api/items", "GET")
	t.Cleanup(func() {
		d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		d.Exec(`DELETE FROM assets WHERE $1=ANY(task_ids)`, task.ID)
		d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	return f
}

func (f findingAssetFixture) record(t *testing.T, in RecordFindingInput) *DBFinding {
	t.Helper()
	in.TaskID, in.VulnClass, in.Severity, in.Worker = f.task.ID, "idor", "high", "worker"
	out, err := f.d.Exploration(f.task.ExplorationID).RecordFinding(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return f.finding(t, out.FindingID)
}

func (f findingAssetFixture) finding(t *testing.T, id int64) *DBFinding {
	t.Helper()
	got, err := f.d.GetFinding(id)
	if err != nil || got == nil {
		t.Fatalf("finding %d: %v", id, err)
	}
	return got
}

func TestFindingWithoutAssetIsLinkedToTheHostItNames(t *testing.T) {
	f := newFindingAssetFixture(t, true)
	base := "http://" + f.host + ":3000"
	intent, err := f.d.Exploration(f.task.ExplorationID).AddIntent(map[string]any{"summary": "의도"}, 5, []int64{f.login, f.api}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		in   RecordFindingInput
		want []int64
	}{
		"the evidence passes through several endpoints of one host": {RecordFindingInput{Evidence: "curl " + base + "/login\ncurl '" + base + "/api/items?id=2'"}, []int64{f.service}},
		"an address outside the task is ignored":                    {RecordFindingInput{Summary: base + "/api/items", Evidence: "payload <img src=http://attacker.example/x>"}, []int64{f.service}},
		"another port of the host is its subdomain":                 {RecordFindingInput{Evidence: "http://" + f.host + ":9999/"}, []int64{f.subdomain}},
		"no address falls back to the targets of the intent":        {RecordFindingInput{IntentID: intent, Evidence: "GET /api/items 200"}, []int64{f.service}},
		"no address and no intent stays without an asset":           {RecordFindingInput{Evidence: "GET /api/items 200"}, nil},
		"only an outside address does not fall back to the intent":  {RecordFindingInput{IntentID: intent, Evidence: "http://attacker.example/x"}, nil},
		"two hosts of the task are ambiguous":                       {RecordFindingInput{Evidence: base + "/ and http://" + f.host + ":9999/"}, nil},
		"assets the reporter named are kept":                        {RecordFindingInput{AssetIDs: []int64{f.api}, Evidence: base + "/login"}, []int64{f.api}},
	} {
		if got := f.record(t, c.in); !slices.Equal(got.AssetIDs, c.want) {
			t.Errorf("%s: %v, want %v", name, got.AssetIDs, c.want)
		}
	}
}

func TestOldFindingsAreLinkedOnceExceptThoseWithEvidence(t *testing.T) {
	f := newFindingAssetFixture(t, false)
	text := "http://" + f.host + ":3000/api/items"
	add := func() int64 {
		id, err := f.d.AddFinding(f.task.ID, 0, "idor", "n", "high", text, "", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	plain, pinned := add(), add()
	var fingerprint string
	if err := f.d.QueryRow(`SELECT `+defenseSourceFingerprintSQL+` FROM findings f WHERE id=$1`, pinned).Scan(&fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Exec(`INSERT INTO finding_investigations(finding_id,evidence_version,source_fingerprint,payload) SELECT id,evidence_version,$2,'{}' FROM findings WHERE id=$1`, pinned, fingerprint); err != nil {
		t.Fatal(err)
	}
	tx, err := f.d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := linkFindingAssetsTx(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := f.finding(t, plain); !slices.Equal(got.AssetIDs, []int64{f.subdomain}) {
		t.Errorf("an old finding: %v, want the subdomain %d", got.AssetIDs, f.subdomain)
	}
	if got := f.finding(t, pinned); len(got.AssetIDs) != 0 {
		t.Errorf("a finding with an investigation was changed: %v", got.AssetIDs)
	}
}
