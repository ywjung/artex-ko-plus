package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/investigation"
)

func TestAegisOverviewRequiresAuthentication(t *testing.T) {
	s := &Server{jwtKey: []byte("aegis-test-only-key")}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/api/aegis/overview", nil))
	if w.Code != 401 {
		t.Fatalf("unauthenticated overview: %d", w.Code)
	}
}

func TestAegisOverviewStandaloneCaseDoesNotCreateFinding(t *testing.T) {
	s, _, request := purpleAPIFixture(t)
	before, err := s.m.pg.GetAegisOverview(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	input := map[string]any{
		"title": "Standalone overview fixture", "question": "Review historical accesses",
		"scope":   investigation.Scope{Target: "overview.example", Start: now.Add(-time.Hour), End: now.Add(-time.Minute)},
		"mapping": investigation.DefaultMapping(), "source_kind": "file", "file_label": "test audit export",
		"files":              []investigation.InputFile{{Name: "overview.jsonl", Content: fmt.Sprintf(`{"id":"overview-private-event","timestamp":%q,"target":"overview.example","path":"/login","status":401}`, now.Add(-30*time.Minute).Format(time.RFC3339Nano))}},
		"coverage_confirmed": true,
	}
	raw, _ := json.Marshal(input)
	w := request("POST", "/api/defensive/cases", string(raw))
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var saved struct {
		ID string `json:"id"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM defensive_cases WHERE id=$1`, saved.ID) })
	w = request("GET", "/api/aegis/overview", "")
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("overview: %d %s", w.Code, w.Body)
	}
	var after db.AegisOverview
	if err = json.Unmarshal(w.Body.Bytes(), &after); err != nil {
		t.Fatal(err)
	}
	if after.Defensive.Cases != before.Defensive.Cases+1 || after.Defensive.ObservedEvents != before.Defensive.ObservedEvents+1 || after.Offensive.Findings != before.Offensive.Findings {
		t.Fatalf("case and finding counts mixed: before=%+v after=%+v", before, after)
	}
	if after.GeneratedAt.IsZero() || strings.Contains(w.Body.String(), "overview-private-event") || strings.Contains(w.Body.String(), "Review historical") {
		t.Fatal("overview must return counts, not raw case evidence")
	}
}

func TestAegisOverviewCountsHowFarOpenFindingsHaveCome(t *testing.T) {
	s, id, request := purpleAPIFixture(t)
	flow := func() (out [5]int64) {
		t.Helper()
		w := request("GET", "/api/aegis/overview", "")
		var got db.AegisOverview
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
			t.Fatalf("overview: %d %s", w.Code, w.Body)
		}
		return [5]int64{got.Flow.Open, got.Flow.Reproduced, got.Flow.Checked, got.Flow.Manual, got.Flow.Missed}
	}
	start := flow()
	expect := func(what string, open, reproduced, checked, manual, missed int64) {
		t.Helper()
		got := flow()
		if want := [5]int64{start[0] + open, start[1] + reproduced, start[2] + checked, start[3] + manual, start[4] + missed}; got != want {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	exec := func(q string) {
		t.Helper()
		if _, err := s.m.pg.Exec(q, id); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE findings SET confidence='observed' WHERE id=$1`)
	expect("reproduced", 0, 1, 0, 0, 0)

	path := fmt.Sprintf("/api/exploration/findings/%d/defense", id)
	w := request("PUT", path, `{"expected_revision":0,"hypothesis":"h","rule_format":"query","rule_text":"index=app"}`)
	var plan struct {
		EvidenceVersion   int64  `json:"evidence_version"`
		SourceFingerprint string `json:"source_fingerprint"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &plan); err != nil || w.Code != 200 {
		t.Fatalf("plan: %d %s", w.Code, w.Body)
	}
	expect("a plan alone checks nothing", 0, 1, 0, 0, 0)
	body := fmt.Sprintf(`{"plan_revision":1,"expected_evidence_version":%d,"expected_source_fingerprint":%q,"detection":"missed","prevention":"not_blocked","evidence":"no event","observed_at":%q}`,
		plan.EvidenceVersion, plan.SourceFingerprint, time.Now().UTC().Add(-time.Minute).Format(time.RFC3339))
	if w := request("POST", path+"/validations", body); w.Code != 200 && w.Code != 201 {
		t.Fatalf("validation: %d %s", w.Code, w.Body)
	}
	expect("written down as missed, which is no run", 0, 1, 0, 1, 1)
	exec(`UPDATE findings SET evidence=evidence||'!' WHERE id=$1`)
	expect("a check of older evidence no longer counts", 0, 1, 0, 0, 0)
	exec(`UPDATE findings SET status='fixed' WHERE id=$1`)
	expect("a closed finding is no work", -1, 0, 0, 0, 0)
}

func TestTaskComparisonRejectsWhatIsNotAnEarlierDiagnosis(t *testing.T) {
	_, _, request := purpleAPIFixture(t)
	for path, want := range map[string]int{
		"/api/tasks/999999999/comparison":          200,
		"/api/tasks/999999999/comparison?base=1":   404,
		"/api/tasks/999999999/comparison?base=abc": 400,
		"/api/tasks/0/comparison":                  400,
	} {
		if w := request("GET", path, ""); w.Code != want {
			t.Errorf("%s: %d %s, want %d", path, w.Code, w.Body, want)
		}
	}
}
