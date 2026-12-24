package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// TestFindingTriageAPI: what is decided about a finding over the API, its history, and
// what the exports carry of it.
func TestFindingTriageAPI(t *testing.T) {
	s, finding, request := trafficEvidenceServer(t)
	id := finding.FindingID
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, id)
		_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key='finding_due_days'`)
	})
	path := fmt.Sprintf("/api/exploration/findings/%d", id)
	patch := func(body string, code int) FindingDTO {
		t.Helper()
		w := request("PATCH", path, body)
		if w.Code != code {
			t.Fatalf("%s: %d %s, want %d", body, w.Code, w.Body, code)
		}
		var f FindingDTO
		if code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &f); err != nil {
				t.Fatal(err)
			}
		}
		return f
	}
	until := time.Now().Add(90 * 24 * time.Hour).UTC().Truncate(time.Second)

	patch(`{"status":"risk_accepted"}`, 400)
	patch(`{"status":"risk_accepted","reason":"낡은 장비","accepted_until":"2020-01-01T00:00:00Z"}`, 400)
	patch(`{"cvss":"9.8"}`, 400)
	patch(`{"due_at":"내일"}`, 400)
	f := patch(`{"cvss":"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}`, 200)
	if f.CVSS != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" || f.CVSSScore == nil || *f.CVSSScore != 7.5 {
		t.Fatalf("cvss %+v", f)
	}
	f = patch(fmt.Sprintf(`{"due_at":%q}`, until.Format(time.RFC3339)), 200)
	if !f.DueChosen || f.DueAt == nil || !f.DueAt.Equal(until) {
		t.Fatalf("due %+v", f)
	}
	if f = patch(`{"due_at":""}`, 200); f.DueChosen || f.DueAt == nil {
		t.Fatalf("due by severity %+v", f)
	}
	f = patch(fmt.Sprintf(`{"status":"risk_accepted","reason":"낡은 장비","accepted_until":%q}`, until.Format(time.RFC3339)), 200)
	if f.Status != db.FindingRiskAccepted || f.AcceptedReason != "낡은 장비" || f.AcceptedUntil == nil || f.DueAt != nil {
		t.Fatalf("accepted %+v", f)
	}
	patch(fmt.Sprintf(`{"due_at":%q}`, until.Format(time.RFC3339)), 400)

	var history struct {
		Changes []db.FindingChange `json:"changes"`
	}
	w := request("GET", path+"/changes", "")
	if err := json.Unmarshal(w.Body.Bytes(), &history); err != nil || w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	fields := []string{}
	for _, c := range history.Changes {
		fields = append(fields, c.Field)
	}
	if strings.Join(fields, " ") != "status due due cvss" || !strings.HasPrefix(history.Changes[0].Reason, "낡은 장비 (") {
		t.Fatalf("history %+v", history.Changes)
	}

	for _, format := range []string{"md-single", "csv", "json", "sarif"} {
		w := request("GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=%s", id, format), "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), "낡은 장비") || !strings.Contains(w.Body.String(), "7.5") {
			t.Fatalf("%s: %d %s", format, w.Code, w.Body)
		}
	}

	if w := request("PUT", "/api/settings", `{"finding_due_days":{"critical":1,"high":2,"medium":3,"low":-4}}`); w.Code != 400 {
		t.Fatalf("negative days: %d %s", w.Code, w.Body)
	}
	w = request("PUT", "/api/settings", `{"finding_due_days":{"critical":1,"high":2,"medium":3,"low":4}}`)
	var settings struct {
		Days db.FindingDuePolicy `json:"finding_due_days"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &settings); err != nil || w.Code != 200 || settings.Days.Low != 4 {
		t.Fatalf("days: %d %s", w.Code, w.Body)
	}
}

// TestTaskTestAreas: a fact names the areas it tested, however the model writes them; a
// person adds what no record tells; and the report counts both.
func TestTaskTestAreas(t *testing.T) {
	s, finding, request := trafficEvidenceServer(t)
	var task, exploration int64
	if err := s.m.pg.QueryRow(`SELECT t.id,t.exploration_id FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$1`, finding.FindingID).Scan(&task, &exploration); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.SetFindingCWE(finding.FindingID, "CWE-639"); err != nil {
		t.Fatal(err)
	}
	ts := agent.NewToolSet(s.m.pg.Exploration(exploration), "worker")
	ts.SetTaskID(task)
	fact := workflowTool(t, ts.WorkerTools(), "record_fact")
	var before db.TaskTestRecords
	if records, err := s.m.pg.TaskTestRecords(t.Context(), task); err != nil {
		t.Fatal(err)
	} else {
		before = *records
	}
	workflowCall(t, t.Context(), fact, map[string]any{"summary": "로그인 시도 제한이 있다", "wstg": []string{"WSTG-ATHN-03", "ATHN", "모름"}}, false)
	workflowCall(t, t.Context(), fact, map[string]any{"facts": []any{map[string]any{"summary": "주입되지 않는다", "wstg": "INPV, CLNT"}, map[string]any{"summary": "영역을 적지 않았다"}}}, false)

	area := fmt.Sprintf("/api/tasks/%d/test-areas/", task)
	for path, body := range map[string]string{area + "NOPE": `{"state":"tested","note":"a"}`, area + "BUSL": `{"state":"tested","note":" "}`, area + "CONF": `{"state":"found","note":"a"}`} {
		if w := request("PUT", path, body); w.Code != 400 {
			t.Errorf("%s %s: %d %s", path, body, w.Code, w.Body)
		}
	}
	if w := request("PUT", "/api/tasks/999999999/test-areas/BUSL", `{"state":"tested","note":"a"}`); w.Code != 404 {
		t.Errorf("no task: %d %s", w.Code, w.Body)
	}
	for _, put := range [][2]string{{"BUSL", `{"state":"tested","note":"주문 흐름을 손으로 확인"}`}, {"APIT", `{"state":"excluded","note":"API 없음"}`}, {"SESS", `{"state":"tested","note":"a"}`}, {"SESS", `{"state":""}`}} {
		if w := request("PUT", area+put[0], put[1]); w.Code != 200 {
			t.Fatalf("%v: %d %s", put, w.Code, w.Body)
		}
	}
	w := request("GET", fmt.Sprintf("/api/tasks/%d/report", task), "")
	var got report.Task
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	want := map[string]string{"ATHZ": "found", "ATHN": "tested", "INPV": "tested", "CLNT": "tested", "BUSL": "tested", "APIT": "excluded", "SESS": "none", "CONF": "none"}
	for _, a := range got.Scope.Areas {
		if state, ok := want[a.Code]; ok && a.State != state {
			t.Errorf("%s is %s, want %s", a.Code, a.State, state)
		}
		if a.Code == "ATHN" && a.Facts != 1 {
			t.Errorf("a fact that names an area twice counts %d", a.Facts)
		}
	}
	if got.Scope.Unmarked != before.Unmarked+1 {
		t.Errorf("%d facts name no area, want %d", got.Scope.Unmarked, before.Unmarked+1)
	}
	w = request("GET", fmt.Sprintf("/api/tasks/%d/report?format=md&share=1", task), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "**공유용**") || strings.Contains(w.Body.String(), "발견 당시 증거") {
		t.Fatalf("shared: %d %s", w.Code, w.Body)
	}
}
