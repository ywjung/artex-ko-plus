package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/report"
)

func TestTaskReportAPI(t *testing.T) {
	s, finding, request := trafficEvidenceServer(t)
	var task int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id = $1`, finding.FindingID).Scan(&task); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET name = '로그인 우회', severity = 'critical', report = E'# 제목\n## 개요\n본문', created_at = '2026-12-21T20:00:00Z' WHERE id = $1`, finding.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE tasks SET name = '쇼핑몰 진단', first_run_at = '2026-12-21T19:00:00Z', completed_at = '2026-12-21T21:00:00Z' WHERE id = $1`, task); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/tasks/%d/report", task)
	scan := fmt.Sprintf(`{"target":"app","version":"1.0","report":%s}`, cveScan("2026-12-23T03:00:00Z", "filesystem", "4.17.4", "CVE-2020-8203"))
	if w := request("POST", fmt.Sprintf("/api/tasks/%d/cve-checks", task), scan); w.Code != 201 {
		t.Fatalf("scan: %d %s", w.Code, w.Body)
	}

	w := request("GET", path, "")
	var got report.Task
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatalf("report: %d %s, %v", w.Code, w.Body, err)
	}
	if got.ID != task || got.Title != "쇼핑몰 진단" || got.StartedAt.UTC().Hour() != 19 || got.FinishedAt == nil || len(got.Excluded) != 0 ||
		len(got.Findings) != 1 || got.Findings[0].ID != finding.FindingID || got.Findings[0].Report != "# 제목\n## 개요\n본문" ||
		len(got.CVE) != 1 || got.CVE[0].Target != "app" || got.CVE[0].Now != 1 {
		t.Fatalf("report = %s", w.Body)
	}

	w = request("GET", path+"?format=md&tz=540", "")
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/markdown") {
		t.Fatalf("markdown: %d %v", w.Code, w.Header())
	}
	for _, want := range []string{"# 침투 테스트 보고서: 쇼핑몰 진단\n", "2026-12-22 04:00 ~ 2026-12-22 06:00", "(UTC+09:00)", "[심각\\] 로그인 우회", "발견 시각**: 2026-12-22 05:00", "#### 개요\n본문", "| app | 1.0 | 1회 | 1건 | 1건 |"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("no %q in\n%s", want, w.Body)
		}
	}

	// A false positive is told apart and not counted.
	if _, err := s.m.pg.Exec(`UPDATE findings SET status = 'false_positive' WHERE id = $1`, finding.FindingID); err != nil {
		t.Fatal(err)
	}
	got = report.Task{}
	if err := json.Unmarshal(request("GET", path, "").Body.Bytes(), &got); err != nil || len(got.Findings) != 0 || len(got.Excluded) != 1 {
		t.Fatalf("excluded = %+v, %v", got, err)
	}

	for path, code := range map[string]int{
		"/api/tasks/0/report": 400, "/api/tasks/x/report": 400, path + "?format=pdf": 400, path + "?format=md&tz=x": 400, "/api/tasks/999999999/report": 404,
	} {
		if w := request("GET", path, ""); w.Code != code {
			t.Errorf("%s: %d %s, want %d", path, w.Code, w.Body, code)
		}
	}
}
