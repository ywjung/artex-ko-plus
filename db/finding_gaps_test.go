package db

import (
	"slices"
	"testing"
	"time"
)

func TestRequestSigns(t *testing.T) {
	for _, tc := range []struct {
		class, name   string
		setting, hard bool
	}{
		{"SQL Injection", "/rest/user/login 인증 우회", false, false},
		{"보안설정 미흡 (Missing Security Headers)", "CORS 정책", true, false},
		{"CORS wildcard / Information Exposure", "버전 노출", false, false}, // the version is requested
		{"JWT", "alg=none 허용", false, true},
		{"BOLA / 과도한 데이터 노출", "/rest/basket/{id}", false, true},
		{"SQL Injection / BOLA", "/rest/x", false, false}, // the injection shows
		{"알 수 없는 분류", "이름", false, false},
	} {
		if setting, hard := shapeOf(tc.class, tc.name, "").requestSigns(); setting != tc.setting || hard != tc.hard {
			t.Errorf("%s %s: setting=%t hard=%t", tc.class, tc.name, setting, hard)
		}
	}
}

func TestAttackInInput(t *testing.T) {
	for class, want := range map[string]bool{"Stored XSS": true, "SQL Injection / 정보 노출": true, "BOLA": false, "Path Traversal": false, "": false} {
		if got := shapeOf(class, "이름", "").inInput(); got != want {
			t.Errorf("%s: %t", class, got)
		}
	}
}

func TestRequestPaths(t *testing.T) {
	evidence := "POST http://target:3000/api/Feedbacks/ 200\nGET /rest/basket/7?x=1 200\nfile at /etc/app/x.js"
	if got := shapeOf("XSS", "피드백 저장형 XSS", "요약").requestPaths(evidence); !slices.Equal(got, []string{"/api/feedbacks", "/rest/basket/{id}"}) {
		t.Errorf("from the evidence: %v", got)
	}
	if got := shapeOf("XSS", "/api/Users XSS", "요약").requestPaths(evidence); !slices.Equal(got, []string{"/api/users"}) {
		t.Errorf("the name goes first: %v", got)
	}
}

func TestOpenFindings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	created, err := d.CreateTaskWithOptions("탐지 공백", "시험", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	task := created.ID
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, task)
	id, err := d.AddFinding(task, 0, "SQL Injection", "/rest/user/login 인증 우회", "high", "요약", "증거", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	closed, err := d.AddFinding(task, 0, "SQL Injection", "/rest/x 닫힌 것", "high", "요약", "증거", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFinding(id)
		_, _ = d.DeleteFinding(closed)
	}()
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE tasks SET first_run_at=$2 WHERE id=$1`, []any{task, at}},
		{`UPDATE findings SET created_at=$2 WHERE id=$1`, []any{id, at.Add(20 * time.Minute)}},
		{`UPDATE findings SET status='false_positive' WHERE id=$1`, []any{closed}},
		{`INSERT INTO finding_retests(finding_id,status,snapshot,started_at,finished_at) VALUES($1,'completed','{}',$2,$3)`, []any{id, at.Add(24 * time.Hour), at.Add(25 * time.Hour)}},
	} {
		if _, err := d.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	list, err := d.OpenFindings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(list, func(f *OpenFinding) bool { return f.ID == closed }) {
		t.Error("a dismissed finding is listed")
	}
	i := slices.IndexFunc(list, func(f *OpenFinding) bool { return f.ID == id })
	if i < 0 {
		t.Fatal("the open finding is missing")
	}
	f := list[i]
	w := f.Requests.Windows
	if f.TaskID != task || !f.Input || !slices.Equal(f.Requests.Paths, []string{"/rest/user/login"}) || len(w) != 2 ||
		!w[0].Start.Equal(at.Add(24*time.Hour-time.Minute)) || !w[0].End.Equal(at.Add(25*time.Hour+time.Minute)) ||
		!w[1].Start.Equal(at.Add(-time.Minute)) || !w[1].End.Equal(at.Add(21*time.Minute)) {
		t.Errorf("%+v windows %v", f, w)
	}
}
