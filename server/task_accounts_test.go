package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestTaskAccountsAPI: an account's secrets go in, reach the agents, and are in no answer,
// no row as they are, and no archive.
func TestTaskAccountsAPI(t *testing.T) {
	s, finding, request := trafficEvidenceServer(t)
	task := s.findingTaskID(finding.FindingID)
	path := "/api/tasks/" + task + "/accounts"
	const password, totp = "s3cret-비밀번호", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	call := func(method, path, body string, code int) taskAccountDTO {
		t.Helper()
		w := request(method, path, body)
		if w.Code != code {
			t.Fatalf("%s %s %s: %d %s, want %d", method, path, body, w.Code, w.Body, code)
		}
		if strings.Contains(w.Body.String(), "s3cret") || strings.Contains(w.Body.String(), "GEZDG") || strings.Contains(w.Body.String(), "ealed") {
			t.Fatalf("답에 비밀이 있습니다: %s", w.Body)
		}
		a := taskAccountDTO{TaskAccount: &db.TaskAccount{}}
		if code < 300 {
			if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
				t.Fatal(err)
			}
		}
		return a
	}
	for _, bad := range []string{
		`{"label":"","username":"a"}`, `{"label":"a","username":" "}`, `{"label":"a","username":"a","login_url":"javascript:alert(1)"}`,
		`{"label":"a","username":"a","password":"a\nb"}`, `{"label":"a","username":"a","totp":"123456"}`, `{`,
	} {
		call("POST", path, bad, 400)
	}
	a := call("POST", path, fmt.Sprintf(`{"label":"일반 사용자","username":"alice","login_url":"http://shop.test/login","note":"두 줄\n메모","password":%q,"totp":%q}`, password, totp), 201)
	if !a.HasPassword || !a.HasTOTP || a.Unreadable || a.PasswordUnhidden || a.Note != "두 줄 메모" {
		t.Fatalf("added %+v", a.TaskAccount)
	}
	got := s.taskTestAccounts(task)
	if len(got) != 1 || got[0].Password != password || string(got[0].TOTP) != "12345678901234567890" || got[0].Username != "alice" {
		t.Fatalf("agents get %+v", got)
	}
	var sealed []byte
	if err := s.m.pg.QueryRow(`SELECT sealed FROM task_accounts WHERE id=$1`, a.ID).Scan(&sealed); err != nil || bytes.Contains(sealed, []byte("s3cret")) {
		t.Fatalf("stored as it is: %v", err)
	}

	one := fmt.Sprintf("%s/%d", path, a.ID)
	// A secret left out stays, and an empty one goes.
	if b := call("PATCH", one, `{"label":"일반 사용자 B","username":"bob","totp":""}`, 200); !b.HasPassword || b.HasTOTP || b.Label != "일반 사용자 B" || b.LoginURL != "" {
		t.Fatalf("edited %+v", b.TaskAccount)
	}
	if got = s.taskTestAccounts(task); got[0].Password != password || got[0].TOTP != nil || got[0].Username != "bob" {
		t.Fatalf("agents get %+v", got)
	}
	if b := call("PATCH", one, `{"label":"일반 사용자 B","username":"bob","password":"onlyletters"}`, 200); !b.PasswordUnhidden {
		t.Error("가리지 못하는 비밀번호라고 알리지 않았습니다")
	}
	if b := call("PATCH", one, `{"label":"일반 사용자 B","username":"bob","password":""}`, 200); b.HasPassword || b.PasswordUnhidden {
		t.Errorf("비밀번호가 없는 계정 %+v", b)
	}
	call("PATCH", one, fmt.Sprintf(`{"label":"일반 사용자 B","username":"bob","password":%q}`, password), 200)
	call("PATCH", path+"/999999", `{"label":"a","username":"a"}`, 404)
	call("DELETE", path+"/999999", "", 404)
	call("GET", "/api/tasks/999999/accounts", "", 404)

	// With another key the stored secret cannot be read: it is not used, and said so.
	key := s.jwtKey
	s.jwtKey = []byte("another key")
	rows, _ := s.m.pg.ListTaskAccounts(t.Context(), mustID(t, task))
	if len(s.taskTestAccounts(task)) != 0 || !s.taskAccountDTO(rows[0]).Unreadable {
		t.Fatal("읽지 못한 계정을 썼습니다")
	}
	s.jwtKey = key

	call("GET", path, "", 200)
	id := mustID(t, task)
	for i := 1; i < db.MaxTaskAccounts; i++ {
		call("POST", path, fmt.Sprintf(`{"label":"계정 %d","username":"u%d"}`, i, i), 201)
	}
	call("POST", path, `{"label":"하나 더","username":"u"}`, 400)
	call("DELETE", one, "", 200)
	if rows, err := s.m.pg.ListTaskAccounts(t.Context(), id); err != nil || len(rows) != db.MaxTaskAccounts-1 {
		t.Fatalf("%d left, %v", len(rows), err)
	}
	if err := s.m.pg.DeleteTask(id); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.m.pg.ListTaskAccounts(t.Context(), id); err != nil || len(rows) != 0 {
		t.Fatalf("지운 작업에 계정 %d개가 남았습니다: %v", len(rows), err)
	}
}

func mustID(t *testing.T, text string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestNewTaskAccounts: a new task has its accounts from its first step, or is not made.
func TestNewTaskAccounts(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	password := "pw"
	accounts, err := s.newTaskAccounts([]taskAccountReq{{Label: "a", Username: "u", Password: &password}})
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTaskWithOptions("시험 계정", "시험", db.TaskCreateOptions{Accounts: accounts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(mustID(t, task.ID)) })
	if got := s.taskTestAccounts(task.ID); len(got) != 1 || got[0].Password != "pw" {
		t.Fatalf("agents get %+v", got)
	}
	if _, err := s.newTaskAccounts(make([]taskAccountReq, db.MaxTaskAccounts+1)); err != db.ErrTaskAccountLimit {
		t.Fatal(err)
	}
}
