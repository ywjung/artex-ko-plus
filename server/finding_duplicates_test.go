package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingDuplicatesAPI(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is required for isolated PostgreSQL integration tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	s := &Server{m: &Manager{pg: pg}}
	task, err := pg.CreateTask("duplicates", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteTask(task.ID)
	var ids []int64
	for _, f := range [][2]string{{"medium", "/ftp 디렉터리 목록 노출"}, {"high", "/ftp/a.md 기밀 문서 노출"}, {"low", "/ftp/b.kdbx 노출"}} {
		id, err := pg.AddFinding(task.ID, 0, "정보 노출", f[1], f[0], "", "", "w", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	defer pg.Exec(`DELETE FROM findings WHERE id = ANY($1::bigint[])`, ids)
	groups := func() []db.DuplicateGroup {
		t.Helper()
		w := httptest.NewRecorder()
		s.findingDuplicates(w, httptest.NewRequest("GET", fmt.Sprintf("/?task_id=%d", task.ID), nil))
		var out struct{ Groups []db.DuplicateGroup }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || out.Groups == nil {
			t.Fatalf("%d %s (%v)", w.Code, w.Body, err)
		}
		return out.Groups
	}
	distinct := func(body string) int {
		w := httptest.NewRecorder()
		s.markFindingsDistinct(w, httptest.NewRequest("POST", "/", strings.NewReader(body)))
		return w.Code
	}

	if g := groups(); len(g) != 1 || len(g[0].Findings) != 3 || g[0].KeepID != ids[1] || g[0].Path != "/ftp" {
		t.Fatalf("groups: %+v", g)
	}
	for _, body := range []string{`{"ids":[]}`, fmt.Sprintf(`{"ids":[%d,%d]}`, ids[0], ids[0]), `x`} {
		if code := distinct(body); code != 400 {
			t.Errorf("%s answered %d", body, code)
		}
	}
	// Out of order and twice: the pair is stored once.
	for range 2 {
		if code := distinct(fmt.Sprintf(`{"ids":[%d,%d]}`, ids[1], ids[0])); code != 200 {
			t.Fatalf("marking a pair answered %d", code)
		}
	}
	if g := groups(); len(g) != 1 || len(g[0].Findings) != 2 {
		t.Errorf("after telling two apart: %+v", g)
	}
	if _, _, _, err := pg.SetFindingStatusWithNotify(t.Context(), ids[2], db.FindingDuplicate); err != nil {
		t.Fatal(err)
	}
	if g := groups(); len(g) != 0 {
		t.Errorf("a finding marked as duplicate is suggested again: %+v", g)
	}
}
