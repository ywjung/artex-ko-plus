package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Agents leave files in the work dir. A link among them must not make the file browser
// show or change a file outside of it, and can still be removed.
func TestWorkspaceStaysInsideTheWorkDir(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "jwt.key")
	if err := os.WriteFile(secret, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	task := filepath.Join(dir, "tasks", "1")
	if err := os.MkdirAll(task, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"key.txt": secret, "folder": outside} {
		if err := os.Symlink(target, filepath.Join(task, name)); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{m: &Manager{dir: dir}}
	call := func(h http.HandlerFunc, method, url, body string) (int, string) {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(method, url, strings.NewReader(body)))
		return w.Code, w.Body.String()
	}

	for name, c := range map[string]struct {
		h                 http.HandlerFunc
		method, url, body string
	}{
		"read":               {s.wsRead, "GET", "/?path=tasks/1/key.txt", ""},
		"read in a folder":   {s.wsRead, "GET", "/?path=tasks/1/folder/jwt.key", ""},
		"download":           {s.wsDownload, "GET", "/?path=tasks/1/key.txt", ""},
		"list":               {s.wsList, "GET", "/?path=tasks/1/folder", ""},
		"write":              {s.wsWrite, "POST", "/", `{"path":"tasks/1/key.txt","content":"x"}`},
		"write to a folder":  {s.wsWrite, "POST", "/", `{"path":"tasks/1/folder/new","content":"x"}`},
		"create a folder":    {s.wsMkdir, "POST", "/", `{"path":"tasks/1/folder/new"}`},
		"delete in a folder": {s.wsDelete, "DELETE", "/?path=tasks/1/folder/jwt.key", ""},
	} {
		if code, body := call(c.h, c.method, c.url, c.body); code < 400 || strings.Contains(body, "top-secret") {
			t.Errorf("%s followed a link: %d %s", name, code, body)
		}
	}
	if raw, _ := os.ReadFile(secret); string(raw) != "top-secret" {
		t.Errorf("the file outside changed: %q", raw)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 1 {
		t.Errorf("files appeared outside: %v", entries)
	}

	if code, body := call(s.wsDelete, "DELETE", "/?path=tasks/1/key.txt", ""); code != 200 {
		t.Errorf("a link cannot be removed: %d %s", code, body)
	}
	if code, body := call(s.wsWrite, "POST", "/", `{"path":"tasks/1/a/note.md","content":"hello"}`); code != 200 {
		t.Errorf("write: %d %s", code, body)
	}
	for name, h := range map[string]http.HandlerFunc{"read": s.wsRead, "download": s.wsDownload} {
		if code, body := call(h, "GET", "/?path=tasks/1/a/note.md", ""); code != 200 || !strings.Contains(body, "hello") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if code, body := call(s.wsList, "GET", "/?path=", ""); code != 200 || !strings.Contains(body, `"path":"tasks"`) {
		t.Errorf("list: %d %s", code, body)
	}
}
