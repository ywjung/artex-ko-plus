package server

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// A multipart file above the 32 MiB memory limit is spilled to a temp file.
// net/http removes it only for the request it created itself, and the
// remote-access and CLI-token middlewares hand the handler r.WithContext(...),
// a copy. The handlers must therefore remove their own spill files.
func TestLargeUploadLeavesNoTempFileBehindRequestCopy(t *testing.T) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", "large.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(make([]byte, 33<<20)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		query  string
		handle func(*Server) http.HandlerFunc
	}{
		"workspace": {"?path=", func(s *Server) http.HandlerFunc { return s.wsUpload }},
		"chat":      {"?scope=session&id=sess1", func(s *Server) http.HandlerFunc { return s.chatUpload }},
	} {
		t.Run(name, func(t *testing.T) {
			spill := t.TempDir()
			t.Setenv("TMPDIR", spill)
			s := &Server{m: &Manager{dir: t.TempDir()}}
			handle := tc.handle(s)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handle(w, r.WithContext(context.WithValue(r.Context(), cliRequestKey{}, true)))
			}))
			resp, err := http.Post(srv.URL+"/"+tc.query, mw.FormDataContentType(), bytes.NewReader(body.Bytes()))
			if err != nil {
				srv.Close()
				t.Fatal(err)
			}
			resp.Body.Close()
			srv.Close() // returns once the handler and the server's own clean-up are done
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("upload status = %d", resp.StatusCode)
			}
			left, err := filepath.Glob(filepath.Join(spill, "multipart-*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(left) != 0 {
				t.Fatalf("%d spilled upload file(s) left in the temp dir: %v", len(left), left)
			}
		})
	}
}
