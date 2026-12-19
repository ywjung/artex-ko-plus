package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/selfupdate"
)

// A build that cannot update itself must say so without contacting the release
// host, and must refuse to install anything.
func TestUpdateUnavailableInSourceBuild(t *testing.T) {
	if selfupdate.Supported {
		t.Skip("this build updates itself")
	}
	// The zero Server has no manager: reaching the release lookup would panic.
	s := &Server{}

	rec := httptest.NewRecorder()
	s.updateCheck(rec, httptest.NewRequest(http.MethodGet, "/api/update/check?force=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("check: status %d", rec.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["supported"] != false {
		t.Fatalf("supported = %v, want false", out["supported"])
	}
	for _, key := range []string{"error", "latest", "has_update"} {
		if _, present := out[key]; present {
			t.Errorf("check reported %q for a build that cannot update", key)
		}
	}
	if out["current"] != BuildVersion {
		t.Errorf("current = %v, want %q", out["current"], BuildVersion)
	}

	rec = httptest.NewRecorder()
	s.updateApply(rec, httptest.NewRequest(http.MethodPost, "/api/update/apply", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("apply: status %d, want 400", rec.Code)
	}
}
