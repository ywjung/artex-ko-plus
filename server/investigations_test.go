package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/investigation"
	"github.com/Autumn-27/artex/securitysource"
)

func investigationAPIInput(t *testing.T, s *Server, id int64) investigationRequest {
	t.Helper()
	state, err := s.m.pg.GetInvestigationOverview(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	scope := investigation.Scope{Target: "app.example", PathPrefix: "/ftp", Start: time.Now().UTC().Add(-time.Hour), End: time.Now().UTC().Add(-time.Minute)}
	return investigationRequest{Title: "Historical access investigation", SourceKind: "file", FileLabel: "original web logs", Scope: scope, Mapping: investigation.DefaultMapping(), Files: []investigation.InputFile{{Name: "prior.jsonl", Content: fmt.Sprintf(`{"timestamp":%q,"id":"historical-no-uuid","target":"app.example","path":"/ftp/file.txt","status":200}`, scope.Start.Add(time.Minute).Format(time.RFC3339Nano))}}, CoverageConfirmed: true, ExpectedEvidenceVersion: &state.EvidenceVersion, ExpectedSourceFingerprint: state.SourceFingerprint}
}
func TestInvestigationAPIAuth(t *testing.T) {
	s := &Server{jwtKey: []byte("investigation-test-key")}
	for _, route := range []struct{ method, path string }{{"GET", "/api/exploration/findings/1/investigations"}, {"POST", "/api/exploration/findings/1/investigations"}, {"POST", "/api/exploration/findings/1/investigations/preview"}, {"GET", "/api/exploration/findings/1/investigations/2/export"}} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(route.method, route.path, strings.NewReader(`{}`)))
		if w.Code != 401 {
			t.Fatalf("%s: %d", route.path, w.Code)
		}
	}
}
func TestInvestigationAPIFileHistoryWithoutRetest(t *testing.T) {
	s, id, request := purpleAPIFixture(t)
	path := fmt.Sprintf("/api/exploration/findings/%d/investigations", id)
	in := investigationAPIInput(t, s, id)
	raw, _ := json.Marshal(in)
	w := request("POST", path, string(raw))
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var result db.FindingInvestigation
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Analysis.ObservedCount != 1 || len(result.Collection.Files) != 1 || result.Collection.Files[0].Content != "" {
		t.Fatalf("unexpected preview %+v", result)
	}
	detail := fmt.Sprintf("%s/%d", path, result.ID)
	w = request("GET", detail+"/export", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "historical-no-uuid") || w.Header().Get("Content-Disposition") == "" {
		t.Fatal("missing original export", w.Code)
	}
	w = request("GET", path, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "historical-no-uuid") {
		t.Fatal("history raw leakage")
	}
	var retests int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM finding_retests WHERE finding_id=$1`, id).Scan(&retests); err != nil || retests != 0 {
		t.Fatal("investigation started a scan", err)
	}
	in.CoverageConfirmed = false
	raw, _ = json.Marshal(in)
	w = request("POST", path, string(raw))
	if w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	if result.Collection.Complete {
		t.Fatal("unconfirmed coverage treated complete")
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence='changed' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if w = request("POST", path, string(raw)); w.Code != 409 {
		t.Fatal("stale snapshot accepted", w.Code, w.Body.String())
	}
}
func TestInvestigationSplunkAPIReadOnlyPreviewAndExport(t *testing.T) {
	s, id, request := purpleAPIFixture(t)
	path := fmt.Sprintf("/api/exploration/findings/%d/investigations", id)
	in := investigationAPIInput(t, s, id)
	var calls atomic.Int32
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/services/search/v2/jobs/export" || r.Method != "POST" {
			t.Error("unexpected Splunk endpoint", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-only-token" {
			t.Error("missing encrypted credentials")
		}
		_ = r.ParseForm()
		query := r.FormValue("search")
		if strings.Contains(query, "delete") || !strings.Contains(query, `app\\.example`) {
			t.Error("unsafe or unscoped query", query)
		}
		fmt.Fprintf(w, `{"preview":false,"lastrow":true,"result":{"_time":%q,"id":"historical-splunk","target":"app.example","path":"/ftp/file.txt"}}`+"\n", in.Scope.Start.Add(time.Minute).Format(time.RFC3339Nano))
	}))
	defer endpoint.Close()
	pin := sha256.Sum256(endpoint.Certificate().Raw)
	cfg := securitysource.Config{BaseURL: endpoint.URL, Index: "test_index", AuditSourcetype: "web", AlertSourcetype: "alerts", CorrelationField: "artex_verification_id", ActionField: "action", TLSFingerprint: hex.EncodeToString(pin[:])}
	encrypted, err := s.encryptSourceCredentials(securitysource.Credentials{Token: "test-only-token"})
	if err != nil {
		t.Fatal(err)
	}
	source, err := s.m.pg.SaveSecuritySource(t.Context(), 0, 0, "local mocked Splunk", cfg, true, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM security_sources WHERE id=$1`, source.ID) })
	in.SourceKind = "splunk"
	in.SourceID = source.ID
	in.ExpectedSourceRevision = source.Revision
	in.Files = nil
	in.Sourcetypes = []string{"web"}
	raw, _ := json.Marshal(in)
	w := request("POST", path+"/preview", string(raw))
	if w.Code != 200 || calls.Load() != 0 {
		t.Fatalf("preview searched remotely: %d %s", w.Code, w.Body)
	}
	w = request("POST", path, string(raw))
	if w.Code != 201 || calls.Load() != 1 {
		t.Fatalf("query: %d %s calls=%d", w.Code, w.Body, calls.Load())
	}
	var result db.FindingInvestigation
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	if result.SourceKind != "splunk" || result.Analysis.ObservedCount != 1 || result.Collection.Query == "" {
		t.Fatalf("missing live-query evidence %+v", result)
	}
	w = request("GET", fmt.Sprintf("%s/%d/export", path, result.ID), "")
	if strings.Contains(w.Body.String(), "test-only-token") || strings.Contains(w.Body.String(), "secret_cipher") {
		t.Fatal("credentials exposed")
	}
	if _, err = s.m.pg.SaveSecuritySource(t.Context(), source.ID, source.Revision, "changed", cfg, true, nil); err != nil {
		t.Fatal(err)
	}
	if w = request("POST", path, string(raw)); w.Code != 409 || calls.Load() != 1 {
		t.Fatal("stale source queried", w.Code, calls.Load())
	}
}

func TestInvestigationMarkerWindow(t *testing.T) {
	start := time.Date(2026, 10, 8, 9, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	const marker = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	collection := investigation.Collection{
		Events: []investigation.Event{
			{ID: "at-start", Timestamp: start, VerificationID: strings.ToUpper(marker), KnownARTEX: true, Raw: "source-at-start"},
			{ID: "before", Timestamp: start.Add(-time.Nanosecond), VerificationID: marker, KnownARTEX: true, Raw: "source-before"},
			{ID: "at-end", Timestamp: end, VerificationID: marker, KnownARTEX: true, Raw: "source-at-end"},
			{ID: "after", Timestamp: end.Add(time.Hour), VerificationID: marker, KnownARTEX: true, Raw: "source-after"},
			{ID: "another", Timestamp: start, VerificationID: "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee", KnownARTEX: true, Raw: "source-another"},
			{ID: "untrusted", Timestamp: start.Add(time.Second), VerificationID: marker, KnownARTEX: false, Raw: "source-untrusted"},
		},
		Stats:    investigation.Stats{KnownARTEX: 5, UnrecognizedMarkers: 1},
		Warnings: []string{"existing source limitation"},
	}
	boundInvestigationMarkers(&collection, []db.InvestigationVerification{{ID: marker, Start: start, End: end}})
	if !collection.Events[0].KnownARTEX || collection.Stats.KnownARTEX != 1 || collection.Stats.UnrecognizedMarkers != 5 {
		t.Fatalf("registered interval was not applied: %+v", collection)
	}
	for _, event := range collection.Events[1:] {
		if event.KnownARTEX {
			t.Errorf("outside or previously untrusted event was excluded: %s", event.ID)
		}
	}
	if collection.Events[1].Raw != "source-before" || collection.Events[2].Timestamp != end || len(collection.Events) != 6 || len(collection.Warnings) != 2 || collection.Warnings[0] != "existing source limitation" {
		t.Fatal("marker bounding changed evidence or discarded source limitations")
	}
	if !strings.Contains(collection.Warnings[1], "인증 수단이 아니므로") {
		t.Fatal("known marker was presented as authenticated source identity")
	}
	// No evidence or runs should remain an empty collection, not manufacture
	// marker matches, warnings, or empty provenance documents.
	empty := investigation.Collection{}
	boundInvestigationMarkers(&empty, nil)
	if empty.Events != nil || empty.Files != nil || empty.Warnings != nil || empty.Stats != (investigation.Stats{}) {
		t.Fatalf("empty collection mutated: %+v", empty)
	}
	withoutRuns := investigation.Collection{Events: []investigation.Event{{VerificationID: marker, KnownARTEX: true}}, Stats: investigation.Stats{KnownARTEX: 1}}
	boundInvestigationMarkers(&withoutRuns, nil)
	if withoutRuns.Events[0].KnownARTEX || withoutRuns.Stats.KnownARTEX != 0 || withoutRuns.Stats.UnrecognizedMarkers != 1 {
		t.Fatal("marker remained excluded without an actual registered run window")
	}
}

// What a diagnosis sent is no trace of an intruder, in the investigation of a finding or in
// one of its own, and stays none once the task is deleted.
func TestInvestigationsKnowTheDiagnosis(t *testing.T) {
	s, finding, request := purpleAPIFixture(t)
	task, err := s.m.pg.CreateTask("investigated diagnosis", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(task.ID) })
	if _, err := s.m.pg.StampFirstRun(task.ID, 0); err != nil {
		t.Fatal(err)
	}
	marker, err := s.m.pg.TaskVerificationID(task.ID)
	if err != nil || marker == "" {
		t.Fatal(marker, err)
	}
	now := time.Now().UTC()
	if _, err := s.m.pg.Exec(`UPDATE tasks SET status='done',first_run_at=$2,completed_at=$3 WHERE id=$1`, task.ID, now.Add(-50*time.Minute), now.Add(-40*time.Minute)); err != nil {
		t.Fatal(err)
	}
	line := func(id string, ago time.Duration, marker string) string {
		return fmt.Sprintf(`{"timestamp":%q,"id":%q,"target":"app.example","path":"/ftp/file.txt","status":200,"artex_verification_id":%q}`, now.Add(-ago).Format(time.RFC3339Nano), id, marker)
	}
	files := []investigation.InputFile{{Name: "web.jsonl", Content: strings.Join([]string{
		line("diagnosis", 45*time.Minute, marker), line("replayed", 20*time.Minute, marker), line("made-up", 45*time.Minute, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"), line("visitor", 45*time.Minute, "")}, "\n")}}
	check := func(when string) {
		t.Helper()
		ofFinding := investigationAPIInput(t, s, finding)
		ofFinding.Files = files
		alone := defensiveAPIInput()
		alone.Files = files
		for path, in := range map[string]any{fmt.Sprintf("/api/exploration/findings/%d/investigations", finding): ofFinding, "/api/defensive/cases": alone} {
			raw, _ := json.Marshal(in)
			w := request("POST", path, string(raw))
			var out struct {
				ID         int64 `json:"id,string"`
				Collection investigation.Collection
				Analysis   investigation.Analysis
			}
			if err := json.Unmarshal(w.Body.Bytes(), &out); w.Code != 201 || err != nil {
				t.Fatalf("%s, %s: %d %v", when, path, w.Code, err)
			}
			if path == "/api/defensive/cases" {
				t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM defensive_cases WHERE id=$1`, out.ID) })
			}
			for _, event := range out.Collection.Events {
				if event.KnownARTEX != (event.ID == "diagnosis") {
					t.Errorf("%s, %s: %s is ARTEX's: %v", when, path, event.ID, event.KnownARTEX)
				}
			}
			if out.Analysis.KnownARTEXCount != 1 || out.Analysis.ObservedCount != 3 || out.Collection.Stats.UnrecognizedMarkers != 2 {
				t.Errorf("%s, %s: %d of ARTEX, %d observed, %+v", when, path, out.Analysis.KnownARTEXCount, out.Analysis.ObservedCount, out.Collection.Stats)
			}
		}
	}
	check("finished")
	if err := s.m.pg.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	check("deleted")
}
