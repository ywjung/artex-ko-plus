package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

// A directly-chosen window is the one every part of the SIEM screen reads:
// the overview, a trace and its export, and a rule's false positive examples.
// Only the ingestion status looks at now.
func TestSIEMCustomWindow(t *testing.T) {
	s, request := defensiveAPIFixture(t)
	start := time.Now().UTC().Add(-40 * 24 * time.Hour).Truncate(time.Hour)
	end := start.Add(3 * time.Hour)
	at := start.Add(time.Hour)
	const stamp = "2006-01-02T15:04:05.000Z"
	var mu sync.Mutex
	var searches []string
	remote := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const shards = `"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0}`
		switch {
		case strings.HasSuffix(r.URL.Path, "/_field_caps"):
			fmt.Fprint(w, `{"indices":["web-1"],"fields":{"path":{"keyword":{"aggregatable":true}},"source_ip":{"ip":{"aggregatable":true}},"status":{"integer":{"aggregatable":true}}}}`)
		case strings.HasSuffix(r.URL.Path, "/findings/_search"):
			fmt.Fprintf(w, `{"total_findings":1,"findings":[{"id":"f1","detectorId":"d1","index":"web-1","timestamp":%d,"queries":[{"id":"r1","name":"SQL injection","tags":["high"]}],`+
				`"related_doc_ids":["a1"],"document_list":[{"index":"web-1","id":"a1","found":true,"document":%q}]}]}`, at.UnixMilli(),
				fmt.Sprintf(`{"@timestamp":%q,"source_ip":"10.0.0.7","path":"/s"}`, at.Format(time.RFC3339)))
		case !strings.HasPrefix(r.URL.Path, "/web-"): // the detectors: none
			fmt.Fprintf(w, `{%s,"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`, shards)
		default:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			searches = append(searches, string(mustJSON(body)))
			mu.Unlock()
			fmt.Fprintf(w, `{%s,"hits":{"total":{"value":1,"relation":"eq"},"hits":[{"_index":"web-1","_id":"e1","_source":{"@timestamp":%q,"path":"/s"}}]},"aggregations":{}}`,
				shards, at.Format(time.RFC3339))
		}
	}))
	t.Cleanup(remote.Close)
	pin := sha256.Sum256(remote.Certificate().Raw)
	config := securitysource.Config{Type: securitysource.TypeOpenSearch, BaseURL: remote.URL, TLSFingerprint: hex.EncodeToString(pin[:]),
		Streams: []securitysource.LogStream{{Index: "web-*", Kind: "audit"}, {Index: "web-*", Kind: "alert", Findings: "artex_web"}}}
	cipher, err := s.encryptSourceCredentials(securitysource.Credentials{Username: "reader", Password: "siem-fixture-only"})
	if err != nil {
		t.Fatal(err)
	}
	source, err := s.m.pg.SaveSecuritySource(t.Context(), 0, 0, "siem window fixture", config, true, cipher)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM security_sources WHERE id=$1`, source.ID) })
	if _, err = s.m.pg.SaveSIEMTriage(t.Context(), source.ID, []db.SIEMTriageGroup{{Rule: "SQL injection", SourceIP: "10.0.0.7", ReviewedThrough: at}},
		securitysource.TriageClosed, "false_positive", ""); err != nil {
		t.Fatal(err)
	}
	window := url.Values{"range": {"custom"}, "start": {start.Format(time.RFC3339)}, "end": {end.Format(time.RFC3339)}}
	read := func(path string, more ...string) string {
		t.Helper()
		query := url.Values{}
		for k, v := range window {
			query[k] = v
		}
		for i := 0; i < len(more); i += 2 {
			query.Set(more[i], more[i+1])
		}
		searches = nil
		w := request("GET", fmt.Sprintf("/api/purple/sources/%d/%s?%s", source.ID, path, query.Encode()), "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	inWindow := func(path string) {
		t.Helper()
		if len(searches) == 0 {
			t.Fatalf("%s searched nothing", path)
		}
		for _, search := range searches {
			if !strings.Contains(search, `"gte":"`+start.Format(stamp)+`"`) || !strings.Contains(search, `"lt":"`+end.Format(stamp)+`"`) {
				t.Errorf("%s left the chosen window: %s", path, search)
			}
		}
	}

	var overview securitysource.Overview
	if err = json.Unmarshal([]byte(read("overview")), &overview); err != nil {
		t.Fatal(err)
	}
	if !overview.Start.Equal(start) || !overview.End.Equal(end) || time.Since(overview.IngestAt) > time.Minute {
		t.Errorf("overview %s – %s, streams judged at %s", overview.Start, overview.End, overview.IngestAt)
	}
	read("trace", "source_ip", "10.0.0.7")
	inWindow("trace")
	if file := read("trace/export", "format", "json"); !strings.Contains(file, `"range":"custom"`) && !strings.Contains(file, `"range": "custom"`) {
		t.Errorf("the export does not say its period was chosen: %s", file)
	}
	inWindow("trace/export")
	// The CSV has the clock of who asked for it, the JSON UTC.
	if file, want := read("trace/export", "format", "csv", "tz", "540"), at.In(time.FixedZone("", 9*3600)).Format(time.RFC3339); !strings.Contains(file, want+",web-1") {
		t.Errorf("the CSV does not say %s: %s", want, file)
	}
	read("rule-examples", "rule", "SQL injection")
	inWindow("rule-examples")
}
