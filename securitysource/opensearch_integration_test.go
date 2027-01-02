package securitysource

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/investigation"
)

// TestOpenSearchIntegration runs against a real cluster with the security
// plugin and is skipped unless configured:
//
//	ARTEX_OPENSEARCH_URL             https://host:9200
//	ARTEX_OPENSEARCH_FINGERPRINT     SHA-256 (hex) of the node's leaf certificate
//	ARTEX_OPENSEARCH_ADMIN_USER      seeds fixtures and creates a restricted reader
//	ARTEX_OPENSEARCH_ADMIN_PASSWORD
//
// Every fixture uses a unique prefix and is removed afterwards. The code under
// test always runs as a reader limited to that prefix, as a real deployment
// would configure it.
func TestOpenSearchIntegration(t *testing.T) {
	baseURL := os.Getenv("ARTEX_OPENSEARCH_URL")
	if baseURL == "" {
		t.Skip("ARTEX_OPENSEARCH_URL is not set")
	}
	adminCfg, err := Validate(Config{Type: TypeOpenSearch, BaseURL: baseURL, TLSFingerprint: os.Getenv("ARTEX_OPENSEARCH_FINGERPRINT"), Streams: []LogStream{{Index: "unused", Kind: "audit"}}})
	if err != nil {
		t.Fatal(err)
	}
	admin := Credentials{Username: os.Getenv("ARTEX_OPENSEARCH_ADMIN_USER"), Password: os.Getenv("ARTEX_OPENSEARCH_ADMIN_PASSWORD")}
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	prefix := "artex-it-" + hex.EncodeToString(suffix) + "-"
	do := func(method, path, contentType string, body []byte) []byte {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, adminCfg.BaseURL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.SetBasicAuth(admin.Username, admin.Password)
		if body != nil {
			r.Header.Set("Content-Type", contentType)
		}
		res, err := client(adminCfg).Do(r)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		if res.StatusCode < 200 || res.StatusCode > 299 {
			t.Fatalf("%s %s: HTTP %d %s", method, path, res.StatusCode, out)
		}
		return out
	}
	doJSON := func(method, path string, body any) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		return do(method, path, "application/json", raw)
	}
	readerUser := prefix + "reader"
	t.Cleanup(func() {
		for _, path := range []string{"/_data_stream/" + prefix + "ds-app", "/" + prefix + "*", "/_index_template/" + prefix + "ds",
			"/_plugins/_security/api/rolesmapping/" + readerUser, "/_plugins/_security/api/internalusers/" + readerUser, "/_plugins/_security/api/roles/" + readerUser} {
			r, _ := http.NewRequest(http.MethodDelete, adminCfg.BaseURL+path, nil)
			r.SetBasicAuth(admin.Username, admin.Password)
			if res, err := client(adminCfg).Do(r); err == nil {
				res.Body.Close()
			}
		}
	})

	properties := map[string]any{
		"@timestamp": map[string]any{"type": "date", "format": "strict_date_optional_time||epoch_millis"},
		"id":         map[string]any{"type": "keyword"}, "target": map[string]any{"type": "keyword"},
		"path": map[string]any{"type": "keyword"}, "user": map[string]any{"type": "keyword"},
		"event_kind": map[string]any{"type": "keyword"}, "user_agent": map[string]any{"type": "keyword"},
		"host":   map[string]any{"properties": map[string]any{"name": map[string]any{"type": "keyword"}}},
		"source": map[string]any{"properties": map[string]any{"ip": map[string]any{"type": "ip"}}},
		"event":  map[string]any{"properties": map[string]any{"dataset": map[string]any{"type": "keyword"}}},
	}
	withType := func(field, kind string) map[string]any {
		out := map[string]any{}
		for k, v := range properties {
			out[k] = v
		}
		out[field] = map[string]any{"type": kind}
		return out
	}
	for name, props := range map[string]map[string]any{
		"web-2026.12.18": properties, "web-2026.12.19": properties, "alerts": properties,
		"text": withType("target", "text"), "ip": withType("target", "ip"), "wild": withType("target", "wildcard"), "nanos": withType("@timestamp", "date_nanos"),
		"names-1": properties, "names-urls": properties, "names-none": withType("target", "text"),
	} {
		doJSON(http.MethodPut, "/"+prefix+name, map[string]any{"mappings": map[string]any{"properties": props}})
	}
	doJSON(http.MethodPut, "/_index_template/"+prefix+"ds", map[string]any{"index_patterns": []string{prefix + "ds-*"}, "data_stream": map[string]any{}, "priority": 500,
		"template": map[string]any{"mappings": map[string]any{"properties": properties}}})
	doJSON(http.MethodPost, "/_aliases", map[string]any{"actions": []any{map[string]any{"add": map[string]any{"index": prefix + "web-2026.12.19", "alias": prefix + "current"}}}})

	now := time.Now().UTC()
	at := now.Add(-3 * time.Hour).Truncate(time.Second)
	recent := now.Add(-time.Minute)
	var bulk strings.Builder
	add := func(op, index, id string, when any, fields map[string]any) {
		meta := map[string]any{"_index": prefix + index}
		if id != "" {
			meta["_id"] = id
		}
		fields["@timestamp"] = when
		if id != "" {
			fields["id"] = id
		}
		m, _ := json.Marshal(map[string]any{op: meta})
		s, _ := json.Marshal(fields)
		bulk.WriteString(string(m) + "\n" + string(s) + "\n")
	}
	ts := func(t time.Time) string { return t.Format(time.RFC3339Nano) }
	web := "web-2026.12.19"
	// ECS objects for host and source and an exact big number travel in _raw.
	add("index", web, "w1", ts(at), map[string]any{"target": "http://juice-shop:3000/", "path": "/ftp/acquisitions.md", "user": "alice", "event_kind": "Login",
		"host": map[string]any{"name": "web-1"}, "source": map[string]any{"ip": "10.0.0.9"}, "big": json.Number("9007199254740993")})
	add("index", web, "w2", ts(at), map[string]any{"target": "juice-shop:3000", "path": "/ftp/legal.md", "user": "alice smith", "event_kind": "Login"})
	add("index", web, "w3", ts(at), map[string]any{"target": "http://juice-shopping:3000/", "path": "/ftp/x"})     // prefix superset, exact target excludes
	add("index", web, "w4", ts(at), map[string]any{"target": "http://juice-shop:3000/", "path": "/rest/products"}) // outside the path scope
	add("index", web, "w5", ts(at), map[string]any{"target": "http://other-host:3000/", "path": "/ftp/x"})         // never returned
	add("index", web, "w6", ts(now.Add(-10*time.Hour)), map[string]any{"target": "juice-shop:3000", "path": "/ftp/old"})
	add("index", web, "w7", at.UnixMilli(), map[string]any{"target": "juice-shop:3000", "path": "/ftp/epoch"}) // epoch_millis source format
	add("index", web, "w-recent", ts(recent), map[string]any{"target": "juice-shop:3000", "path": "/ftp/recent", "user_agent": "sqlmap/1.8#stable"})
	add("index", "web-2026.12.18", "w8", ts(at), map[string]any{"target": "https://juice-shop:3000/ftp/b", "path": "/ftp/b"})
	add("index", "alerts", "a1", ts(at), map[string]any{"target": "juice-shop:3000", "path": "/ftp/alert", "event": map[string]any{"dataset": "waf.alert"}})
	add("index", "alerts", "a2", ts(at), map[string]any{"target": "juice-shop:3000", "path": "/ftp/other", "event": map[string]any{"dataset": "waf.other"}})
	add("index", "alerts", "a-recent", ts(recent), map[string]any{"target": "juice-shop:3000", "path": "/ftp/r", "event": map[string]any{"dataset": "waf.alert"}})
	add("index", "wild", "v1", ts(at), map[string]any{"target": "juice-shop:3000", "path": "/ftp/wild"})
	add("index", "wild", "v2", ts(at), map[string]any{"target": "Juice-Shop:3000", "path": "/ftp/wild"})
	add("index", "text", "t1", ts(at), map[string]any{"target": "http://juice-shop:3000/ftp/text-field", "path": "/ftp/text"})
	add("index", "ip", "i1", ts(at), map[string]any{"target": "10.0.0.5", "path": "/ftp/ip"})
	add("index", "nanos", "n1", ts(at.Add(123456789*time.Nanosecond)), map[string]any{"target": "juice-shop:3000", "path": "/ftp/nanos"})
	add("create", "ds-app", "", ts(at), map[string]any{"id": "d1", "target": "juice-shop:3000", "path": "/ftp/ds"})
	// The host as a client may write it, and the names a count must keep apart.
	for i, target := range []string{"juice-shop:3000", "Juice-Shop:3000", "HTTP://JUICE-SHOP:3000/a", "Juice-Shop:8080", "http://Old-Name:3000/x", "old-name:3000", "", " "} {
		add("index", "names-1", fmt.Sprintf("m%d", i), ts(at), map[string]any{"target": target, "path": "/ftp/m"})
	}
	add("index", "names-1", "m-none", ts(at), map[string]any{"path": "/ftp/m"})
	for i := range 250 {
		add("index", "names-urls", fmt.Sprintf("u%d", i), ts(at), map[string]any{"target": fmt.Sprintf("http://juice-shop:3000/ftp/%d", i), "path": "/ftp/u"})
	}
	out := do(http.MethodPost, "/_bulk?refresh=true", "application/x-ndjson", []byte(bulk.String()))
	if bytes.Contains(out, []byte(`"errors":true`)) {
		t.Fatalf("bulk seed failed: %s", out)
	}

	password := "Rd!" + hex.EncodeToString(suffix) + "x9Q#" + now.Format("150405") + "zK7&"
	doJSON(http.MethodPut, "/_plugins/_security/api/roles/"+readerUser, map[string]any{
		"cluster_permissions": []string{"cluster_composite_ops_ro"},
		"index_permissions":   []any{map[string]any{"index_patterns": []string{prefix + "*", ".ds-" + prefix + "*"}, "allowed_actions": []string{"read"}}},
	})
	doJSON(http.MethodPut, "/_plugins/_security/api/internalusers/"+readerUser, map[string]any{"password": password})
	doJSON(http.MethodPut, "/_plugins/_security/api/rolesmapping/"+readerUser, map[string]any{"users": []string{readerUser}})
	reader := Credentials{Username: readerUser, Password: password}

	cfg, err := Validate(Config{Type: TypeOpenSearch, BaseURL: baseURL, TLSFingerprint: adminCfg.TLSFingerprint, Streams: []LogStream{
		{Index: prefix + "web-*", Kind: "audit"},
		{Index: prefix + "alerts", Sourcetype: "waf.alert", Kind: "alert"},
		{Index: prefix + "text", Kind: "audit"},
		{Index: prefix + "ip", Kind: "audit"},
		{Index: prefix + "nanos", Kind: "audit"},
		{Index: prefix + "ds-app", Kind: "audit"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	scope := investigation.Scope{Target: "juice-shop:3000", PathPrefix: "/ftp", Start: now.Add(-6 * time.Hour), End: now.Add(-time.Hour)}
	mapping := investigation.DefaultMapping()
	ids := func(c investigation.Collection) []string {
		var out []string
		for _, e := range c.Events {
			out = append(out, e.ID)
		}
		slices.Sort(out)
		return out
	}

	t.Run("a field that is searched in one spelling", func(t *testing.T) {
		wild := cfg
		wild.Streams = []LogStream{{Index: prefix + "wild", Kind: "audit"}}
		out, err := FetchInvestigation(t.Context(), wild, reader, scope, mapping, nil, nil)
		if err != nil || out.Complete || !strings.Contains(strings.Join(out.Warnings, " "), "target 필드의 형식이 wildcard") {
			t.Fatalf("%v complete=%v %v %v", ids(out), out.Complete, out.Warnings, err)
		}
	})

	t.Run("connection", func(t *testing.T) {
		if err := Test(t.Context(), cfg, reader); err != nil {
			t.Fatalf("reader connection test: %v", err)
		}
		if err := Test(t.Context(), cfg, Credentials{Username: readerUser, Password: "wrong-" + password}); !errors.Is(err, ErrOpenSearchAuth) {
			t.Fatalf("wrong password = %v", err)
		}
	})

	t.Run("indexes", func(t *testing.T) {
		got, err := ListIndexes(t.Context(), cfg, admin)
		if err != nil {
			t.Fatalf("admin discovery: %v", err)
		}
		for _, want := range []string{prefix + "web-*", prefix + "current", prefix + "ds-app", prefix + "alerts", prefix + "nanos"} {
			if !slices.Contains(got, want) {
				t.Errorf("discovery missing %s: %v", want, got)
			}
		}
		for _, name := range got {
			if strings.HasPrefix(name, prefix+"web-2026") || strings.HasPrefix(name, ".") {
				t.Errorf("dated or hidden index offered: %s", name)
			}
		}
		// A wildcard listing is refused as a whole unless the cluster enables
		// do_not_fail_on_forbidden; the reader must get guidance, not a crash.
		readerIndexes, readerErr := ListIndexes(t.Context(), cfg, reader)
		if readerErr != nil && !errors.Is(readerErr, ErrOpenSearchPermission) {
			t.Errorf("restricted reader discovery = %v", readerErr)
		}
		t.Logf("restricted reader discovery: %v (err=%v)", readerIndexes, readerErr)
	})

	t.Run("streams", func(t *testing.T) {
		for i, want := range []bool{true, true, false} {
			res, err := TestStream(t.Context(), cfg, reader, i)
			if err != nil || !res.Searchable || res.HasRecentEvents != want {
				t.Errorf("stream %d (%s) = %+v %v, want recent=%v", i, cfg.Streams[i].Index, res, err, want)
			}
		}
		broken := cfg
		broken.Streams = []LogStream{{Index: prefix + "missing", Kind: "audit"}, {Index: prefix + "nomatch-*", Kind: "audit"}}
		if _, err := TestStream(t.Context(), broken, reader, 0); err == nil || !strings.Contains(err.Error(), "인덱스를 찾을 수 없습니다") {
			t.Errorf("missing index = %v", err)
		}
		if _, err := TestStream(t.Context(), broken, reader, 1); err == nil || !strings.Contains(err.Error(), "일치하는 인덱스가 없습니다") {
			t.Errorf("empty pattern = %v", err)
		}
	})

	t.Run("investigation", func(t *testing.T) {
		out, err := FetchInvestigation(t.Context(), cfg, reader, scope, mapping, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"a1", "d1", "n1", "t1", "w1", "w2", "w7", "w8"}
		if got := ids(out); !slices.Equal(got, want) {
			t.Fatalf("selected %v, want %v (stats %+v warnings %v)", got, want, out.Stats, out.Warnings)
		}
		if !out.Complete || out.Stats.InvalidEvents != 0 || out.Stats.UnrelatedTarget != 1 || out.Stats.UnrelatedPath != 1 {
			t.Fatalf("complete=%v stats=%+v warnings=%v", out.Complete, out.Stats, out.Warnings)
		}
		for _, e := range out.Events {
			switch e.ID {
			case "w1":
				if !strings.Contains(e.Raw, "9007199254740993") || !e.Timestamp.Equal(at) {
					t.Errorf("w1 evidence altered: %s %v", e.Raw, e.Timestamp)
				}
			case "w7":
				if !e.Timestamp.Equal(time.UnixMilli(at.UnixMilli()).UTC()) {
					t.Errorf("epoch_millis time = %v", e.Timestamp)
				}
			case "n1":
				if !e.Timestamp.Equal(at.Add(123456789 * time.Nanosecond)) {
					t.Errorf("date_nanos precision lost: %v", e.Timestamp)
				}
			case "a1":
				if !strings.Contains(e.Source, "waf.alert") {
					t.Errorf("dataset provenance missing: %s", e.Source)
				}
			}
		}
		rebuilt, err := BuildInvestigationSearch(cfg, out.Scope, out.Mapping, nil)
		if err != nil || rebuilt != out.Query {
			t.Fatal("stored query cannot be rebuilt")
		}
	})

	t.Run("ip target field", func(t *testing.T) {
		ipScope := scope
		ipScope.Target = "10.0.0.5"
		out, err := FetchInvestigation(t.Context(), cfg, reader, ipScope, mapping, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(out); !slices.Equal(got, []string{"i1"}) || !out.Complete {
			t.Fatalf("ip target selected %v complete=%v warnings=%v", got, out.Complete, out.Warnings)
		}
	})

	t.Run("dataset selection", func(t *testing.T) {
		out, err := FetchInvestigation(t.Context(), cfg, reader, scope, mapping, []string{"waf.other"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(out); !slices.Equal(got, []string{"a2"}) {
			t.Fatalf("dataset selection %v", got)
		}
	})

	t.Run("pivots", func(t *testing.T) {
		// Event kinds reach the agent lowercased by the shared parser.
		out, err := FetchInvestigationFiltered(t.Context(), cfg, reader, scope, mapping, nil, nil, InvestigationFilters{User: "alice", EventKind: "login"})
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(out); !slices.Equal(got, []string{"w1"}) {
			t.Fatalf("pivot selected %v, want [w1] (warnings %v)", got, out.Warnings)
		}
	})

	t.Run("siem overview", func(t *testing.T) {
		// Every audit document of the last day, across five indexes (one a
		// data stream, one with a date_nanos timestamp), counted by the reader.
		got, err := OpenSearchOverview(t.Context(), cfg, reader, OverviewRequest{Range: "24h", OffsetMinutes: 540})
		if err != nil {
			t.Fatal(err)
		}
		logs := got.Logs
		if logs.Total != 13 || got.Alerts.Total != 2 || !got.Approximate || got.Fields.Path != "path" || got.Fields.SourceIP != "source.ip" {
			t.Fatalf("overview %+v, logs %+v, alerts %+v", got, logs, got.Alerts)
		}
		sum := 0
		for _, bucket := range logs.Timeline {
			sum += bucket.Total
		}
		if sum != 13 || logs.Paths[0] != (OverviewTerm{"/ftp/x", 2}) || logs.TopSources[0] != (OverviewTerm{"10.0.0.9", 1}) ||
			len(logs.Recent) == 0 || logs.Recent[0].Path != "/ftp/recent" {
			t.Fatalf("timeline %d, paths %v, sources %v, recent %+v", sum, logs.Paths, logs.TopSources, logs.Recent)
		}
		// The tool pattern runs as a Lucene expression in the terms include.
		if !slices.Equal(logs.AnomalyChecks, []string{AnomalyRequestSpike, AnomalyAttackTool}) || len(logs.Anomalies) != 1 ||
			logs.Anomalies[0].Kind != AnomalyAttackTool || logs.Anomalies[0].Subject != "sqlmap/1.8#stable" || logs.Anomalies[0].Count != 1 {
			t.Fatalf("anomaly checks %v, anomalies %+v", logs.AnomalyChecks, logs.Anomalies)
		}
		one, err := OpenSearchOverview(t.Context(), cfg, reader, OverviewRequest{Range: "1h", Index: prefix + "web-*"})
		if err != nil || one.Logs.Total != 1 || one.Alerts != nil || one.Approximate {
			t.Fatalf("one index over the last hour: %v %+v", err, one)
		}
	})

	t.Run("siem trace", func(t *testing.T) {
		// The anomaly's subject as an exact term: '#' and '/' are values, not
		// query syntax. Five indexes are searched, so top lists are merged.
		got, err := OpenSearchTrace(t.Context(), cfg, reader, TraceRequest{Range: "24h", OffsetMinutes: 540,
			TraceFilter: TraceFilter{UserAgent: "sqlmap/1.8#stable"}})
		if err != nil {
			t.Fatal(err)
		}
		if got.Total != 1 || len(got.Events) != 1 || got.Events[0].Path != "/ftp/recent" || got.Events[0].UserAgent != "sqlmap/1.8#stable" ||
			got.First == nil || !got.First.Equal(got.Events[0].Time) || !got.Approximate || len(got.Warnings) != 0 {
			t.Fatalf("trace %+v", got)
		}
		// A window narrowed to the minute before the request finds nothing.
		before, err := OpenSearchTrace(t.Context(), cfg, reader, TraceRequest{Range: "24h", Index: prefix + "web-*",
			From: got.Events[0].Time.Add(-time.Minute), To: got.Events[0].Time, TraceFilter: TraceFilter{UserAgent: "sqlmap/1.8#stable"}})
		if err != nil || before.Total != 0 || len(before.Events) != 0 {
			t.Fatalf("window before the request: %v %+v", err, before)
		}
	})

	t.Run("names in any case", func(t *testing.T) {
		named := cfg
		named.Streams = []LogStream{{Index: prefix + "names-1", Kind: "audit"}}
		out, err := FetchInvestigation(t.Context(), named, reader, scope, mapping, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(out); !slices.Equal(got, []string{"m0", "m1", "m2"}) || !out.Complete {
			t.Errorf("selected %v complete=%v warnings=%v", got, out.Complete, out.Warnings)
		}
		// An overlapping pattern repeats records, and one log has no countable target.
		named.Streams = append(named.Streams, LogStream{Index: prefix + "names-*", Kind: "audit"}, LogStream{Index: prefix + "names-none", Kind: "audit"})
		other, err := OtherTargetNames(t.Context(), named, reader, scope, mapping, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := []investigation.TargetCount{{Name: "old-name:3000", Events: 2}, {Name: "juice-shop:8080", Events: 1}}
		if other.Events != 3 || other.Unnamed != 3 || other.More || !slices.Equal(other.Names, want) || !slices.Equal(other.Unchecked, []string{prefix + "names-*", prefix + "names-none"}) {
			t.Errorf("%+v", other)
		}
		named.Streams[1].Index = prefix + "names-u*" // 250 addresses of the target itself
		if other, err = OtherTargetNames(t.Context(), named, reader, scope, mapping, nil); err != nil || other.Events != 3 || other.More {
			t.Errorf("%+v %v", other, err)
		}
		named.Streams[1].Index, named.Streams[2].Index = prefix+"names-*1", prefix+"names-urls"
		if other, err = OtherTargetNames(t.Context(), named, reader, scope, mapping, nil); err != nil || other.Events != 3 || other.Unnamed != 3 || len(other.Unchecked) != 0 {
			t.Errorf("an overlapping pattern was counted twice: %+v %v", other, err)
		}
	})

	t.Run("missing configured index", func(t *testing.T) {
		broken := cfg
		broken.Streams = append(slices.Clone(cfg.Streams), LogStream{Index: prefix + "missing", Kind: "audit"})
		if _, err := FetchInvestigation(t.Context(), broken, reader, scope, mapping, nil, nil); !errors.Is(err, ErrOpenSearchSearch) {
			t.Fatalf("missing index silently searched: %v", err)
		}
	})
}
