package securitysource

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/investigation"
)

func openSearchFixture(t *testing.T, h http.HandlerFunc) (Config, Credentials) {
	t.Helper()
	s := httptest.NewTLSServer(readRequestFirst(h))
	t.Cleanup(s.Close)
	fp := sha256.Sum256(s.Certificate().Raw)
	return Config{
		Type:    TypeOpenSearch,
		BaseURL: s.URL,
		Streams: []LogStream{
			{Index: "logs-web-*", Kind: "audit"},
			{Index: "waf-alerts", Sourcetype: "waf.alert", Kind: "alert"},
		},
		TLSFingerprint: hex.EncodeToString(fp[:]),
	}, Credentials{Username: "reader", Password: "test-only"}
}

func osHit(index, id string, at time.Time, source string) map[string]any {
	return map[string]any{
		"_index": index, "_id": id, "_score": nil, "_source": json.RawMessage(source),
		"fields": map[string]any{"@timestamp": []string{at.UTC().Format(time.RFC3339Nano)}},
	}
}

func osResponse(total int, hits ...map[string]any) []byte {
	if hits == nil {
		hits = []map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{
		"took": 3, "timed_out": false,
		"_shards": map[string]int{"total": 2, "successful": 2, "skipped": 0, "failed": 0},
		"hits":    map[string]any{"total": map[string]any{"value": total, "relation": "eq"}, "hits": hits},
	})
	return b
}

// osKeywordTarget answers what type the target field has.
const osKeywordTarget = `{"indices":["web-1"],"fields":{"target":{"keyword":{"searchable":true,"aggregatable":true}}}}`

func decodeSearchBody(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	var body map[string]any
	raw, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("search body is not JSON: %v", err)
	}
	return body
}

// In a field of some types, the search finds a name in the spelling of the scope
// only. What it has found is then not all there is.
func TestOpenSearchSaysWhenANameIsFoundInOneSpellingOnly(t *testing.T) {
	scope := historicalScope()
	for _, test := range []struct {
		answer   string
		complete bool
		warning  string
	}{
		{osKeywordTarget, true, ""},
		{`{"indices":["web-1"],"fields":{"target":{"text":{"searchable":true},"ip":{"searchable":true}}}}`, true, ""},
		{`{"indices":["web-1"],"fields":{"target":{"keyword":{"searchable":true},"wildcard":{"searchable":true}}}}`, false, "target 필드의 형식이 wildcard"},
		{`{"indices":["web-1"],"fields":{"target":{"constant_keyword":{"searchable":true}}}}`, false, "target 필드의 형식이 constant_keyword"},
		{`{"indices":[],"fields":{}}`, true, ""},
		{"", true, "target 필드의 형식을 확인하지 못했습니다"}, // the account may not ask
	} {
		c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case !strings.HasSuffix(r.URL.Path, "/_field_caps"):
				_, _ = w.Write(osResponse(1, osHit("web-1", "doc-1", scope.Start.Add(time.Hour), `{"target":"juice-shop:3000","path":"/ftp/a","event_kind":"audit"}`)))
			case test.answer == "":
				w.WriteHeader(http.StatusForbidden)
			default:
				_, _ = io.WriteString(w, test.answer)
			}
		})
		c.Streams = c.Streams[:1]
		got, err := FetchInvestigation(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		warnings := strings.Join(got.Warnings, " ")
		if got.Complete != test.complete || got.CoverageConfirmed != test.complete || !strings.Contains(warnings, test.warning) || test.warning == "" && strings.Contains(warnings, "필드의 형식") {
			t.Errorf("%s: complete=%v %q", test.answer, got.Complete, got.Warnings)
		}
	}
}

func TestOpenSearchValidate(t *testing.T) {
	base := Config{Type: TypeOpenSearch, BaseURL: "https://search.example.test:9200/", Streams: []LogStream{{Index: "waf-*", Kind: "alert"}}}
	got, err := Validate(base)
	if err != nil {
		t.Fatalf("one alert stream without verification fields must be enough: %v", err)
	}
	if got.BaseURL != "https://search.example.test:9200" || got.TimestampField != "@timestamp" || got.SourcetypeField != "event.dataset" {
		t.Fatalf("defaults not applied: %+v", got)
	}
	withDashboards := base
	withDashboards.DashboardsURL = " http://127.0.0.1:5602/osd/ "
	if got, err := Validate(withDashboards); err != nil || got.DashboardsURL != "http://127.0.0.1:5602/osd" {
		t.Fatalf("dashboards address = %q, %v", got.DashboardsURL, err)
	}
	for name, mutate := range map[string]func(*Config){
		"uppercase index":    func(c *Config) { c.Streams[0].Index = "Logs" },
		"hidden index":       func(c *Config) { c.Streams[0].Index = ".kibana" },
		"multi target":       func(c *Config) { c.Streams[0].Index = "a,b" },
		"cross cluster":      func(c *Config) { c.Streams[0].Index = "remote:logs" },
		"path in index":      func(c *Config) { c.Streams[0].Index = "logs/_doc" },
		"bad dataset":        func(c *Config) { c.Streams[0].Sourcetype = "bad value" },
		"bad kind":           func(c *Config) { c.Streams[0].Kind = "other" },
		"legacy index":       func(c *Config) { c.Index = "security" },
		"no streams":         func(c *Config) { c.Streams = nil },
		"bad timestamp":      func(c *Config) { c.TimestampField = "bad field" },
		"same fields":        func(c *Config) { c.TimestampField, c.SourcetypeField = "ts", "ts" },
		"bad correlation":    func(c *Config) { c.CorrelationField = "x'y" },
		"http":               func(c *Config) { c.BaseURL = "http://search.example.test:9200" },
		"duplicate stream":   func(c *Config) { c.Streams = append(c.Streams, c.Streams[0]) },
		"unknown type":       func(c *Config) { c.Type = "elastic" },
		"url with path":      func(c *Config) { c.BaseURL = "https://search.example.test/os" },
		"short fingerprint":  func(c *Config) { c.TLSFingerprint = "abcd" },
		"control in label":   func(c *Config) { c.Streams[0].Label = "a\nb" },
		"leading dash index": func(c *Config) { c.Streams[0].Index = "-logs" },
		"dashboards scheme":  func(c *Config) { c.DashboardsURL = "javascript:alert(1)" },
		"dashboards account": func(c *Config) { c.DashboardsURL = "http://admin:pw@127.0.0.1:5602" },
		"dashboards query":   func(c *Config) { c.DashboardsURL = "http://127.0.0.1:5602/?x=1" },
		"dashboards no host": func(c *Config) { c.DashboardsURL = "http:///app" },
	} {
		c := base
		c.Streams = append([]LogStream(nil), base.Streams...)
		mutate(&c)
		if _, err := Validate(c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}

	splunk, err := Validate(Config{BaseURL: "https://splunk.example.test:8089", Index: "security", AuditSourcetype: "app:audit", AlertSourcetype: "waf:alert", CorrelationField: "id", ActionField: "action", TimestampField: "@timestamp", SourcetypeField: "event.dataset"})
	if err != nil || splunk.TimestampField != "" || splunk.SourcetypeField != "" || splunk.Type != "" {
		t.Fatalf("Splunk config kept OpenSearch-only fields or changed type: %+v %v", splunk, err)
	}
	explicit := splunk
	explicit.Type = TypeSplunk
	if !EqualConfig(splunk, explicit) {
		t.Fatal("an explicit splunk type must not change a legacy connection's revision")
	}
	if EqualConfig(splunk, Config{Type: TypeOpenSearch, BaseURL: splunk.BaseURL, Streams: EffectiveStreams(splunk), CorrelationField: "id", ActionField: "action"}) {
		t.Fatal("switching backend must be a configuration change")
	}
}

func TestOpenSearchConnectionAndIndexDiscovery(t *testing.T) {
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if username, password, ok := r.BasicAuth(); !ok || username != "reader" || password != "test-only" {
			t.Error("credentials not scoped to the configured endpoint")
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			_, _ = w.Write([]byte(`{"name":"node-1","cluster_name":"lab","version":{"distribution":"opensearch","number":"2.17.0"},"tagline":"The OpenSearch Project"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/_resolve/index/*":
			if r.URL.Query().Get("expand_wildcards") != "open" {
				t.Error("index discovery must skip closed and hidden targets")
			}
			_, _ = w.Write([]byte(`{"indices":[
				{"name":"logs-2026.12.18","attributes":["open"]},
				{"name":"logs-2026.12.19","attributes":["open"]},
				{"name":".kibana_1","attributes":["open","hidden"]},
				{"name":".ds-logs-nginx-default-000001","attributes":["open","hidden"],"data_stream":"logs-nginx-default"},
				{"name":"audit","attributes":["open"]}],
				"aliases":[{"name":"web-current","indices":["logs-2026.12.19"]}],
				"data_streams":[{"name":"logs-nginx-default","backing_indices":[".ds-logs-nginx-default-000001"],"timestamp_field":"@timestamp"}]}`))
		default:
			t.Errorf("unexpected operation %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	if err := Test(t.Context(), c, auth); err != nil {
		t.Fatalf("connection test failed: %v", err)
	}
	got, err := ListIndexes(t.Context(), c, auth)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"audit", "logs-*", "logs-nginx-default", "web-current"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("indexes = %v, want %v", got, want)
	}
}

// A least-privilege reader lacks cluster:monitor/main, so GET / is refused
// although the credentials are valid.
func TestOpenSearchConnectionReaderWithoutClusterMonitor(t *testing.T) {
	authinfo := `{"user_name":"reader","roles":["logs_reader"]}`
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"type":"security_exception","reason":"no permissions for [cluster:monitor/main]"},"status":403}`))
		case "/_plugins/_security/authinfo":
			_, _ = w.Write([]byte(authinfo))
		default:
			t.Errorf("unexpected operation %s %s", r.Method, r.URL.Path)
		}
	})
	if err := Test(t.Context(), c, auth); err != nil {
		t.Fatalf("authenticated reader rejected: %v", err)
	}
	authinfo = `{}`
	if err := Test(t.Context(), c, auth); !errors.Is(err, ErrOpenSearchPermission) {
		t.Fatalf("unconfirmed identity accepted: %v", err)
	}
}

func TestOpenSearchConnectionErrors(t *testing.T) {
	status := http.StatusUnauthorized
	body := ""
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	if err := Test(t.Context(), c, auth); !errors.Is(err, ErrOpenSearchAuth) {
		t.Fatalf("401 = %v", err)
	}
	status = http.StatusForbidden
	if err := Test(t.Context(), c, auth); !errors.Is(err, ErrOpenSearchPermission) {
		t.Fatalf("403 = %v", err)
	}
	if _, err := ListIndexes(t.Context(), c, auth); !errors.Is(err, ErrOpenSearchPermission) || !strings.Contains(err.Error(), "인덱스 목록") {
		t.Fatalf("discovery 403 = %v", err)
	}
	status, body = http.StatusNotFound, `{"error":{"root_cause":[{"type":"index_not_found_exception","reason":"no such index [waf-alerts]"}],"type":"index_not_found_exception","reason":"no such index [waf-alerts]"},"status":404}`
	_, err := TestStream(t.Context(), c, auth, 1)
	if !errors.Is(err, ErrOpenSearchSearch) || !strings.Contains(err.Error(), "인덱스를 찾을 수 없습니다") || !strings.Contains(err.Error(), "waf-alerts") {
		t.Fatalf("missing index = %v", err)
	}
	status, body = http.StatusBadRequest, "{\"error\":{\"type\":\"search_phase_execution_exception\",\"reason\":\"all shards failed\",\"root_cause\":[{\"type\":\"query_shard_exception\",\"reason\":\"failed to parse date field\\n[x]\"}]}}"
	if _, err = TestStream(t.Context(), c, auth, 0); !errors.Is(err, ErrOpenSearchSearch) || !strings.Contains(err.Error(), "failed to parse date field [x]") {
		t.Fatalf("root cause reason not surfaced safely: %v", err)
	}
	status, body = http.StatusServiceUnavailable, ""
	if err = Test(t.Context(), c, auth); !errors.Is(err, ErrOpenSearchUnavailable) {
		t.Fatalf("503 = %v", err)
	}
}

func TestOpenSearchStreamProbe(t *testing.T) {
	var hits []map[string]any
	shards := 2
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Query().Get("allow_partial_search_results") != "false" {
			t.Errorf("unexpected probe %s %s", r.Method, r.URL.String())
		}
		body := decodeSearchBody(t, r)
		filters := body["query"].(map[string]any)["bool"].(map[string]any)["filter"].([]any)
		rangeClause := filters[0].(map[string]any)["range"].(map[string]any)["@timestamp"].(map[string]any)
		if body["size"] != float64(1) || rangeClause["gte"] == nil || rangeClause["lt"] == nil {
			t.Errorf("unbounded probe: %v", body)
		}
		switch r.URL.Path {
		case "/logs-web-*/_search":
			if len(filters) != 1 {
				t.Errorf("stream without a dataset must not filter one: %v", filters)
			}
		case "/waf-alerts/_search":
			if len(filters) != 2 || fmt.Sprint(filters[1]) != "map[terms:map[event.dataset:[waf.alert]]]" {
				t.Errorf("dataset filter missing: %v", filters)
			}
		default:
			t.Errorf("unexpected index path %s", r.URL.Path)
		}
		resp := map[string]any{"timed_out": false, "_shards": map[string]int{"total": shards, "successful": shards, "failed": 0}, "hits": map[string]any{"hits": hits}}
		_ = json.NewEncoder(w).Encode(resp)
	})
	res, err := TestStream(t.Context(), c, auth, 0)
	if err != nil || !res.Searchable || res.HasRecentEvents || res.Index != "logs-web-*" {
		t.Fatalf("empty probe = %+v %v", res, err)
	}
	hits = []map[string]any{osHit("waf-alerts", "a", time.Now(), `{}`)}
	res, err = TestStream(t.Context(), c, auth, 1)
	if err != nil || !res.HasRecentEvents || res.Sourcetype != "waf.alert" {
		t.Fatalf("recent event probe = %+v %v", res, err)
	}
	shards = 0
	if _, err = TestStream(t.Context(), c, auth, 0); !errors.Is(err, ErrOpenSearchSearch) {
		t.Fatalf("pattern without indexes looked searchable: %v", err)
	}
}

// Collections saved before searches also matched names in other letters stay
// usable: they read the same logs, period and fields.
func TestSavedOpenSearchCollectionsStayComparable(t *testing.T) {
	c, _ := openSearchFixture(t, func(http.ResponseWriter, *http.Request) {})
	scope, mapping := historicalScope(), investigation.DefaultMapping()
	now, err := BuildInvestigationSearch(c, scope, mapping, nil)
	if err != nil {
		t.Fatal(err)
	}
	validated, err := Validate(c)
	if err != nil {
		t.Fatal(err)
	}
	plan, _, err := openSearchInvestigationPlan(validated, scope, mapping, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, search := range plan.Searches {
		filter := search.Body["query"].(map[string]any)["bool"].(map[string]any)["filter"].([]any)
		filter[1] = map[string]any{"simple_query_string": map[string]any{
			"query": `"juice\-shop" | juice\-shop:* | http://juice\-shop* | https://juice\-shop* | juice\-shop.*`, "fields": []string{"target"}, "default_operator": "or",
			"flags": "OR|PHRASE|PREFIX|ESCAPE|WHITESPACE", "lenient": true, "analyze_wildcard": false, "auto_generate_synonyms_phrase_query": false,
		}}
	}
	before, _ := json.MarshalIndent(plan, "", "  ")
	wider := scope
	wider.Start = wider.Start.Add(-time.Hour)
	widened, _ := BuildInvestigationSearch(c, wider, mapping, nil)
	for stored, want := range map[string]bool{now: true, string(before): true, widened: false, "": false} {
		if got, err := SameInvestigationSearch(c, scope, mapping, nil, stored); err != nil || got != want {
			t.Errorf("%v %v, want %v: %.200s", got, err, want, stored)
		}
	}
}

func TestOpenSearchInvestigationQueryIsDeterministicAndLiteral(t *testing.T) {
	c, _ := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) { t.Error("building a query must not touch the network") })
	scope := historicalScope()
	first, err := BuildInvestigationSearch(c, scope, investigation.DefaultMapping(), nil)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := BuildInvestigationSearch(c, scope, investigation.DefaultMapping(), nil)
	if first != second {
		t.Fatal("preview and stored query must be byte-identical")
	}
	var plan openSearchInvestigation
	if err := json.Unmarshal([]byte(first), &plan); err != nil || plan.Engine != "opensearch" || len(plan.Searches) != 2 {
		t.Fatalf("unexpected plan %s: %v", first, err)
	}
	if plan.Searches[0].Index != "logs-web-*" || plan.Searches[1].Index != "waf-alerts" {
		t.Fatalf("one search per configured index expected: %+v", plan.Searches)
	}
	if !strings.Contains(first, `"query": "\"juice\\-shop\" | juice\\-shop:* | http://juice\\-shop* | https://juice\\-shop* | juice\\-shop.*"`) {
		t.Fatalf("target is not narrowed with escaped literals: %s", first)
	}
	if strings.Count(first, `"event.dataset"`) != 1 || !strings.Contains(first, `"track_total_hits": 10001`) || !strings.Contains(first, `"size": 10000`) {
		t.Fatalf("dataset filter or result bounds wrong: %s", first)
	}
	if strings.Contains(first, "/ftp") {
		t.Fatal("path scope must be enforced after retrieval, never as a lossy server-side prefix")
	}
	// A selected dataset narrows every configured index to that dataset only.
	selected, err := BuildInvestigationSearch(c, scope, investigation.DefaultMapping(), []string{"nginx.access"})
	if err != nil || strings.Count(selected, `"nginx.access"`) != 2 || strings.Contains(selected, "waf.alert") {
		t.Fatalf("custom dataset selection = %s %v", selected, err)
	}
	if _, err := BuildInvestigationSearch(c, scope, investigation.Mapping{Timestamp: "timestamp", Path: "path"}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing target mapping accepted: %v", err)
	}
	for target, want := range map[string]string{
		"10.0.0.5:8080": `"10.0.0.5" | 10.0.0.5:* | http://10.0.0.5* | https://10.0.0.5*`,
		"[::1]:3000":    `"::1" | [::1]:* | http://[::1]* | https://[::1]*`,
		"Shop.Example.": `"shop.example" | shop.example:* | http://shop.example* | https://shop.example* | shop.example.*`,
	} {
		if got := openSearchTargetQuery(target); got != want {
			t.Errorf("target %q = %s, want %s", target, got, want)
		}
	}
	// A keyword field compares letters as they were logged; a Host header can
	// hold any case.
	for _, target := range []string{"juice-shop:3000", "juice-shop", "10.0.0.5:8080", "[2001:db8::1]:3000"} {
		scope.Target = target
		query := openSearchTargetClause("target", target)["bool"].(map[string]any)["should"].([]any)[1].(map[string]any)["query_string"].(map[string]any)
		text := query["query"].(string)
		pattern := regexp.MustCompile("^(?:" + strings.Trim(text, "/") + ")$")
		for _, logged := range []string{"juice-shop:3000", "Juice-Shop:3000", "HTTP://juice-shop:3000/", "https://JUICE-SHOP.:3000/x?a=1", "http://Juice-Shop?x=1", "JUICE-SHOP.", "juice-shopping:3000", "evil-juice-shop:3000", "other:3000", "10.0.0.5:8080", "HTTP://10.0.0.5:8080/", "10.0.0.50:8080", "[2001:DB8::1]:3000", "http://[2001:db8::1]:3000/", "[2001:db8::2]:3000"} {
			if investigation.MatchTarget(logged, target) && !pattern.MatchString(logged) {
				t.Errorf("scope %s does not reach records logged as %s", target, logged)
			}
			if !investigation.MatchTarget(logged, strings.TrimSuffix(strings.TrimSuffix(target, ":3000"), ":8080")) && pattern.MatchString(logged) {
				t.Errorf("scope %s reads records of %s", target, logged)
			}
		}
		if query["lenient"] != true || !strings.HasPrefix(text, "/") || !strings.HasSuffix(text, "/") {
			t.Errorf("%v", query)
		}
	}
	// A longer expression fails the whole search, lenient or not.
	label := strings.Repeat("a", 63)
	if should := openSearchTargetClause("target", strings.Join([]string{label, label, label, label[:61]}, "."))["bool"].(map[string]any)["should"].([]any); len(should) != 1 {
		t.Errorf("a name of 253 letters keeps its expression: %v", should)
	}
	if got := simpleQueryEscape(`a+b|c-d"e*f(g)h~i\j k`); got != `a\+b\|c\-d\"e\*f\(g\)h\~i\\j\ k` {
		t.Errorf("operators not escaped: %s", got)
	}
}

func TestOpenSearchInvestigationFetch(t *testing.T) {
	scope := historicalScope()
	at := scope.Start.Add(time.Hour)
	calls := map[string]int{}
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls[r.URL.Path]++
		if strings.HasSuffix(r.URL.Path, "/_field_caps") {
			_, _ = io.WriteString(w, osKeywordTarget)
			return
		}
		if r.Method != http.MethodPost || r.URL.Query().Get("allow_partial_search_results") != "false" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected search %s %s", r.Method, r.URL.String())
		}
		body := decodeSearchBody(t, r)
		rangeClause := body["query"].(map[string]any)["bool"].(map[string]any)["filter"].([]any)[0].(map[string]any)["range"].(map[string]any)["@timestamp"].(map[string]any)
		if rangeClause["gte"] != scope.Start.UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z") || rangeClause["format"] != "strict_date_optional_time" {
			t.Errorf("window not bound to the scope: %v", rangeClause)
		}
		switch r.URL.Path {
		case "/logs-web-*/_search":
			_, _ = w.Write(osResponse(3,
				// ECS objects for host and source must not break the parser's
				// string-only provenance fields; big numbers stay exact.
				osHit("logs-web-2026.12.19", "1", at, `{"id":"evt-1","target":"http://juice-shop:3000/","path":"/ftp/acquisitions.md","host":{"name":"web-1"},"source":{"ip":"10.0.0.9"},"action":"allowed","status":200,"bytes":123,"big":9007199254740993}`),
				osHit("logs-web-2026.12.19", "2", at, `{"id":"evt-2","target":"http://juice-shop:3000/","path":"/rest/products"}`),
				osHit("logs-web-2026.12.19", "3", at, `{"id":"evt-3","target":"http://juice-shopping:3000/","path":"/ftp/x"}`),
			))
		case "/waf-alerts/_search":
			_, _ = w.Write(osResponse(2,
				osHit("waf-alerts", "9", at.Add(time.Minute), `{"id":"alert-9","target":"juice-shop:3000","path":"/ftp/legal.md","event":{"dataset":"waf.alert"}}`),
				// The same document through an overlapping pattern is counted once.
				osHit("logs-web-2026.12.19", "1", at, `{"id":"evt-1","target":"http://juice-shop:3000/","path":"/ftp/acquisitions.md"}`),
			))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})
	t.Setenv("HTTPS_PROXY", "http://192.0.2.1:1")
	out, err := FetchInvestigation(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if calls["/logs-web-*/_search"] != 1 || calls["/waf-alerts/_search"] != 1 {
		t.Fatalf("unexpected search calls: %v", calls)
	}
	if out.SourceKind != ConnectedSourceKind || !out.Complete || !out.CoverageConfirmed || out.Mapping.Timestamp != "_time" || len(out.Files) != 2 {
		t.Fatalf("unexpected collection: %+v", out)
	}
	if len(out.Events) != 2 || out.Stats.UnrelatedPath != 1 || out.Stats.UnrelatedTarget != 1 {
		t.Fatalf("exact scope not enforced after retrieval: events=%d stats=%+v warnings=%v", len(out.Events), out.Stats, out.Warnings)
	}
	ids := map[string]bool{}
	for _, event := range out.Events {
		ids[event.ID] = true
		if event.ID == "evt-1" && !strings.Contains(event.Raw, "9007199254740993") {
			t.Fatal("numeric evidence altered")
		}
		if event.ID == "alert-9" && !strings.Contains(event.Source, "waf.alert") {
			t.Fatalf("dataset provenance missing: %s", event.Source)
		}
	}
	if !ids["evt-1"] || !ids["alert-9"] {
		t.Fatalf("wrong events selected: %v", ids)
	}
	if out.Files[1].Name != "opensearch-export.jsonl" || out.Files[1].Rows != 5 || strings.Count(out.Files[1].Content, "\n") != 2 {
		t.Fatalf("exact response provenance missing: %+v", out.Files[1])
	}
	joined := strings.Join(out.Warnings, " ")
	if strings.Contains(joined, "업로더") || !strings.Contains(joined, "OpenSearch") {
		t.Fatalf("connected query described as an upload: %v", out.Warnings)
	}
	rebuilt, err := BuildInvestigationSearch(c, out.Scope, out.Mapping, nil)
	if err != nil || rebuilt != out.Query {
		t.Fatal("stored query cannot be rebuilt for a follow-up run")
	}
}

func TestOpenSearchInvestigationIncompleteResults(t *testing.T) {
	scope := historicalScope()
	at := scope.Start.Add(time.Hour)
	var response func(path string) []byte
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(response(r.URL.Path)) })
	inScope := `{"id":"evt-1","target":"http://juice-shop:3000/","path":"/ftp/a"}`

	response = func(path string) []byte {
		b, _ := json.Marshal(map[string]any{"timed_out": false, "_shards": map[string]int{"total": 1, "successful": 1},
			"hits": map[string]any{"total": map[string]any{"value": 10001, "relation": "gte"}, "hits": []any{osHit("x", path, at, inScope)}}})
		return b
	}
	out, err := FetchInvestigation(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil)
	if err != nil || out.Complete || out.CoverageConfirmed || out.Stats.Truncated != 20000 || !strings.Contains(strings.Join(out.Warnings, " "), "10,000건") {
		t.Fatalf("truncation not reported: complete=%v truncated=%d warnings=%v err=%v", out.Complete, out.Stats.Truncated, out.Warnings, err)
	}

	response = func(string) []byte {
		b, _ := json.Marshal(map[string]any{"timed_out": true, "_shards": map[string]int{"total": 1, "successful": 1}, "hits": map[string]any{"hits": []any{}}})
		return b
	}
	if out, err = FetchInvestigation(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil); err != nil || out.Complete {
		t.Fatalf("timed out search treated as complete: %v %v", out.Warnings, err)
	}

	response = func(string) []byte {
		b, _ := json.Marshal(map[string]any{"timed_out": false, "_shards": map[string]int{"total": 0, "successful": 0}, "hits": map[string]any{"hits": []any{}}})
		return b
	}
	if out, err = FetchInvestigation(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil); err != nil || out.Complete || !strings.Contains(strings.Join(out.Warnings, " "), "일치하는 인덱스가 없습니다") {
		t.Fatalf("empty index pattern looked like a complete zero-result search: %v %v", out.Warnings, err)
	}

	response = func(string) []byte { return osResponse(0) }
	if out, err = FetchInvestigation(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil); err != nil || !out.Complete || len(out.Events) != 0 {
		t.Fatalf("complete zero-result search = %+v %v", out, err)
	}

	response = func(string) []byte { return []byte(`{"unexpected":true}`) }
	if _, err = FetchInvestigation(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil); !errors.Is(err, ErrOpenSearchSearch) {
		t.Fatalf("malformed response accepted: %v", err)
	}
}

func TestOpenSearchFilteredInvestigation(t *testing.T) {
	scope := historicalScope()
	at := scope.Start.Add(time.Hour)
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_field_caps") {
			_, _ = io.WriteString(w, osKeywordTarget)
			return
		}
		body := decodeSearchBody(t, r)
		encoded, _ := json.Marshal(body)
		if !strings.Contains(string(encoded), `"match":{"user":{"auto_generate_synonyms_phrase_query":false,"lenient":true,"operator":"and","query":"alice"}}`) {
			t.Errorf("user pivot not narrowed leniently: %s", encoded)
		}
		// A case-sensitive keyword "Login" would miss the lowercased pivot.
		if strings.Contains(string(encoded), "event_kind") {
			t.Errorf("event kind narrowed server-side: %s", encoded)
		}
		// The server-side match is a superset; the exact pivot is enforced after.
		_, _ = w.Write(osResponse(2,
			osHit("logs", r.URL.Path+"a", at, `{"id":"a","target":"juice-shop:3000","path":"/ftp/a","user":"alice","event_kind":"Login"}`),
			osHit("logs", r.URL.Path+"b", at, `{"id":"b","target":"juice-shop:3000","path":"/ftp/b","user":"alice smith","event_kind":"login"}`),
		))
	})
	// The agent pivots on event kinds as parsed, which are lowercased.
	filters := InvestigationFilters{User: "alice", EventKind: "login"}
	query, err := BuildInvestigationFilteredSearch(c, scope, investigation.DefaultMapping(), nil, filters)
	if err != nil || strings.Contains(query, "event_kind") {
		t.Fatalf("event kind must be matched after retrieval: %s %v", query, err)
	}
	out, err := FetchInvestigationFiltered(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil, filters)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Events) != 2 || out.Stats.Selected != 2 {
		t.Fatalf("exact pivot not enforced: %+v", out.Events)
	}
	for _, event := range out.Events {
		if event.User != "alice" {
			t.Fatalf("superset event leaked through the pivot: %+v", event)
		}
	}
	mapping := investigation.DefaultMapping()
	mapping.User = ""
	if _, err := BuildInvestigationFilteredSearch(c, scope, mapping, nil, filters); !errors.Is(err, ErrInvalid) {
		t.Fatalf("pivot without a mapped field accepted: %v", err)
	}
}
