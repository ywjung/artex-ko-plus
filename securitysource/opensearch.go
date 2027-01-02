package securitysource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/investigation"
)

// OpenSearch support covers connection checks, index discovery, stream probes,
// read-only historical investigation searches, execution verification (Fetch)
// and closed-loop rule evaluation. An alert stream may also name a Security
// Analytics log type: its detector findings are then read as alert evidence
// (see opensearch_siem.go). Nothing is ever written to the cluster.

const (
	TypeSplunk     = "splunk"
	TypeOpenSearch = "opensearch"

	// ConnectedSourceKind marks an investigation collection that ARTEX fetched
	// itself from a saved connection, as opposed to an uploaded file. The value
	// predates OpenSearch support and is persisted (database constraints, task
	// archives, verification checks), so both backends keep using it. The
	// backend is identified by the saved connection and the stored query.
	ConnectedSourceKind = "splunk"

	defaultOpenSearchTimestampField  = "@timestamp"
	defaultOpenSearchSourcetypeField = "event.dataset"
	// Execution verification correlates on the ARTEX run UUID the target-side
	// logger recorded and reads the block/allow outcome; both have conventional
	// names, so an OpenSearch connection saved without them keeps working.
	defaultOpenSearchCorrelationField = "artex_verification_id"
	defaultOpenSearchActionField      = "action"
	// from+size above index.max_result_window (10,000 by default) is rejected;
	// track_total_hits one past the row limit reveals truncation instead.
	openSearchPageSize      = 10000
	openSearchSearchTimeout = "15s"
	openSearchTimeFormat    = "strict_date_optional_time_nanos"
	openSearchRangeFormat   = "strict_date_optional_time"
	maxIndexSuggestions     = 128
)

var (
	ErrOpenSearchAuth        = errors.New("OpenSearch 인증에 실패했습니다")
	ErrOpenSearchPermission  = errors.New("OpenSearch 조회 권한이 없습니다")
	ErrOpenSearchUnavailable = errors.New("OpenSearch 연결 또는 서비스에 실패했습니다")
	ErrOpenSearchSearch      = errors.New("OpenSearch 검색을 완료하지 못했습니다")
	// ErrTooLarge: what a search matched does not fit one answer, of either log
	// system.
	ErrTooLarge = errors.New("조회 범위의 로그가 너무 많습니다")
)

var (
	// Lowercase local index, alias, and data stream names, optionally with '*'.
	// A leading '.', '_', '-' or '+' (system and hidden indexes), commas
	// (several targets), and ':' (cross-cluster) are rejected, so one stream
	// always names one bounded local target that is safe in a URL path.
	openSearchIndexName = regexp.MustCompile(`^[a-z0-9][a-z0-9._*-]{0,127}$`)
	// Document fields such as @timestamp may start with '@'.
	openSearchFieldName = regexp.MustCompile(`^[@A-Za-z_][A-Za-z0-9_.@-]{0,127}$`)
	// Daily or monthly rollover indexes are offered as one pattern.
	openSearchDatedIndex = regexp.MustCompile(`^([a-z0-9][a-z0-9._-]*?[-_.])\d{4}[-_.]\d{2}(?:[-_.]\d{2})?$`)
)

// IsOpenSearch reports whether a connection searches OpenSearch.
func IsOpenSearch(c Config) bool { return c.Type == TypeOpenSearch }

func backendType(c Config) string {
	if c.Type == "" {
		return TypeSplunk
	}
	return c.Type
}

// validateOpenSearch keeps the Splunk rules that carry over. Streams name
// lowercase indexes, aliases, data streams, or patterns; the dataset filter is
// optional, and one stream of either kind is enough for an investigation.
func validateOpenSearch(c Config) (Config, error) {
	c.Type = TypeOpenSearch
	var err error
	if c, err = validateBaseURL(c); err != nil {
		return c, err
	}
	if c.Index != "" || c.AuditSourcetype != "" || c.AlertSourcetype != "" {
		return c, fmt.Errorf("%w: OpenSearch 연결은 로그 스트림 목록으로만 설정합니다", ErrInvalid)
	}
	if len(c.Streams) == 0 || len(c.Streams) > maxLogStreams {
		return c, fmt.Errorf("%w: OpenSearch 로그 스트림을 1~16개 입력해 주세요", ErrInvalid)
	}
	c.Streams = slices.Clone(c.Streams)
	seen := make(map[string]bool, len(c.Streams))
	for i := range c.Streams {
		s := &c.Streams[i]
		s.Label, s.Asset = strings.TrimSpace(s.Label), strings.TrimSpace(s.Asset)
		if !openSearchIndexName.MatchString(s.Index) || (s.Sourcetype != "" && !sourceName.MatchString(s.Sourcetype)) ||
			(s.Kind != "audit" && s.Kind != "alert") || !safeStreamDescription(s.Label, 120) || !safeStreamDescription(s.Asset, 256) {
			return c, fmt.Errorf("%w: OpenSearch 로그 스트림의 인덱스(소문자 이름·패턴)·데이터셋·종류·표시 이름을 확인해 주세요", ErrInvalid)
		}
		// Detector findings are alerts about documents; they are never audit logs.
		if s.Findings != "" && (s.Kind != "alert" || !openSearchLogType.MatchString(s.Findings)) {
			return c, fmt.Errorf("%w: 탐지 로그 유형은 경보 스트림에만, Security Analytics 로그 유형 이름(소문자·숫자·_·-)으로 입력해 주세요", ErrInvalid)
		}
		key := s.Index + "\x00" + s.Sourcetype + "\x00" + s.Findings
		if seen[key] {
			return c, fmt.Errorf("%w: 중복된 로그 스트림이 있습니다", ErrInvalid)
		}
		seen[key] = true
	}
	if c.TimestampField == "" {
		c.TimestampField = defaultOpenSearchTimestampField
	}
	if c.SourcetypeField == "" {
		c.SourcetypeField = defaultOpenSearchSourcetypeField
	}
	if !openSearchFieldName.MatchString(c.TimestampField) || !openSearchFieldName.MatchString(c.SourcetypeField) || c.TimestampField == c.SourcetypeField {
		return c, fmt.Errorf("%w: OpenSearch 시각·데이터셋 필드 이름을 확인해 주세요", ErrInvalid)
	}
	c.CorrelationField, c.ActionField = openSearchVerificationFields(c)
	if !fieldName.MatchString(c.CorrelationField) || !fieldName.MatchString(c.ActionField) {
		return c, fmt.Errorf("%w: 상관 ID·조치 필드 이름을 확인해 주세요", ErrInvalid)
	}
	if c.DashboardsURL = strings.TrimRight(strings.TrimSpace(c.DashboardsURL), "/"); c.DashboardsURL != "" {
		// A browser opens it, often over plain http on the same machine; the
		// path allows Dashboards behind a reverse proxy's base path.
		u, e := url.Parse(c.DashboardsURL)
		if e != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil ||
			u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || len(c.DashboardsURL) > 512 {
			return c, fmt.Errorf("%w: Dashboards 주소는 http(s)://호스트[:포트][/경로] 형식으로 입력해 주세요 (계정·쿼리 제외)", ErrInvalid)
		}
	}
	return normalizeFingerprint(c)
}

// openSearchVerificationFields resolves the conventional defaults without
// changing a saved config, so EqualConfig treats "" and the default alike.
func openSearchVerificationFields(c Config) (correlation, action string) {
	correlation, action = c.CorrelationField, c.ActionField
	if correlation == "" {
		correlation = defaultOpenSearchCorrelationField
	}
	if action == "" {
		action = defaultOpenSearchActionField
	}
	return correlation, action
}

func openSearchRequest(ctx context.Context, c Config, auth Credentials, method, path string, body []byte) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	r, e := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if e != nil {
		return nil, errors.New("보안 로그 조회 요청을 만들지 못했습니다")
	}
	if auth.Token != "" {
		r.Header.Set("Authorization", "Bearer "+auth.Token)
	} else {
		r.SetBasicAuth(auth.Username, auth.Password)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Accept", "application/json")
	search := strings.Contains(path, "/_search")
	h := client(c)
	defer h.CloseIdleConnections()
	res, late, e := send(h, r)
	if e != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if late && search {
			return nil, fmt.Errorf("%w: %w", ErrOpenSearchSearch, ErrTooSlow)
		}
		return nil, fmt.Errorf("%w: 주소·인증서·네트워크를 확인해 주세요", ErrOpenSearchUnavailable)
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if e != nil {
		if search && timedOut(e) {
			return nil, fmt.Errorf("%w: %w", ErrOpenSearchSearch, ErrTooSlow)
		}
		return nil, errors.New("OpenSearch 응답을 끝까지 읽지 못했습니다")
	}
	if res.StatusCode != http.StatusOK {
		return nil, openSearchStatusError(res.StatusCode, b)
	}
	if len(b) > maxResponseBytes {
		return nil, fmt.Errorf("%w: OpenSearch 응답이 4 MiB를 초과했습니다. 조회 범위를 줄여 주세요", ErrTooLarge)
	}
	return b, nil
}

// openSearchStatusError keeps OpenSearch's own reason (a missing index, an
// unparsable date field) because it is the quickest fix hint. The reason is
// bounded and stripped of control characters; credentials are never echoed.
func openSearchStatusError(status int, body []byte) error {
	switch status {
	case http.StatusUnauthorized:
		return ErrOpenSearchAuth
	case http.StatusForbidden:
		return ErrOpenSearchPermission
	}
	reason, kind := openSearchErrorReason(body)
	switch {
	case kind == "index_not_found_exception":
		return fmt.Errorf("%w: 인덱스를 찾을 수 없습니다 (%s)", ErrOpenSearchSearch, reason)
	case reason == "Time exceeded": // openSearchSearchTimeout, when partial results are refused
		return fmt.Errorf("%w: %w", ErrOpenSearchSearch, ErrTooSlow)
	case reason != "":
		return fmt.Errorf("%w: %s", ErrOpenSearchSearch, reason)
	case status >= http.StatusInternalServerError:
		return ErrOpenSearchUnavailable
	}
	return fmt.Errorf("OpenSearch 조회가 HTTP %d로 거절됐습니다. 연결 계정과 검색 권한을 확인해 주세요", status)
}

func openSearchErrorReason(body []byte) (reason, kind string) {
	var envelope struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &envelope) != nil || len(envelope.Error) == 0 {
		return "", ""
	}
	var detail struct {
		Type      string `json:"type"`
		Reason    string `json:"reason"`
		RootCause []struct {
			Type   string `json:"type"`
			Reason string `json:"reason"`
		} `json:"root_cause"`
	}
	if json.Unmarshal(envelope.Error, &detail) != nil {
		var text string
		if json.Unmarshal(envelope.Error, &text) == nil {
			return boundedReason(text), ""
		}
		return "", ""
	}
	kind, reason = detail.Type, detail.Reason
	if len(detail.RootCause) > 0 && detail.RootCause[0].Reason != "" {
		kind, reason = detail.RootCause[0].Type, detail.RootCause[0].Reason
	}
	return boundedReason(reason), kind
}

func boundedReason(s string) string {
	if !utf8.ValidString(s) {
		return ""
	}
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s))
	if runes := []rune(s); len(runes) > 300 {
		s = string(runes[:300]) + "…"
	}
	return s
}

// testOpenSearch checks reachability and authentication only. GET / needs the
// cluster:monitor/main permission, which a least-privilege log reader often
// lacks; its 403 already proves authentication, so the security plugin's
// authinfo endpoint, open to every authenticated user, confirms it instead.
func testOpenSearch(ctx context.Context, c Config, auth Credentials) error {
	b, e := openSearchRequest(ctx, c, auth, http.MethodGet, "/", nil)
	if errors.Is(e, ErrOpenSearchPermission) {
		info, err := openSearchRequest(ctx, c, auth, http.MethodGet, "/_plugins/_security/authinfo", nil)
		var v struct {
			User string `json:"user_name"`
		}
		if err != nil || json.Unmarshal(info, &v) != nil || v.User == "" {
			return e
		}
		return nil
	}
	if e != nil {
		return e
	}
	var v struct {
		Version struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	if json.Unmarshal(b, &v) != nil || v.Version.Number == "" {
		return errors.New("OpenSearch 클러스터 정보 응답을 확인하지 못했습니다")
	}
	return nil
}

// listOpenSearchIndexes suggests open data streams, aliases, and indexes the
// credential can resolve. Hidden and system indexes and data stream backing
// indexes are skipped; dated rollover indexes collapse into one pattern.
func listOpenSearchIndexes(ctx context.Context, c Config, auth Credentials) ([]string, error) {
	body, err := openSearchRequest(ctx, c, auth, http.MethodGet, "/_resolve/index/*?expand_wildcards=open", nil)
	if errors.Is(err, ErrOpenSearchPermission) {
		// With do_not_fail_on_forbidden off (the default), a wildcard that also
		// covers indexes the reader cannot see is refused as a whole.
		return nil, fmt.Errorf("%w: 읽기 권한이 없는 인덱스가 있으면 전체 인덱스 목록 조회가 거부될 수 있습니다", err)
	}
	if err != nil {
		return nil, err
	}
	var payload struct {
		Indices []struct {
			Name       string   `json:"name"`
			Attributes []string `json:"attributes"`
			DataStream string   `json:"data_stream"`
		} `json:"indices"`
		Aliases []struct {
			Name string `json:"name"`
		} `json:"aliases"`
		DataStreams []struct {
			Name string `json:"name"`
		} `json:"data_streams"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return nil, fmt.Errorf("%w: 인덱스 목록 응답 형식을 확인하지 못했습니다", ErrOpenSearchSearch)
	}
	names := []string{}
	seen := map[string]bool{}
	add := func(name string) {
		if m := openSearchDatedIndex.FindStringSubmatch(name); m != nil {
			name = m[1] + "*"
		}
		if !openSearchIndexName.MatchString(name) || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	for _, ds := range payload.DataStreams {
		add(ds.Name)
	}
	for _, alias := range payload.Aliases {
		add(alias.Name)
	}
	for _, index := range payload.Indices {
		if index.DataStream != "" || slices.Contains(index.Attributes, "hidden") || slices.Contains(index.Attributes, "system") {
			continue
		}
		add(index.Name)
	}
	slices.Sort(names)
	if len(names) > maxIndexSuggestions {
		names = names[:maxIndexSuggestions]
	}
	return names, nil
}

type openSearchHit struct {
	Index  string                       `json:"_index"`
	ID     string                       `json:"_id"`
	Source json.RawMessage              `json:"_source"`
	Fields map[string][]json.RawMessage `json:"fields"`
	// Matched names the named queries the document matches.
	Matched []string `json:"matched_queries"`
}

type openSearchSearchResponse struct {
	TimedOut bool `json:"timed_out"`
	Shards   *struct {
		Total      int `json:"total"`
		Successful int `json:"successful"`
		Skipped    int `json:"skipped"`
		Failed     int `json:"failed"`
	} `json:"_shards"`
	Hits *struct {
		Total *struct {
			Value    int    `json:"value"`
			Relation string `json:"relation"`
		} `json:"total"`
		Hits []openSearchHit `json:"hits"`
	} `json:"hits"`
}

// shardsComplete reports whether every targeted shard answered in time. A
// zero-result search is complete; it is not a claim about retained logs.
func (r *openSearchSearchResponse) shardsComplete() bool {
	return !r.TimedOut && r.Shards.Failed == 0 && r.Shards.Successful+r.Shards.Skipped >= r.Shards.Total
}

// openSearchSearch runs one read-only _search. Partial shard results are
// refused upstream rather than silently accepted as a complete answer.
func openSearchSearch(ctx context.Context, c Config, auth Credentials, index string, body []byte) ([]byte, *openSearchSearchResponse, error) {
	raw, err := openSearchRequest(ctx, c, auth, http.MethodPost, "/"+index+"/_search?allow_partial_search_results=false", body)
	if err != nil {
		return nil, nil, err
	}
	var resp openSearchSearchResponse
	if json.Unmarshal(raw, &resp) != nil || resp.Shards == nil || resp.Hits == nil {
		return nil, nil, fmt.Errorf("%w: 검색 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
	}
	return raw, &resp, nil
}

// openSearchRange bounds a search like Splunk's export window: start
// inclusive, end exclusive. Millisecond rounding widens the window by under
// a millisecond; the shared parser drops anything outside the exact scope.
func openSearchRange(field string, start, end time.Time) map[string]any {
	start = start.UTC().Truncate(time.Millisecond)
	ceil := end.UTC().Truncate(time.Millisecond)
	if ceil.Before(end.UTC()) {
		ceil = ceil.Add(time.Millisecond)
	}
	const layout = "2006-01-02T15:04:05.000Z"
	return map[string]any{"range": map[string]any{field: map[string]any{
		"gte": start.Format(layout), "lt": ceil.Format(layout), "format": openSearchRangeFormat,
	}}}
}

func testOpenSearchStream(ctx context.Context, c Config, auth Credentials, s LogStream) (StreamTestResult, error) {
	result := StreamTestResult{Index: s.Index, Sourcetype: s.Sourcetype, Kind: s.Kind}
	now := time.Now().UTC()
	if s.Findings != "" {
		_, findings, _, err := openSearchFindings(ctx, c, auth, s.Findings, now.Add(-15*time.Minute), now, 1, maxResponseBytes)
		if err != nil {
			return result, err
		}
		result.Searchable = true
		result.HasRecentEvents = len(findings) > 0
		if result.HasRecentEvents {
			result.Detail = "최근 15분 이내 Security Analytics 탐지 결과를 확인했습니다"
		} else {
			result.Detail = "탐지 결과 조회는 완료됐지만 최근 15분 이내 탐지 결과는 없습니다"
		}
		return result, nil
	}
	filter := []any{openSearchRange(c.TimestampField, now.Add(-15*time.Minute), now)}
	if s.Sourcetype != "" {
		filter = append(filter, map[string]any{"terms": map[string]any{c.SourcetypeField: []string{s.Sourcetype}}})
	}
	body, err := json.Marshal(map[string]any{
		"size": 1, "track_total_hits": false, "timeout": openSearchSearchTimeout, "_source": false,
		"query": map[string]any{"bool": map[string]any{"filter": filter}},
	})
	if err != nil {
		return result, err
	}
	_, resp, err := openSearchSearch(ctx, c, auth, s.Index, body)
	if err != nil {
		return result, err
	}
	if resp.Shards.Total == 0 {
		return result, fmt.Errorf("%w: 인덱스 패턴과 일치하는 인덱스가 없습니다", ErrOpenSearchSearch)
	}
	if !resp.shardsComplete() || len(resp.Hits.Hits) > 1 {
		return result, fmt.Errorf("%w: 로그 스트림의 완료된 검색 결과를 확인하지 못했습니다", ErrOpenSearchSearch)
	}
	result.Searchable = true
	result.HasRecentEvents = len(resp.Hits.Hits) == 1
	if result.HasRecentEvents {
		result.Detail = "최근 15분 이내 이벤트 1건을 확인했습니다"
	} else {
		result.Detail = "검색은 완료됐지만 최근 15분 이내 이벤트는 없습니다"
	}
	return result, nil
}

type openSearchSearchPlan struct {
	Index string         `json:"index"`
	Body  map[string]any `json:"body"`
}

type openSearchInvestigation struct {
	Engine   string                 `json:"engine"`
	Searches []openSearchSearchPlan `json:"searches"`
	// Security Analytics findings read as alerts. Omitted when no stream names
	// a log type, so plans stored before this field stay byte-identical.
	Findings []openSearchFindingsPlan `json:"findings,omitempty"`
}

// openSearchInvestigationPlan returns the exact read-only searches of one
// investigation and their canonical JSON. That JSON is both the reviewed
// preview and the stored query: rebuilding from the same inputs reproduces it
// byte for byte, so saved collections stay comparable. Validated values only
// ever become JSON strings inside fixed clauses, never executable syntax.
func openSearchInvestigationPlan(c Config, scope investigation.Scope, mapping investigation.Mapping, sourcetypes []string, f *InvestigationFilters) (openSearchInvestigation, string, error) {
	streams, err := investigationStreams(c, sourcetypes)
	if err != nil {
		return openSearchInvestigation{}, "", err
	}
	return openSearchPlanForStreams(c, scope, mapping, streams, f, "")
}

// openSearchPlanForStreams builds the searches for explicit streams. A
// correlation ID, when given, additionally bounds every search to one ARTEX
// run (closed-loop evaluation); investigations pass none.
func openSearchPlanForStreams(c Config, scope investigation.Scope, mapping investigation.Mapping, streams []LogStream, f *InvestigationFilters, correlation string) (openSearchInvestigation, string, error) {
	var plan openSearchInvestigation
	var err error
	if len(streams) == 0 || len(streams) > maxLogStreams*8 {
		return plan, "", fmt.Errorf("%w: 조사 로그 스트림 수를 확인해 주세요", ErrInvalid)
	}
	if err = investigation.ValidateScope(scope, time.Now().UTC()); err != nil {
		return plan, "", err
	}
	if err = investigation.ValidateMapping(mapping); err != nil {
		return plan, "", err
	}
	effective := mapping
	effective.Timestamp = "_time"
	if err = investigation.ValidateMapping(effective); err != nil {
		return plan, "", err
	}
	if mapping.Target == "" || (scope.PathPrefix != "" && mapping.Path == "") {
		return plan, "", fmt.Errorf("%w: OpenSearch 대상 필드와 경로 범위에 필요한 경로 필드를 매핑해 주세요", ErrInvalid)
	}
	if f != nil {
		if err = validateInvestigationFilters(mapping, *f); err != nil {
			return plan, "", err
		}
	}
	// One search per index keeps each stream's dataset filter bound to its own
	// index without relying on _index queries over aliases or data streams.
	type group struct {
		index    string
		all      bool
		datasets []string
	}
	var groups []*group
	byIndex := map[string]*group{}
	for _, s := range streams {
		if !openSearchIndexName.MatchString(s.Index) || (s.Sourcetype != "" && !sourceName.MatchString(s.Sourcetype)) {
			return plan, "", fmt.Errorf("%w: 조사 로그 스트림 이름을 확인해 주세요", ErrInvalid)
		}
		if s.Findings != "" {
			plan.Findings = appendFindingsPlan(plan.Findings, s, scope.Start, scope.End)
			continue
		}
		g := byIndex[s.Index]
		if g == nil {
			g = &group{index: s.Index}
			byIndex[s.Index] = g
			groups = append(groups, g)
		}
		if s.Sourcetype == "" {
			g.all = true
		} else if !slices.Contains(g.datasets, s.Sourcetype) {
			g.datasets = append(g.datasets, s.Sourcetype)
		}
	}
	plan.Engine = TypeOpenSearch
	for _, g := range groups {
		var datasets []string
		if !g.all {
			datasets = g.datasets
		}
		plan.Searches = append(plan.Searches, openSearchSearchPlan{Index: g.index, Body: openSearchInvestigationBody(c, scope, mapping, datasets, f, correlation)})
	}
	b, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return plan, "", err
	}
	return plan, string(b), nil
}

func openSearchInvestigationBody(c Config, scope investigation.Scope, mapping investigation.Mapping, datasets []string, f *InvestigationFilters, correlation string) map[string]any {
	filter := []any{
		openSearchRange(c.TimestampField, scope.Start, scope.End),
		openSearchTargetClause(mapping.Target, scope.Target),
	}
	if len(datasets) > 0 {
		filter = append(filter, map[string]any{"terms": map[string]any{c.SourcetypeField: datasets}})
	}
	if correlation != "" {
		filter = append(filter, openSearchMatch(c.CorrelationField, correlation))
	}
	if f != nil {
		for _, pair := range []struct{ field, value string }{{mapping.SourceIP, f.SourceIP}, {mapping.User, f.User}, {mapping.Session, f.Session}} {
			if pair.value != "" {
				filter = append(filter, openSearchMatch(pair.field, pair.value))
			}
		}
		// Event kind and path pivots are matched only after retrieval. Event kinds
		// compare case-insensitively (the parser lowercases them, as Splunk's
		// field match ignores case), but a keyword field such as "Login" is
		// case-sensitive, and no query is both case-insensitive and safe on
		// every field type. URL-encoded paths and full URLs would likewise make
		// a server-side prefix silently miss events.
	}
	return map[string]any{
		"size":             openSearchPageSize,
		"track_total_hits": investigation.MaxRows + 1,
		"timeout":          openSearchSearchTimeout,
		"sort":             []any{map[string]any{c.TimestampField: map[string]any{"order": "desc", "unmapped_type": "date"}}},
		"docvalue_fields":  []any{map[string]any{"field": c.TimestampField, "format": openSearchTimeFormat}},
		"query":            map[string]any{"bool": map[string]any{"filter": filter}},
	}
}

// openSearchMatch is a lenient superset for an exact pivot: a value that does
// not fit the field type matches nothing instead of failing the search. The
// exact comparison happens after retrieval.
func openSearchMatch(field, value string) map[string]any {
	return map[string]any{"match": map[string]any{field: map[string]any{
		"query": value, "operator": "and", "lenient": true, "auto_generate_synonyms_phrase_query": false,
	}}}
}

// openSearchTargetClause narrows a search to the scoped host whether the target
// field is a keyword (bare host, host:port, or full URL), analyzed text, or an
// ip. It is a deliberate superset: the shared parser applies the exact host and
// port match afterwards, as it does for Splunk results.
//
// A keyword is compared letter by letter, and a Host header may hold any case.
// Case-insensitive prefix and regexp queries fail on ip and numeric fields, so
// the expression spells out both cases inside a lenient query.
func openSearchTargetClause(field, target string) map[string]any {
	should := []any{map[string]any{"simple_query_string": map[string]any{
		"query":                               openSearchTargetQuery(target),
		"fields":                              []string{field},
		"default_operator":                    "or",
		"flags":                               "OR|PHRASE|PREFIX|ESCAPE|WHITESPACE",
		"lenient":                             true,
		"analyze_wildcard":                    false,
		"auto_generate_synonyms_phrase_query": false,
	}}}
	if pattern := openSearchTargetPattern(target); len(pattern) <= openSearchMaxPattern {
		should = append(should, map[string]any{"query_string": map[string]any{"query": "/" + pattern + "/", "fields": []string{field}, "lenient": true}})
	}
	return map[string]any{"bool": map[string]any{"minimum_should_match": 1, "should": should}}
}

// openSearchMaxPattern is index.max_regex_length. A longer expression fails the
// whole search, lenient or not.
const openSearchMaxPattern = 1000

// openSearchTargetPattern matches a whole logged name of the host in any case:
// bare, with a port, or as a URL.
func openSearchTargetPattern(target string) string {
	parsed, _ := url.Parse("//" + target) // Scope validation succeeded.
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	var b strings.Builder
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteString("[" + string(r) + string(unicode.ToUpper(r)) + "]")
		case strings.ContainsRune(`.?+*|{}[]()"\#@&<>~/`, r):
			b.WriteString(`\` + string(r))
		default:
			b.WriteRune(r)
		}
	}
	authority := b.String()
	if strings.Contains(host, ":") {
		authority = `\[` + authority + `\]`
	} else if net.ParseIP(host) == nil {
		authority += `\.?`
	}
	return `([hH][tT][tT][pP][sS]?:\/\/)?` + authority + `([:\/?#].*)?`
}

// SameInvestigationSearch reports whether a stored search reads what the same
// inputs would read now. Searches saved before they matched names in any case
// (OpenSearch) or asked for the path in other words (Splunk) differ only in that
// clause.
func SameInvestigationSearch(c Config, scope investigation.Scope, mapping investigation.Mapping, sourcetypes []string, stored string) (bool, error) {
	query, err := BuildInvestigationSearch(c, scope, mapping, sourcetypes)
	if err != nil || query == stored {
		return err == nil, err
	}
	if !IsOpenSearch(c) {
		if strings.Trim(scope.PathPrefix, "/") == "" {
			return false, nil
		}
		before, after, _ := strings.Cut(query, splunkPathClause(mapping.Path, scope.PathPrefix))
		clause, _ := strings.CutSuffix(strings.TrimPrefix(stored, before), after)
		literal, isPattern := strings.CutPrefix(clause, splunkPathMatch(mapping.Path))
		known := isPattern && splunkPathPattern.MatchString(literal) || clause == splunkPathClauseBefore(mapping.Path, scope.PathPrefix)
		return known && before+clause+after == stored, nil
	}
	if c, err = Validate(c); err != nil {
		return false, err
	}
	plan, _, err := openSearchInvestigationPlan(c, scope, mapping, sourcetypes, nil)
	if err != nil {
		return false, err
	}
	for _, search := range plan.Searches {
		filter := search.Body["query"].(map[string]any)["bool"].(map[string]any)["filter"].([]any)
		filter[1] = filter[1].(map[string]any)["bool"].(map[string]any)["should"].([]any)[0]
	}
	before, err := json.MarshalIndent(plan, "", "  ")
	return err == nil && string(before) == stored, err
}

func openSearchTargetQuery(target string) string {
	parsed, _ := url.Parse("//" + target) // Scope validation succeeded.
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	terms := []string{
		`"` + simpleQueryEscape(host) + `"`,
		simpleQueryEscape(authority+":") + "*",
		simpleQueryEscape("http://"+authority) + "*",
		simpleQueryEscape("https://"+authority) + "*",
	}
	if net.ParseIP(host) == nil {
		terms = append(terms, simpleQueryEscape(host+".")+"*")
	}
	return strings.Join(terms, " | ")
}

// simpleQueryEscape makes every simple_query_string operator literal.
func simpleQueryEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\+|-"*()~`, r) || unicode.IsSpace(r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// openSearchRun holds what one executed plan returned: the normalized rows the
// shared parser reads and the exact raw responses kept as evidence.
type openSearchRun struct {
	results, export bytes.Buffer
	complete        bool
	warnings        []string
	hits, truncated int
	written         int
}

func (r *openSearchRun) warn(message string) {
	r.complete = false
	if !slices.Contains(r.warnings, message) {
		r.warnings = append(r.warnings, message)
	}
}

const openSearchOverLimit = "OpenSearch 조회가 10,000건을 초과했습니다. 기간 또는 경로를 좁혀 다시 조회하세요"

// add appends one normalized row within the shared row, record and byte limits.
func (r *openSearchRun) add(line []byte) {
	switch {
	case r.written >= investigation.MaxRows:
		r.truncated++
		r.warn(openSearchOverLimit)
	case len(line) > investigation.MaxRecordBytes:
		r.warn("보존 한도 128 KiB를 초과한 OpenSearch 이벤트가 분석에서 제외됐습니다")
	case r.results.Len()+len(line)+1 > maxResponseBytes:
		r.truncated++
		r.warn("OpenSearch 이벤트 합계가 보존 한도를 넘어 일부가 분석에서 제외됐습니다. 기간 또는 대상을 좁혀 다시 조회하세요")
	default:
		r.results.Write(line)
		r.results.WriteByte('\n')
		r.written++
	}
}

// runOpenSearchPlan executes a stored plan: every index search, then every
// findings read. kindField and idField name the alert fields findings set.
func runOpenSearchPlan(ctx context.Context, c Config, auth Credentials, plan openSearchInvestigation, kindField, idField string) (*openSearchRun, error) {
	run := &openSearchRun{complete: true, warnings: []string{}}
	seen := map[string]bool{}
	for _, search := range plan.Searches {
		body, err := json.Marshal(search.Body)
		if err != nil {
			return run, err
		}
		raw, resp, err := openSearchSearch(ctx, c, auth, search.Index, body)
		if err != nil {
			return run, err
		}
		// Together the raw responses stay within one Splunk export's 4 MiB, so a
		// collection with its normalized rows fits the shared 8 MiB evidence bound.
		if run.export.Len()+len(raw)+1 > maxResponseBytes {
			return run, fmt.Errorf("%w: OpenSearch 응답 합계가 4 MiB를 초과했습니다. 조사 기간이나 대상을 좁혀 주세요", ErrTooLarge)
		}
		run.export.Write(raw)
		run.export.WriteByte('\n')
		if resp.Shards.Total == 0 {
			run.warn("인덱스 패턴 " + search.Index + "와 일치하는 인덱스가 없습니다. 로그 스트림 설정을 확인하세요")
		}
		if !resp.shardsComplete() {
			run.warn("OpenSearch 검색이 시간 초과 또는 일부 샤드 실패로 완료되지 않았습니다. 조사 기간을 좁혀 다시 조회하세요")
		}
		if resp.Hits.Total != nil && resp.Hits.Total.Value > len(resp.Hits.Hits) {
			run.truncated += resp.Hits.Total.Value - len(resp.Hits.Hits)
			run.warn(openSearchOverLimit)
		}
		for _, hit := range resp.Hits.Hits {
			run.hits++
			key := hit.Index + "\x00" + hit.ID
			if seen[key] {
				continue // Overlapping index patterns returned the same document.
			}
			seen[key] = true
			line, ok := openSearchEventLine(c, hit)
			if !ok {
				run.warn("_source가 없거나 형식이 올바르지 않은 OpenSearch 문서가 분석에서 제외됐습니다")
				continue
			}
			run.add(line)
		}
	}
	for _, findings := range plan.Findings {
		if err := run.addFindings(ctx, c, auth, findings, kindField, idField); err != nil {
			return run, err
		}
	}
	return run, nil
}

// checkTargetField keeps a search from claiming that it has found every record
// of a name. A Host header may hold any case, and openSearchTargetClause finds
// the others by a regular expression, which fields of some types do not run.
func (r *openSearchRun) checkTargetField(ctx context.Context, c Config, auth Credentials, plan openSearchInvestigation, target string) {
	checked := map[string]bool{}
	for _, search := range plan.Searches {
		if !r.complete || checked[search.Index] {
			continue
		}
		checked[search.Index] = true
		caps, _, err := overviewFieldCaps(ctx, c, auth, search.Index, []string{target})
		if err != nil {
			r.warnings = append(r.warnings, "대상 이름이 든 "+target+" 필드의 형식을 확인하지 못했습니다. keyword나 text 형식이 아니면 대소문자를 다르게 적은 이름의 로그가 빠졌을 수 있습니다")
			return
		}
		if kind := caps[target].oneCase; kind != "" {
			r.warn("대상 이름이 든 " + target + " 필드의 형식이 " + kind + "라서, 대소문자를 다르게 적은 이름의 로그는 빠졌을 수 있습니다. 이 필드를 keyword나 text 형식으로 기록해 주세요")
		}
	}
}

// fetchOpenSearchInvestigation performs no writes in OpenSearch. Every search
// is the stored plan; raw responses are retained exactly next to the
// normalized rows the shared parser reads.
func fetchOpenSearchInvestigation(ctx context.Context, c Config, auth Credentials, scope investigation.Scope, mapping investigation.Mapping, sourcetypes, knownVerificationIDs []string, f *InvestigationFilters) (investigation.Collection, error) {
	var empty investigation.Collection
	plan, query, err := openSearchInvestigationPlan(c, scope, mapping, sourcetypes, f)
	if err != nil {
		return empty, err
	}
	run, err := runOpenSearchPlan(ctx, c, auth, plan, mapping.EventKind, mapping.EventID)
	if err != nil {
		return empty, err
	}
	run.checkTargetField(ctx, c, auth, plan, mapping.Target)
	results, export := &run.results, &run.export
	complete, warnings, hitsSeen, truncated := run.complete, run.warnings, run.hits, run.truncated
	// The window bounds the configured timestamp field, which becomes _time,
	// exactly as Splunk's export window bounds its canonical _time.
	mapping.Timestamp = "_time"
	out, err := investigation.ParseFiles([]investigation.InputFile{{Name: "opensearch-events.jsonl", Content: results.String()}}, scope, mapping, complete, false, knownVerificationIDs)
	if err != nil {
		return empty, err
	}
	out.SourceKind = ConnectedSourceKind
	out.Query = query
	out.CollectedAt = time.Now().UTC()
	out.CoverageConfirmed = complete
	out.Complete = out.Complete && complete
	for i, warning := range out.Warnings {
		switch warning {
		case "파일의 출처·조회 범위는 업로더의 확인에 의존합니다. 원본 시스템의 검색 조건과 파일을 보관하세요.":
			out.Warnings[i] = "저장된 OpenSearch 연결에 생성된 검색식을 실행한 결과입니다. 조회 완료가 원본 로그의 보존 기간·수집기 범위까지 보증하지는 않습니다."
		case "조사 시간·대상의 전체 조회 결과를 빠짐없이 수집했다는 확인이 없습니다.":
			out.Warnings[i] = "OpenSearch 검색 응답의 전체 수집을 확인하지 못했습니다. 검색 경고·결과 한도를 확인하세요."
		}
	}
	out.Warnings = append(out.Warnings, warnings...)
	out.Stats.Truncated += truncated
	sum := sha256.Sum256(export.Bytes())
	out.Files = append(out.Files, investigation.FileEvidence{Name: "opensearch-export.jsonl", SHA256: hex.EncodeToString(sum[:]), Bytes: export.Len(), Rows: hitsSeen, Content: export.String()})
	return out, nil
}

// openSearchEventLine mirrors a Splunk export row for the shared parser:
// backend metadata stays top-level and the untouched document travels as the
// _raw JSON string, so ECS objects such as host or source never collide with
// the parser's string-only provenance fields. Field lookups fall back to _raw.
func openSearchEventLine(c Config, hit openSearchHit) ([]byte, bool) {
	source := bytes.TrimSpace(hit.Source)
	if len(source) == 0 || source[0] != '{' {
		return nil, false
	}
	row := map[string]any{"_id": hit.ID, "index": hit.Index, "_raw": string(source)}
	// docvalue_fields returns one canonical RFC 3339 value whatever format the
	// document stored; a missing or multivalued time is left for the parser
	// to report as an invalid event rather than guessed.
	if values := hit.Fields[c.TimestampField]; len(values) == 1 {
		var at string
		if json.Unmarshal(values[0], &at) == nil && at != "" {
			row["_time"] = at
		}
	}
	// The dataset is provenance only. A constant_keyword may be absent from
	// _source, which leaves the sourcetype empty rather than wrong.
	var doc map[string]any
	if json.Unmarshal(source, &doc) == nil {
		if dataset, ok := field(doc, c.SourcetypeField).(string); ok {
			row["sourcetype"] = dataset
		}
	}
	line, err := json.Marshal(row)
	return line, err == nil
}
