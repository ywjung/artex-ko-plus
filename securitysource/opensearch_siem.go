package securitysource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/closedloop"
	"github.com/Autumn-27/artex/investigation"
)

// Using OpenSearch as the SIEM: detector findings read as alerts, execution
// verification, and closed-loop rule evaluation. Everything here is read-only.

const (
	// OpenSearchClosedLoopRuleEngine names the evaluator for OpenSearch runs:
	// the scoped audit events are fetched and both rules are evaluated locally
	// by the same matcher that cross-checks Splunk results and uploaded files.
	OpenSearchClosedLoopRuleEngine = "opensearch-local-exact-contains-v1"
	openSearchDetectionEngine      = "opensearch-security-analytics"

	openSearchFindingsPageSize = 100
	maxOpenSearchFindings      = 2000
	// A finding is written when the detector next runs, after its document.
	openSearchFindingsSlack = 15 * time.Minute
	// Shipping delay plus a one-minute detector schedule, with margin.
	openSearchDetectionLag = 2 * time.Minute
)

// Security Analytics log type (detector type) names.
var openSearchLogType = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,49}$`)

var openSearchDataStreamBacking = regexp.MustCompile(`^\.ds-(.+?)(?:-\d{4}\.\d{2}\.\d{2})?-\d{6}$`)

type openSearchFindingsPlan struct {
	LogType   string `json:"log_type"`
	Index     string `json:"index"`
	Dataset   string `json:"dataset,omitempty"`
	StartTime int64  `json:"start_time"`
	EndTime   int64  `json:"end_time"`
}

type openSearchFinding struct {
	ID         string `json:"id"`
	DetectorID string `json:"detectorId"`
	Timestamp  int64  `json:"timestamp"`
	Queries    []struct {
		ID   string   `json:"id"`
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	} `json:"queries"`
	Documents []struct {
		Index    string `json:"index"`
		ID       string `json:"id"`
		Found    bool   `json:"found"`
		Document string `json:"document"`
	} `json:"document_list"`
}

// SupportsVerification reports whether a saved connection can judge one run:
// it needs the run's audit events and somewhere an alert would appear. Splunk
// connections always have both; an OpenSearch connection may be saved for
// investigation with a single stream.
func SupportsVerification(c Config) bool {
	audit, alert := false, false
	for _, stream := range c.Streams {
		audit = audit || (stream.Kind == "audit" && stream.Findings == "")
		alert = alert || stream.Kind == "alert"
	}
	return audit && alert
}

// appendFindingsPlan bounds the read by finding creation time. Findings follow
// their documents, so the window starts at the scope and ends a little later;
// rows are then scoped by their document's own time.
func appendFindingsPlan(plans []openSearchFindingsPlan, s LogStream, start, end time.Time) []openSearchFindingsPlan {
	plan := openSearchFindingsPlan{LogType: s.Findings, Index: s.Index, Dataset: s.Sourcetype,
		StartTime: start.UTC().UnixMilli(), EndTime: end.UTC().Add(openSearchFindingsSlack).UnixMilli()}
	if slices.Contains(plans, plan) {
		return plans
	}
	return append(plans, plan)
}

// openSearchFindings pages through the findings a log type's detectors wrote in
// a window. The API returns each finding with the documents that matched.
func openSearchFindings(ctx context.Context, c Config, auth Credentials, logType string, start, end time.Time, limit, budget int) (raw []byte, findings []openSearchFinding, truncated bool, err error) {
	if !openSearchLogType.MatchString(logType) {
		return nil, nil, false, fmt.Errorf("%w: 탐지 로그 유형 이름을 확인해 주세요", ErrInvalid)
	}
	var export bytes.Buffer
	for len(findings) < limit {
		size := min(openSearchFindingsPageSize, limit-len(findings))
		path := "/_plugins/_security_analytics/findings/_search?detectorType=" + logType +
			"&sortOrder=asc&size=" + strconv.Itoa(size) + "&startIndex=" + strconv.Itoa(len(findings)) +
			"&startTime=" + strconv.FormatInt(start.UTC().UnixMilli(), 10) + "&endTime=" + strconv.FormatInt(end.UTC().UnixMilli(), 10)
		page, err := openSearchRequest(ctx, c, auth, http.MethodGet, path, nil)
		if err != nil {
			return export.Bytes(), findings, false, fmt.Errorf("%w (Security Analytics 탐지 로그 유형 %s)", err, logType)
		}
		var payload struct {
			Total    *int                `json:"total_findings"`
			Findings []openSearchFinding `json:"findings"`
		}
		if json.Unmarshal(page, &payload) != nil || payload.Total == nil {
			return export.Bytes(), findings, false, fmt.Errorf("%w: 탐지 결과 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		if export.Len()+len(page)+1 > budget {
			return export.Bytes(), findings, true, nil
		}
		export.Write(page)
		export.WriteByte('\n')
		findings = append(findings, payload.Findings...)
		if len(payload.Findings) == 0 || len(findings) >= *payload.Total {
			return export.Bytes(), findings, false, nil
		}
	}
	return export.Bytes(), findings, true, nil
}

// findingAlert is one finding/document pair normalized like a search hit.
type findingAlert struct {
	line  []byte
	doc   map[string]any
	at    time.Time
	index string
	id    string
	docID string // the matched document's own _id in index
	retro bool   // found by checking the stored logs again, not by a detector
}

// openSearchFindingAlerts turns each matched document still present into one
// alert row. The alert keeps the document's own fields (target, path, run UUID,
// time), so the shared scoping applies to it unchanged, and adds what the
// detector reported: the finding's most severe rule, with every rule it matched
// named in matched_rules. With eachRule a document gets one row per rule it
// matched instead, so that a count per rule sees every rule. missing counts the
// rows left out because their document no longer exists.
func openSearchFindingAlerts(c Config, plan openSearchFindingsPlan, kindField, idField string, findings []openSearchFinding, eachRule bool) (alerts []findingAlert, missing int) {
	if kindField == "" {
		kindField = "event_kind"
	}
	if idField == "" {
		idField = "id"
	}
	// An aggregation rule reports the same documents again on every detector
	// run while its threshold holds; one alert per rule and document is kept
	// (the earliest: findings arrive oldest first).
	reported := map[string]bool{}
	for _, finding := range findings {
		if finding.ID == "" || len(finding.Queries) == 0 {
			continue
		}
		names := make([]string, 0, len(finding.Queries))
		primary := 0
		for i, query := range finding.Queries {
			// An aggregation (count/threshold) rule reports under its monitor
			// type; only its rule ID identifies it.
			if query.Name == "bucket_level_monitor" {
				finding.Queries[i].Name = "aggregation rule " + query.ID
			}
			names = append(names, finding.Queries[i].Name)
			if findingLevelRank(query.Tags) > findingLevelRank(finding.Queries[primary].Tags) {
				primary = i
			}
		}
		rules := finding.Queries[primary : primary+1]
		if eachRule {
			rules = finding.Queries
		}
		for _, rule := range rules {
			for _, matched := range finding.Documents {
				if !openSearchIndexMatch(plan.Index, matched.Index) {
					continue
				}
				key := rule.ID + "\x00" + matched.Index + "\x00" + matched.ID
				if reported[key] {
					continue
				}
				reported[key] = true
				if !matched.Found || matched.Document == "" {
					missing++
					continue
				}
				var doc map[string]any
				decoder := json.NewDecoder(strings.NewReader(matched.Document))
				decoder.UseNumber()
				if decoder.Decode(&doc) != nil || doc == nil {
					missing++
					continue
				}
				dataset, _ := field(doc, c.SourcetypeField).(string)
				if plan.Dataset != "" && dataset != plan.Dataset {
					continue
				}
				at, ok := openSearchDocumentTime(field(doc, c.TimestampField))
				if !ok {
					missing++
					continue
				}
				id := finding.ID + ":" + matched.ID
				if eachRule {
					id += ":" + rule.ID
				}
				// The source event's ID joins the alert to its audit record.
				if original, ok := closedLoopScalarOK(field(doc, idField)); ok && original != "" {
					doc["audit_event_id"] = original
				} else {
					doc["audit_event_id"] = matched.ID
				}
				doc[idField], doc[kindField] = id, "alert"
				doc["alert_id"], doc["detector_id"], doc["detection_engine"] = finding.ID, finding.DetectorID, openSearchDetectionEngine
				doc["rule_id"], doc["rule_name"], doc["matched_rules"] = rule.ID, rule.Name, strings.Join(names, ", ")
				doc["severity"] = findingLevel(rule.Tags)
				doc["message"] = "OpenSearch Security Analytics 탐지: " + strings.Join(names, ", ")
				doc["alert_created_at"] = time.UnixMilli(finding.Timestamp).UTC().Format(time.RFC3339Nano)
				source, err := json.Marshal(doc)
				if err != nil {
					missing++
					continue
				}
				line, err := json.Marshal(map[string]any{"_id": id, "index": matched.Index, "_raw": string(source),
					"_time": at.Format(time.RFC3339Nano), "sourcetype": "security_analytics:" + plan.LogType})
				if err != nil {
					missing++
					continue
				}
				alerts = append(alerts, findingAlert{line: line, doc: doc, at: at, index: matched.Index, id: id, docID: matched.ID})
			}
		}
	}
	return alerts, missing
}

// Security Analytics puts the Sigma level first in a finding query's tags.
var findingLevels = []string{"informational", "low", "medium", "high", "critical"}

func findingLevel(tags []string) string {
	if len(tags) > 0 && slices.Contains(findingLevels, strings.ToLower(tags[0])) {
		return strings.ToLower(tags[0])
	}
	return "unknown"
}

func findingLevelRank(tags []string) int { return slices.Index(findingLevels, findingLevel(tags)) }

// openSearchIndexMatch compares a stream's index name or pattern with the
// concrete index a finding's document lives in. A data stream is matched
// through its backing index name. An alias cannot be resolved here, so a
// findings stream should name the index pattern.
func openSearchIndexMatch(pattern, index string) bool {
	if ok, _ := path.Match(pattern, index); ok {
		return true
	}
	if m := openSearchDataStreamBacking.FindStringSubmatch(index); m != nil {
		ok, _ := path.Match(pattern, m[1])
		return ok
	}
	return false
}

func openSearchDocumentTime(value any) (time.Time, bool) {
	switch value := value.(type) {
	case string:
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02 15:04:05.999999999Z07:00"} {
			if at, err := time.Parse(layout, value); err == nil {
				return at.UTC(), true
			}
		}
	case json.Number:
		// Epoch milliseconds, the only numeric form OpenSearch dates default to.
		if ms, err := value.Int64(); err == nil && ms > 0 {
			return time.UnixMilli(ms).UTC(), true
		}
	}
	return time.Time{}, false
}

// addFindings appends one findings read to a run, within the same limits.
func (r *openSearchRun) addFindings(ctx context.Context, c Config, auth Credentials, plan openSearchFindingsPlan, kindField, idField string) error {
	raw, findings, truncated, err := openSearchFindings(ctx, c, auth, plan.LogType, time.UnixMilli(plan.StartTime), time.UnixMilli(plan.EndTime),
		maxOpenSearchFindings, maxResponseBytes-r.export.Len())
	if err != nil {
		return err
	}
	r.export.Write(raw)
	r.hits += len(findings)
	if truncated {
		r.truncated++
		r.warn("Security Analytics 탐지 결과가 조회 한도를 넘어 일부만 수집했습니다. 기간을 좁혀 다시 조회하세요")
	}
	alerts, missing := openSearchFindingAlerts(c, plan, kindField, idField, findings, false)
	if missing > 0 {
		r.warn("원본 문서를 확인할 수 없는 Security Analytics 탐지 결과가 있어 범위를 확인하지 못했습니다 (문서 삭제 또는 보존 기간 경과)")
	}
	for _, alert := range alerts {
		r.add(alert.line)
	}
	return nil
}

// fetchOpenSearchEvidence collects one run's audit and alert events, as Fetch
// does for Splunk: every stream is searched for the run UUID inside the window,
// and each returned event is re-checked before it counts.
func fetchOpenSearchEvidence(ctx context.Context, c Config, auth Credentials, q Query) (*Evidence, error) {
	if !SupportsVerification(c) {
		return nil, fmt.Errorf("%w: 진단 실행 검증에는 감사 로그 스트림과 경보 스트림이 각각 하나 이상 필요합니다", ErrInvalid)
	}
	out := &Evidence{Events: []Event{}, Complete: true, Warnings: []string{}, WindowStart: q.Start.UTC(), WindowEnd: q.End.UTC()}
	warn := func(message string) {
		out.Complete = false
		if !slices.Contains(out.Warnings, message) {
			out.Warnings = append(out.Warnings, message)
		}
	}
	seen := make(map[string][32]byte)
	var lastAudit time.Time
	alerts, findingsStreams := 0, 0
	add := func(stream LogStream, id string, at time.Time, doc map[string]any, line []byte) {
		if len(line) > 128<<10 || bytes.Contains(line, []byte(`\u0000`)) {
			warn("보존 한도를 넘거나 지원하지 않는 문자가 있는 이벤트가 제외됐습니다")
			return
		}
		sum := sha256.Sum256(line)
		identity := stream.Kind + "\x00" + id
		if previous, exists := seen[identity]; exists {
			if previous != sum {
				warn("같은 이벤트 ID에 서로 다른 근거가 반환되어 판정을 보류합니다")
			}
			return
		}
		seen[identity] = sum
		if len(out.Events) >= maxRows {
			warn("전체 로그가 200건을 초과하여 판정을 보류합니다")
			return
		}
		action := "unknown"
		switch strings.ToLower(textField(field(doc, c.ActionField))) {
		case "block", "blocked", "deny", "denied":
			action = "blocked"
		case "allow", "allowed", "pass", "passed":
			action = "allowed"
		}
		if stream.Kind == "audit" && at.After(lastAudit) {
			lastAudit = at
		}
		if stream.Kind == "alert" {
			alerts++
		}
		out.Events = append(out.Events, Event{ID: id, Kind: stream.Kind, Index: stream.Index, Sourcetype: stream.Sourcetype,
			CorrelationID: q.CorrelationID, OccurredAt: at, Action: action, Raw: line})
	}
	inWindow := func(at time.Time) bool { return !at.Before(q.Start) && at.Before(q.End) }
	for _, stream := range c.Streams {
		if stream.Findings != "" {
			findingsStreams++
			continue
		}
		filter := []any{openSearchRange(c.TimestampField, q.Start, q.End), openSearchMatch(c.CorrelationField, q.CorrelationID)}
		if stream.Sourcetype != "" {
			filter = append(filter, map[string]any{"terms": map[string]any{c.SourcetypeField: []string{stream.Sourcetype}}})
		}
		body, err := json.Marshal(map[string]any{
			"size": maxRows + 1, "track_total_hits": maxRows + 1, "timeout": openSearchSearchTimeout,
			"sort":            []any{map[string]any{c.TimestampField: map[string]any{"order": "asc", "unmapped_type": "date"}}},
			"docvalue_fields": []any{map[string]any{"field": c.TimestampField, "format": openSearchTimeFormat}},
			"query":           map[string]any{"bool": map[string]any{"filter": filter}},
		})
		if err != nil {
			return nil, err
		}
		_, resp, err := openSearchSearch(ctx, c, auth, stream.Index, body)
		if err != nil {
			return nil, err
		}
		if resp.Shards.Total == 0 {
			warn("인덱스 패턴 " + stream.Index + "와 일치하는 인덱스가 없습니다. 로그 스트림 설정을 확인하세요")
		}
		if !resp.shardsComplete() {
			warn("OpenSearch 검색이 시간 초과 또는 일부 샤드 실패로 완료되지 않았습니다")
		}
		if len(resp.Hits.Hits) > maxRows || (resp.Hits.Total != nil && resp.Hits.Total.Value > maxRows) {
			warn(stream.Kind + " 검색이 200건을 초과하여 판정을 보류합니다")
		}
		for i, hit := range resp.Hits.Hits {
			if i >= maxRows {
				break
			}
			line, ok := openSearchEventLine(c, hit)
			var row struct {
				Time string `json:"_time"`
				Raw  string `json:"_raw"`
			}
			var doc map[string]any
			if !ok || json.Unmarshal(line, &row) != nil || json.Unmarshal([]byte(row.Raw), &doc) != nil {
				warn("_source가 없거나 형식이 올바르지 않은 OpenSearch 문서가 제외됐습니다")
				continue
			}
			at, err := eventTime(row.Time)
			if textField(field(doc, c.CorrelationField)) != q.CorrelationID || err != nil || !inWindow(at) {
				warn("실행 식별자 또는 조회 시각이 맞지 않는 이벤트가 반환됐습니다")
				continue
			}
			add(stream, hit.Index+":"+hit.ID, at, doc, line)
		}
	}
	for _, stream := range c.Streams {
		if stream.Findings == "" {
			continue
		}
		plans := appendFindingsPlan(nil, stream, q.Start, q.End)
		_, findings, truncated, err := openSearchFindings(ctx, c, auth, stream.Findings, time.UnixMilli(plans[0].StartTime), time.UnixMilli(plans[0].EndTime), maxOpenSearchFindings, maxResponseBytes)
		if err != nil {
			return nil, err
		}
		if truncated {
			warn("Security Analytics 탐지 결과가 조회 한도를 넘어 판정을 보류합니다")
		}
		rows, missing := openSearchFindingAlerts(c, plans[0], "", "", findings, false)
		if missing > 0 {
			warn("원본 문서를 확인할 수 없는 Security Analytics 탐지 결과가 있어 이 실행과의 연결을 확인하지 못했습니다")
		}
		for _, row := range rows {
			// Findings cover all traffic; only this run's documents are evidence.
			if textField(field(row.doc, c.CorrelationField)) != q.CorrelationID {
				continue
			}
			if !inWindow(row.at) {
				warn("실행 식별자 또는 조회 시각이 맞지 않는 이벤트가 반환됐습니다")
				continue
			}
			add(stream, "finding:"+row.index+":"+row.id, row.at, row.doc, row.line)
		}
	}
	out.CollectedAt = time.Now().UTC()
	// A detector reports on its next scheduled run. Until that has surely
	// passed, the absence of an alert is not yet a miss.
	if findingsStreams > 0 && alerts == 0 && !lastAudit.IsZero() && out.CollectedAt.Before(lastAudit.Add(openSearchDetectionLag)) {
		warn("Security Analytics 탐지기가 아직 이 실행의 로그를 평가하지 않았을 수 있습니다 (탐지 주기 약 1분). 1~2분 뒤 다시 수집해 주세요")
	}
	return out, nil
}

// openSearchClosedLoopPlan is the investigation plan narrowed to the audit
// streams and to one run UUID.
func openSearchClosedLoopPlan(c Config, q Query, scope investigation.Scope, mapping investigation.Mapping) (openSearchInvestigation, string, error) {
	var audit []LogStream
	for _, stream := range c.Streams {
		if stream.Kind == "audit" && stream.Findings == "" {
			audit = append(audit, stream)
		}
	}
	if len(audit) == 0 {
		return openSearchInvestigation{}, "", fmt.Errorf("%w: 규칙 평가에는 감사 로그 스트림이 하나 이상 필요합니다", ErrInvalid)
	}
	return openSearchPlanForStreams(c, scope, mapping, audit, nil, q.CorrelationID)
}

// fetchOpenSearchClosedLoopRules reads one run's scoped audit events and
// evaluates both rules on them locally. OpenSearch only supplies the events:
// no rule is compiled into a query, so there is no second verdict to reconcile.
// A failed attempt is returned with the error so it can be persisted as unknown.
func fetchOpenSearchClosedLoopRules(ctx context.Context, c Config, auth Credentials, q Query, scope investigation.Scope, mapping investigation.Mapping, baseline, candidate closedloop.Rule) (*ClosedLoopSearchResult, error) {
	if err := validateClosedLoopScope(c, q, scope, mapping); err != nil {
		return nil, err
	}
	if err := validateClosedLoopRules(mapping, baseline, candidate); err != nil {
		return nil, err
	}
	plan, query, err := openSearchClosedLoopPlan(c, q, scope, mapping)
	if err != nil {
		return nil, err
	}
	out := newClosedLoopResult(q, baseline, candidate, "opensearch_local_rule_evaluation")
	out.Engine, out.Query = OpenSearchClosedLoopRuleEngine, query
	out.Warnings = append(out.Warnings, "shadow_matches_are_not_emitted_alerts", "search_completion_does_not_prove_sensor_coverage")
	out.QueryStartedAt = time.Now().UTC()
	run, err := runOpenSearchPlan(ctx, c, auth, plan, mapping.EventKind, mapping.EventID)
	out.QueryFinishedAt = time.Now().UTC()
	out.CollectedAt = out.QueryFinishedAt
	if run.export.Len() > 0 || err == nil {
		out.Files = append(out.Files, investigation.FileEvidence{Name: "opensearch-shadow-export.jsonl", SHA256: closedloop.Hash(run.export.Bytes()),
			Bytes: run.export.Len(), Rows: run.hits, Content: run.export.String()})
	}
	if err != nil {
		out.ErrorCode = "search_failed"
		if ctx.Err() != nil {
			out.ErrorCode = "request_cancelled"
		}
		out.warn("OpenSearch 검색 요청이 완료되지 않았습니다")
		return out, err
	}
	out.TotalRows, out.Complete, out.Truncated = run.hits, run.complete, run.truncated
	for _, warning := range run.warnings {
		out.warn(warning)
	}
	results := run.results.Bytes()
	out.Files = append(out.Files, investigation.FileEvidence{Name: "opensearch-shadow-events.jsonl", SHA256: closedloop.Hash(results),
		Bytes: len(results), Rows: run.written, Content: string(results)})
	mapping.Timestamp = "_time"
	collection, err := investigation.ParseFiles([]investigation.InputFile{{Name: "opensearch-shadow-events.jsonl", Content: string(results)}}, scope, mapping, run.complete, false, []string{q.CorrelationID})
	if err != nil {
		out.ErrorCode = "invalid_events"
		out.warn("OpenSearch 원본 이벤트의 범위와 필드 매핑을 확인하지 못했습니다")
		return out, err
	}
	if !collection.Complete {
		out.warn("반환된 이벤트 중 범위·필드·한도를 확인할 수 없는 항목이 있습니다")
	}
	out.Truncated += collection.Stats.Truncated
	if collection.Stats.OutsideWindow > 0 {
		out.warn("설정된 시각 범위 밖의 이벤트가 반환됐습니다")
	}
	// The path scope is applied after retrieval here (a URL-encoded path would
	// make a server-side prefix miss events), so other paths of the same run
	// are expected and simply left out. The dataset filter is server-side: a
	// row from another dataset means the search did not do what was planned.
	datasets, unfiltered := map[string]bool{}, false
	for _, search := range plan.Searches {
		unfiltered = unfiltered || !openSearchPlanHasDataset(search.Body)
	}
	for _, stream := range c.Streams {
		if stream.Kind == "audit" && stream.Findings == "" {
			datasets[stream.Sourcetype] = true
		}
	}
	seen := map[string]string{}
	for _, event := range collection.Events {
		if event.VerificationID != q.CorrelationID {
			out.warn("설정된 실행 UUID와 다른 이벤트가 반환됐습니다")
			continue
		}
		fields, fallback, err := closedLoopObjects([]byte(event.Raw))
		if err != nil || (!unfiltered && !datasets[closedLoopScalar(fields["sourcetype"])]) {
			out.warn("감사 로그 출처 또는 원본 이벤트 형식을 확인하지 못했습니다")
			continue
		}
		if closedLoopPayloadTruncated(fields, fallback) {
			out.warn("원본 요청 필드가 수집기에서 잘렸습니다. 전체 요청에 대한 규칙 결과는 확인할 수 없습니다")
		}
		id := closedLoopEventID(fields, fallback, mapping, closedLoopScalar(fields["index"]), []byte(event.Raw))
		hash := closedloop.Hash([]byte(event.Raw))
		if previous, exists := seen[id]; exists {
			if previous != hash {
				out.warn("같은 원본 이벤트 ID에 서로 다른 로그가 반환됐습니다")
			}
			continue
		}
		seen[id] = hash
		out.Events = append(out.Events, ClosedLoopRuleEvent{EventID: id, OccurredAt: event.Timestamp,
			Baseline: matchClosedLoopRule(fields, fallback, baseline), Candidate: matchClosedLoopRule(fields, fallback, candidate), Raw: json.RawMessage(event.Raw)})
	}
	return out, nil
}

// openSearchPlanHasDataset reports whether a planned search filters on the
// dataset field (a stream without a dataset searches its whole index).
func openSearchPlanHasDataset(body map[string]any) bool {
	query, _ := body["query"].(map[string]any)
	boolean, _ := query["bool"].(map[string]any)
	filters, _ := boolean["filter"].([]any)
	for _, filter := range filters {
		if clause, ok := filter.(map[string]any); ok {
			if _, ok := clause["terms"]; ok {
				return true
			}
		}
	}
	return false
}
