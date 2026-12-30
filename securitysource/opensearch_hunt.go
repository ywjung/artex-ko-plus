package securitysource

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/investigation"
)

// What an autonomous hunt needs to know about an OpenSearch connection before
// it reads any record: which records its target name leaves out, and which
// mapped fields the logs really have.

const (
	otherTargetBuckets = 200 // target names counted per index
	otherTargetsListed = 5   // names reported
	loggedFieldsCount  = 500 // fields counted per index
	loggedFieldsListed = 80  // fields reported
)

// loggedFieldName is a field a hunt design can name; hunting.ValidateDesign
// rejects any other.
var loggedFieldName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,99}$`)

// huntIndexGroups groups the log streams a hunt reads by index. Findings are
// left out: they repeat records of the streams they watch.
func huntIndexGroups(c Config, sourcetypes []string) ([]*overviewGroup, error) {
	streams, err := investigationStreams(c, sourcetypes)
	if err != nil {
		return nil, err
	}
	var groups []*overviewGroup
	for _, s := range streams {
		if s.Findings == "" {
			groups = addOverviewGroup(groups, s)
		}
	}
	return groups, nil
}

// OtherTargetNames counts the records of the same logs and period that a search
// scoped to scope.Target leaves out because they name another target. One
// server is often logged under several names, and the scoped search alone looks
// complete. The path scope is not applied. It is nil without an error where the
// backend offers no such count (Splunk).
func OtherTargetNames(ctx context.Context, c Config, auth Credentials, scope investigation.Scope, mapping investigation.Mapping, sourcetypes []string) (*investigation.OtherTargets, error) {
	c, err := Validate(c)
	if err != nil {
		return nil, err
	}
	if !IsOpenSearch(c) {
		return nil, nil
	}
	groups, err := huntIndexGroups(c, sourcetypes)
	if err != nil {
		return nil, err
	}
	out := &investigation.OtherTargets{Names: []investigation.TargetCount{}}
	counts := map[string]int{}
	for _, g := range groups {
		caps, _, err := overviewFieldCaps(ctx, c, auth, g.index, []string{mapping.Target, mapping.Target + ".keyword"})
		if err != nil {
			return nil, err
		}
		name := overviewPick(caps, mapping.Target)
		if name == "" {
			return nil, fmt.Errorf("%w: %s 인덱스에서 대상 필드(%s)를 이름별로 셀 수 없습니다", ErrOpenSearchSearch, g.index, mapping.Target)
		}
		filter := []any{openSearchRange(c.TimestampField, scope.Start, scope.End)}
		if datasets := g.filterDatasets(); len(datasets) > 0 {
			filter = append(filter, map[string]any{"terms": map[string]any{c.SourcetypeField: datasets}})
		}
		body, err := json.Marshal(map[string]any{
			"size": 0, "track_total_hits": false, "timeout": openSearchSearchTimeout,
			"query": map[string]any{"bool": map[string]any{"filter": filter}},
			"aggs": map[string]any{
				"targets": overviewTerms(name, otherTargetBuckets),
				"unnamed": map[string]any{"missing": map[string]any{"field": name}},
			},
		})
		if err != nil {
			return nil, err
		}
		raw, resp, err := openSearchSearch(ctx, c, auth, g.index, body)
		if err != nil {
			return nil, err
		}
		if !resp.shardsComplete() {
			return nil, fmt.Errorf("%w: 대상 이름 집계가 일부만 끝났습니다", ErrOpenSearchSearch)
		}
		var payload struct {
			Aggregations struct {
				Targets *struct {
					Rest    int `json:"sum_other_doc_count"`
					Buckets []struct {
						Key   string `json:"key"`
						Count int    `json:"doc_count"`
					} `json:"buckets"`
				} `json:"targets"`
				Unnamed struct {
					Count int `json:"doc_count"`
				} `json:"unnamed"`
			} `json:"aggregations"`
		}
		if json.Unmarshal(raw, &payload) != nil || payload.Aggregations.Targets == nil {
			return nil, fmt.Errorf("%w: 대상 이름 집계 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		out.Unnamed += payload.Aggregations.Unnamed.Count
		out.Events += payload.Aggregations.Targets.Rest
		out.More = out.More || payload.Aggregations.Targets.Rest > 0
		for _, bucket := range payload.Aggregations.Targets.Buckets {
			if !investigation.MatchTarget(bucket.Key, scope.Target) {
				counts[bucket.Key] += bucket.Count
				out.Events += bucket.Count
			}
		}
	}
	for name, events := range counts {
		out.Names = append(out.Names, investigation.TargetCount{Name: name, Events: events})
	}
	slices.SortFunc(out.Names, func(a, b investigation.TargetCount) int {
		return cmp.Or(b.Events-a.Events, cmp.Compare(a.Name, b.Name))
	})
	if len(out.Names) > otherTargetsListed {
		out.Names, out.More = out.Names[:otherTargetsListed], true
	}
	return out, nil
}

// ResolveMapping replaces an event ID or size field the selected logs do not
// have with the one they do: the mapping form starts from names that fit other
// backends, and a field that is logged under another name must not be reported
// as missing. Fields the logs have, and every other field, stay as given. It
// also returns what it changed, for the run's record. Splunk maps at search
// time and has no field list to compare with.
func ResolveMapping(ctx context.Context, c Config, auth Credentials, mapping investigation.Mapping, sourcetypes []string) (investigation.Mapping, []string, error) {
	c, err := Validate(c)
	if err != nil {
		return mapping, nil, err
	}
	if !IsOpenSearch(c) {
		return mapping, nil, nil
	}
	groups, err := huntIndexGroups(c, sourcetypes)
	if err != nil {
		return mapping, nil, err
	}
	names := append([]string{}, outcomeSizeFields...)
	for _, name := range []string{mapping.EventID, mapping.Bytes} {
		if name != "" {
			names = append(names, name)
		}
	}
	present := map[string]bool{"_id": true} // every document has one
	for _, g := range groups {
		caps, _, err := overviewFieldCaps(ctx, c, auth, g.index, names)
		if err != nil {
			return mapping, nil, err
		}
		for name := range caps {
			present[name] = true
		}
	}
	out, changed := mapping, []string{}
	use := func(label string, field *string, candidates ...string) {
		if *field == "" || present[*field] {
			return
		}
		for _, name := range candidates {
			before := *field
			if *field = name; present[name] && investigation.ValidateMapping(out) == nil {
				changed = append(changed, fmt.Sprintf("%s: %s → %s", label, before, name))
				return
			}
			*field = before
		}
	}
	use("이벤트 ID", &out.EventID, "_id")
	use("응답 크기", &out.Bytes, outcomeSizeFields...)
	return out, changed, nil
}

// LoggedFields counts, for the records this hunt may read, which fields have a
// value. A mapped field is reported under its common name, the one the parsed
// record uses. It is nil without an error where the backend offers no such
// count (Splunk).
func LoggedFields(ctx context.Context, c Config, auth Credentials, scope investigation.Scope, mapping investigation.Mapping, sourcetypes []string) (*investigation.LoggedFields, error) {
	c, err := Validate(c)
	if err != nil {
		return nil, err
	}
	if !IsOpenSearch(c) {
		return nil, nil
	}
	groups, err := huntIndexGroups(c, sourcetypes)
	if err != nil {
		return nil, err
	}
	common := map[string]string{}
	for name, field := range map[string]string{
		"target": mapping.Target, "path": mapping.Path, "source_ip": mapping.SourceIP, "user": mapping.User, "session": mapping.Session,
		"action": mapping.Action, "status": mapping.Status, "bytes": mapping.Bytes, "verification_id": mapping.VerificationID,
		"event_kind": mapping.EventKind, "response_complete": mapping.ResponseComplete,
	} {
		if field != "" {
			common[field] = name
		}
	}
	out := &investigation.LoggedFields{Fields: map[string]int{}}
	for _, g := range groups {
		caps, _, err := overviewFieldCaps(ctx, c, auth, g.index, []string{"*"})
		if err != nil {
			return nil, err
		}
		var names []string
		for name, field := range caps {
			parent, isKeyword := strings.CutSuffix(name, ".keyword")
			_, repeats := caps[parent]
			if !field.object && !(isKeyword && repeats) && name != c.TimestampField && name != "timestamp" && loggedFieldName.MatchString(name) {
				names = append(names, name)
			}
		}
		// Mapped fields first, so a very wide index cannot push them out.
		slices.SortFunc(names, func(a, b string) int {
			_, mappedA := common[a]
			_, mappedB := common[b]
			if mappedA != mappedB {
				if mappedA {
					return -1
				}
				return 1
			}
			return cmp.Compare(a, b)
		})
		names = names[:min(len(names), loggedFieldsCount)]
		aggs := map[string]any{}
		for i, name := range names {
			aggs[strconv.Itoa(i)] = map[string]any{"filter": map[string]any{"exists": map[string]any{"field": name}}}
		}
		body, err := json.Marshal(map[string]any{
			"size": 0, "track_total_hits": true, "timeout": openSearchSearchTimeout,
			"query": openSearchInvestigationBody(c, scope, mapping, g.filterDatasets(), nil, "")["query"],
			"aggs":  aggs,
		})
		if err != nil {
			return nil, err
		}
		raw, resp, err := openSearchSearch(ctx, c, auth, g.index, body)
		if err != nil {
			return nil, err
		}
		var payload struct {
			Hits struct {
				Total struct {
					Value int `json:"value"`
				} `json:"total"`
			} `json:"hits"`
			Aggregations map[string]struct {
				Count int `json:"doc_count"`
			} `json:"aggregations"`
		}
		if !resp.shardsComplete() || json.Unmarshal(raw, &payload) != nil || len(payload.Aggregations) != len(names) {
			return nil, fmt.Errorf("%w: 필드별 기록 수를 끝까지 세지 못했습니다", ErrOpenSearchSearch)
		}
		out.Records += payload.Hits.Total.Value
		for i, name := range names {
			count := payload.Aggregations[strconv.Itoa(i)].Count
			if known, ok := common[name]; ok {
				name = known
			}
			if count > 0 {
				out.Fields[name] += count
			}
		}
	}
	if len(out.Fields) > loggedFieldsListed {
		names := make([]string, 0, len(out.Fields))
		for name := range out.Fields {
			names = append(names, name)
		}
		slices.SortFunc(names, func(a, b string) int { return cmp.Or(out.Fields[b]-out.Fields[a], cmp.Compare(a, b)) })
		for _, name := range names[loggedFieldsListed:] {
			delete(out.Fields, name)
		}
	}
	if out.Records > 0 { // every record has a time and an ID
		out.Fields["timestamp"], out.Fields["event_id"] = out.Records, out.Records
	}
	return out, nil
}
