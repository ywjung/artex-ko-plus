package securitysource

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/investigation"
)

// What an autonomous hunt needs to know about an OpenSearch connection before
// it reads any record: which records its target name leaves out, and which
// mapped fields the logs really have.

const (
	otherTargetBuckets = 200 // target names counted per index
	otherTargetsListed = 5   // names reported
)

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

// otherTargetNames is a count by target name of one half of an index.
type otherTargetNames struct {
	Count   int `json:"doc_count"`
	Targets *struct {
		Buckets []struct {
			Key   string `json:"key"`
			Count int    `json:"doc_count"`
		} `json:"buckets"`
	} `json:"targets"`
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
	// The scoped search itself decides which records it returns. Of those, only
	// the names the parser drops are left out; of the others, all are.
	returned := openSearchTargetClause(mapping.Target, scope.Target)
	named := map[string]any{"exists": map[string]any{"field": mapping.Target}}
	type counted struct {
		indexes  []string
		datasets []string
	}
	var before []counted
	for _, g := range groups {
		caps, indexes, err := overviewFieldCaps(ctx, c, auth, g.index, []string{mapping.Target, mapping.Target + ".keyword"})
		if err != nil {
			return nil, err
		}
		name := overviewPick(caps, mapping.Target)
		if name == "" {
			out.Unchecked = append(out.Unchecked, g.index)
			continue
		}
		filter := []any{openSearchRange(c.TimestampField, scope.Start, scope.End)}
		if datasets := g.filterDatasets(); len(datasets) > 0 {
			filter = append(filter, map[string]any{"terms": map[string]any{c.SourcetypeField: datasets}})
		}
		query := map[string]any{"filter": filter}
		// Overlapping patterns hold the same records.
		var again []any
		for _, earlier := range before {
			shared := slices.DeleteFunc(slices.Clone(indexes), func(index string) bool { return !slices.Contains(earlier.indexes, index) })
			if len(shared) == 0 {
				continue
			}
			same := map[string]any{"terms": map[string]any{"_index": shared}}
			if len(earlier.datasets) > 0 {
				same = map[string]any{"bool": map[string]any{"filter": []any{same, map[string]any{"terms": map[string]any{c.SourcetypeField: earlier.datasets}}}}}
			}
			again = append(again, same)
		}
		if len(again) > 0 {
			query["must_not"] = again
		}
		before = append(before, counted{indexes, g.filterDatasets()})
		body, err := json.Marshal(map[string]any{
			"size": 0, "track_total_hits": false, "timeout": openSearchSearchTimeout,
			"query": map[string]any{"bool": query},
			"aggs": map[string]any{
				"scoped": map[string]any{
					"filters": map[string]any{"filters": map[string]any{
						"returned": returned,
						"left":     map[string]any{"bool": map[string]any{"filter": []any{named}, "must_not": []any{returned}}},
					}},
					"aggs": map[string]any{"targets": overviewTerms(name, otherTargetBuckets)},
				},
				"unnamed": map[string]any{"filter": map[string]any{"bool": map[string]any{"must_not": []any{named}}}},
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
				Scoped struct {
					Buckets struct {
						Returned otherTargetNames `json:"returned"`
						Left     otherTargetNames `json:"left"`
					} `json:"buckets"`
				} `json:"scoped"`
				Unnamed struct {
					Count int `json:"doc_count"`
				} `json:"unnamed"`
			} `json:"aggregations"`
		}
		halves := &payload.Aggregations.Scoped.Buckets
		if json.Unmarshal(raw, &payload) != nil || halves.Returned.Targets == nil || halves.Left.Targets == nil {
			return nil, fmt.Errorf("%w: 대상 이름 집계 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		out.Unnamed += payload.Aggregations.Unnamed.Count
		unlisted := halves.Left.Count
		for _, bucket := range halves.Left.Targets.Buckets {
			unlisted -= bucket.Count
			if strings.TrimSpace(bucket.Key) == "" {
				out.Unnamed += bucket.Count
				continue
			}
			counts[investigation.TargetName(bucket.Key)] += bucket.Count
			out.Events += bucket.Count
		}
		if unlisted > 0 {
			out.Events += unlisted
			out.More = true
		}
		for _, bucket := range halves.Returned.Targets.Buckets {
			if !investigation.MatchTarget(bucket.Key, scope.Target) {
				counts[investigation.TargetName(bucket.Key)] += bucket.Count
				out.Events += bucket.Count
			}
		}
	}
	if len(before) == 0 {
		return nil, fmt.Errorf("%w: 대상 필드(%s)를 이름별로 셀 수 있는 인덱스가 없습니다", ErrOpenSearchSearch, mapping.Target)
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
	text := map[string]bool{}               // holds something other than a number in some log
	for _, g := range groups {
		caps, _, err := overviewFieldCaps(ctx, c, auth, g.index, names)
		if err != nil {
			return mapping, nil, err
		}
		for name, field := range caps {
			present[name] = true
			text[name] = text[name] || !field.numeric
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
	// A record whose size is not a number is dropped whole.
	use("응답 크기", &out.Bytes, slices.DeleteFunc(slices.Clone(outcomeSizeFields), func(name string) bool { return text[name] })...)
	return out, changed, nil
}
