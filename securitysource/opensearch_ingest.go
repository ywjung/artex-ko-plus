package securitysource

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Ingestion health. A stream that stops receiving data leaves a blind spot
// that nothing else on the screen shows: every panel just counts less. Each
// stream that searches an index is judged by its own rhythm, the 24 hours up
// to its latest document, so a source that sends around the clock is called
// stopped soon after it falls silent, while a bursty one (a practice lab, a
// business-hours system) is listed but never called stopped. Findings streams
// are left out: detections come and go with attacks.
const (
	ingestLookback = 30 * 24 * time.Hour // how far back a stream's latest document is looked for
	ingestHours    = 24                  // hours up to the latest document that show its rhythm
	ingestRegular  = 18                  // of them with data, for the stream to be watched
	ingestMinQuiet = time.Hour           // the shortest silence that counts as a stop
	ingestHigh     = 6 * time.Hour       // from which a stop is high
)

// Ingestion statuses.
const (
	IngestReceiving = "receiving" // data within its usual pauses
	IngestStopped   = "stopped"   // a watched stream quiet for longer than it pauses
	IngestSporadic  = "sporadic"  // quiet, but too irregular to call stopped
	IngestEmpty     = "empty"     // nothing within the lookback
	IngestError     = "error"     // the search failed
)

// OverviewIngest is one stream's ingestion health.
type OverviewIngest struct {
	Stream   string     `json:"stream"` // index · dataset, as streamLabel writes it
	Label    string     `json:"label,omitempty"`
	Kind     string     `json:"kind"`
	Status   string     `json:"status"`
	Severity string     `json:"severity,omitempty"` // high or medium, when stopped
	Last     *time.Time `json:"last,omitempty"`
	// ActiveHours of the 24 up to Last had data; Count is their documents.
	ActiveHours int `json:"active_hours"`
	Count       int `json:"count"`
	// Watched marks a regular stream. It is called stopped once it has been
	// quiet for QuietMinutes: its longest pause in those hours plus an hour.
	Watched      bool   `json:"watched"`
	QuietMinutes int    `json:"quiet_minutes,omitempty"`
	Error        string `json:"error,omitempty"`
}

// Name is how the stream is named to people: its label, else index · dataset.
func (s OverviewIngest) Name() string {
	if s.Label != "" {
		return s.Label
	}
	return s.Stream
}

// overviewIngest checks each stream that searches an index, in saved order.
// A failed search marks only its stream.
func overviewIngest(ctx context.Context, c Config, auth Credentials, streams []LogStream, now time.Time) []OverviewIngest {
	out := []OverviewIngest{}
	for _, s := range streams {
		if s.Findings != "" {
			continue
		}
		item := OverviewIngest{Stream: streamLabel(s), Label: s.Label, Kind: s.Kind}
		if err := ingestStream(ctx, c, auth, s, now, &item); err != nil {
			item = OverviewIngest{Stream: item.Stream, Label: item.Label, Kind: item.Kind, Status: IngestError, Error: err.Error()}
		}
		out = append(out, item)
	}
	return out
}

func ingestQuery(c Config, s LogStream, start, end time.Time) map[string]any {
	filter := []any{openSearchRange(c.TimestampField, start, end)}
	if s.Sourcetype != "" {
		filter = append(filter, map[string]any{"term": map[string]any{c.SourcetypeField: s.Sourcetype}})
	}
	return map[string]any{"bool": map[string]any{"filter": filter}}
}

// ingestStream finds the stream's latest document, then counts its documents
// in each of the 24 hours up to it. Sorting one hit is cheap even over a
// month, as the cluster skips documents that cannot come first.
func ingestStream(ctx context.Context, c Config, auth Credentials, s LogStream, now time.Time, item *OverviewIngest) error {
	body, err := json.Marshal(map[string]any{
		"size": 1, "_source": false, "track_total_hits": false, "timeout": openSearchSearchTimeout,
		"query": ingestQuery(c, s, now.Add(-ingestLookback), now),
		// numeric_type keeps a date_nanos field's value in milliseconds.
		"sort": []any{map[string]any{c.TimestampField: map[string]any{"order": "desc", "unmapped_type": "date",
			"numeric_type": "date"}}},
	})
	if err != nil {
		return err
	}
	raw, _, err := openSearchSearch(ctx, c, auth, s.Index, body)
	if err != nil {
		return err
	}
	var latest struct {
		Hits struct {
			Hits []struct {
				Sort []float64 `json:"sort"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if json.Unmarshal(raw, &latest) != nil {
		return fmt.Errorf("%w: 마지막 문서 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
	}
	if len(latest.Hits.Hits) == 0 {
		item.Status = IngestEmpty
		return nil
	}
	if len(latest.Hits.Hits[0].Sort) == 0 {
		return fmt.Errorf("%w: 마지막 문서의 시각이 없습니다", ErrOpenSearchSearch)
	}
	last := time.UnixMilli(int64(latest.Hits.Hits[0].Sort[0])).UTC()
	item.Last = &last

	end := last.Add(time.Millisecond) // the latest document is in the last hour
	start := end.Add(-ingestHours * time.Hour)
	ranges := make([]any, ingestHours)
	for i := range ranges {
		from := start.Add(time.Duration(i) * time.Hour)
		ranges[i] = map[string]any{"from": from.UnixMilli(), "to": from.Add(time.Hour).UnixMilli()}
	}
	body, err = json.Marshal(map[string]any{
		"size": 0, "track_total_hits": false, "timeout": openSearchSearchTimeout,
		"query": ingestQuery(c, s, start, end),
		"aggs": map[string]any{"hours": map[string]any{"date_range": map[string]any{
			"field": c.TimestampField, "format": "epoch_millis", "ranges": ranges}}},
	})
	if err != nil {
		return err
	}
	raw, _, err = openSearchSearch(ctx, c, auth, s.Index, body)
	if err != nil {
		return err
	}
	var rhythm struct {
		Aggregations struct {
			Hours *struct {
				Buckets []struct {
					From     float64 `json:"from"`
					DocCount int     `json:"doc_count"`
				} `json:"buckets"`
			} `json:"hours"`
		} `json:"aggregations"`
	}
	if json.Unmarshal(raw, &rhythm) != nil || rhythm.Aggregations.Hours == nil {
		return fmt.Errorf("%w: 시간대별 수신 집계 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
	}
	hours := make([]int, ingestHours)
	for _, b := range rhythm.Aggregations.Hours.Buckets {
		i := int((int64(b.From) - start.UnixMilli()) / int64(time.Hour/time.Millisecond))
		if i >= 0 && i < ingestHours {
			hours[i] += b.DocCount
		}
	}
	judgeIngest(item, hours, now)
	return nil
}

// judgeIngest sets the status from the hourly counts up to the latest
// document, oldest first.
func judgeIngest(item *OverviewIngest, hours []int, now time.Time) {
	longest, run := 0, 0
	for _, n := range hours {
		if n > 0 {
			item.ActiveHours++
			item.Count += n
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	item.Watched = item.ActiveHours >= ingestRegular
	allowed := ingestMinQuiet
	if item.Watched {
		allowed = max(ingestMinQuiet, time.Duration(longest+1)*time.Hour)
		item.QuietMinutes = int(allowed / time.Minute)
	}
	quiet := now.Sub(*item.Last)
	switch {
	case quiet < allowed:
		item.Status = IngestReceiving
	case item.Watched:
		item.Status, item.Severity = IngestStopped, "medium"
		if quiet >= ingestHigh {
			item.Severity = "high"
		}
	default:
		item.Status = IngestSporadic
	}
}
