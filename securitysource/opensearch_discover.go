package securitysource

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Links from a trace to OpenSearch Dashboards Discover (2.10 and later, the
// data-explorer app), so the same requests can be read in full there. The
// link carries the window and the exact values as DQL; whether the requests
// came from ARTEX depends on its run records and is not carried.

// TraceDiscover opens one audit index's part of a trace in Discover.
type TraceDiscover struct {
	Index string `json:"index"`
	URL   string `json:"url"`
}

// DashboardsPattern is the index pattern ID Discover opens for an index: the
// index name without a trailing wildcard and separator, as the practice lab's
// setup script creates them (practice-juice-shop-* → practice-juice-shop).
func DashboardsPattern(index string) string {
	return strings.TrimRight(strings.TrimRight(index, "*"), "-_.")
}

// discoverQuery is the trace's filter as DQL, without the origin.
func discoverQuery(c Config, f OverviewFields, numericStatus bool, datasets []string, filter TraceFilter) string {
	var parts []string
	if len(datasets) > 0 {
		parts = append(parts, dqlAny(c.SourcetypeField, datasets))
	}
	for _, p := range []struct{ field, value string }{{f.SourceIP, filter.SourceIP}, {f.UserAgent, filter.UserAgent}, {f.User, filter.User}, {f.Path, filter.Path}} {
		if p.value != "" && p.field != "" {
			parts = append(parts, dqlField(p.field)+":"+dqlQuote(p.value))
		}
	}
	switch filter.Status {
	case TraceStatusAuth:
		if f.Status != "" {
			parts = append(parts, dqlAny(f.Status, []string{"401", "403"}))
		}
	case TraceStatusClient, TraceStatusServer:
		if f.Status != "" && numericStatus {
			from := 400
			if filter.Status == TraceStatusServer {
				from = 500
			}
			field := dqlField(f.Status)
			parts = append(parts, fmt.Sprintf("%s >= %d and %s < %d", field, from, field, from+100))
		}
	}
	return strings.Join(parts, " and ")
}

func dqlAny(field string, values []string) string {
	if len(values) == 1 {
		return dqlField(field) + ":" + dqlQuote(values[0])
	}
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = dqlField(field) + ":" + dqlQuote(v)
	}
	return "(" + strings.Join(parts, " or ") + ")"
}

// dqlQuote is a DQL quoted string: only \ and " are escaped in one.
func dqlQuote(value string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

// dqlField escapes the characters DQL reads as syntax in a field name.
func dqlField(name string) string {
	var b strings.Builder
	for _, r := range name {
		if strings.ContainsRune(`\():<>"*{} `, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// risonString quotes a string in rison, the URL state encoding of Dashboards.
func risonString(value string) string {
	return "'" + strings.NewReplacer("!", "!!", "'", "!'").Replace(value) + "'"
}

// hashEscape percent-encodes rison for the URL fragment, keeping the
// characters rison itself uses.
func hashEscape(value string) string {
	const keep = "-._~!'()*,:"
	var b strings.Builder
	for _, c := range []byte(value) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(keep, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// discoverURL opens pattern in Discover over [start, end) with query, the
// trace's fields as columns and the newest request first.
func discoverURL(c Config, pattern string, f OverviewFields, start, end time.Time, query string) string {
	var columns []string
	for _, name := range []string{f.Method, f.Path, f.Status, f.SourceIP, f.UserAgent, f.User, f.Action} {
		if name = strings.TrimSuffix(name, ".keyword"); name != "" && !slices.Contains(columns, name) {
			columns = append(columns, risonString(name))
		}
	}
	if len(columns) == 0 {
		columns = []string{"_source"}
	}
	const stamp = "2006-01-02T15:04:05.000Z"
	a := "(discover:(columns:!(" + strings.Join(columns, ",") + "),sort:!(!(" + risonString(c.TimestampField) + ",desc)))," +
		"metadata:(indexPattern:" + risonString(pattern) + ",view:discover))"
	g := "(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:" + risonString(start.UTC().Format(stamp)) +
		",to:" + risonString(end.UTC().Format(stamp)) + "))"
	q := "(filters:!(),query:(language:kuery,query:" + risonString(query) + "))"
	return c.DashboardsURL + "/app/data-explorer/discover#?_a=" + hashEscape(a) + "&_g=" + hashEscape(g) + "&_q=" + hashEscape(q)
}
