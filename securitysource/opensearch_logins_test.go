package securitysource

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoginAnomalies(t *testing.T) {
	target := func(failures, distinct int, marks requestMarks) *loginTarget {
		return &loginTarget{failures: failures, distinct: distinct, sources: overviewTally{"10.0.0.7": failures}, marks: marks}
	}
	in := newAnomalyInput()
	in.checks[AnomalyAccountAttack], in.checks[AnomalyPasswordSpray] = true, true
	in.logins.accounts = map[string]*loginTarget{
		"few-sources@lab.test":  target(300, 4, requestMarks{}),
		"few-failures@lab.test": target(19, 19, requestMarks{}),
		"spread@lab.test":       target(20, 5, requestMarks{artex: 20}),
		"wide@lab.test":         target(40, 20, requestMarks{}),
		"hammered@lab.test":     target(100, 6, requestMarks{unverified: 3}),
	}
	in.logins.sprays = map[string]*loginTarget{
		"10.0.0.7": target(30, 9, requestMarks{}),
		"10.0.0.8": target(10, 10, requestMarks{}), // under any limit on failures
		"10.0.0.9": target(50, 50, requestMarks{}),
	}
	var got []string
	for _, a := range overviewAnomalies(&OverviewLogs{}, in) {
		got = append(got, fmt.Sprintf("%s %s %s %d/%d/%d artex %d/%d", a.Severity, a.Kind, a.Subject, a.Count, a.SourceCount, a.Accounts, a.Artex, a.Unverified))
	}
	want := []string{
		"high account_attack hammered@lab.test 100/6/0 artex 0/3", "high account_attack wide@lab.test 40/20/0 artex 0/0",
		"high password_spray 10.0.0.9 50/0/50 artex 0/0", "medium password_spray 10.0.0.8 10/0/10 artex 0/0",
		"medium account_attack spread@lab.test 20/5/0 artex 20/0", // ARTEX's own, after the rest
	}
	if !slices.Equal(got, want) {
		t.Fatalf("anomalies =\n%q\nwant\n%q", got, want)
	}
}

// loginFixture answers an overview whose logs show one account attacked from
// six addresses and one address failing on twelve accounts; success answers
// the follow-up that looks for a guess that worked.
func loginFixture(t *testing.T, searched *[]string, success func(w http.ResponseWriter, body map[string]any)) (Config, Credentials) {
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_field_caps") {
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "status": "integer", "source_ip": "ip", "user": "keyword"}))
			return
		}
		body := decodeSearchBody(t, r)
		raw, _ := json.Marshal(body)
		spread := func(key string, failures, distinct int, sources ...any) map[string]any {
			return map[string]any{"key": key, "doc_count": failures, "distinct": map[string]any{"value": distinct}, "sources": testBuckets(sources...)}
		}
		switch {
		case jsonAt(body, "aggs", "previous") != nil:
			*searched = append(*searched, "baseline")
			_, _ = w.Write(overviewSearch(0, map[string]any{"previous": map[string]any{"doc_count": 0}}))
		case jsonAt(body, "aggs", "auth") != nil:
			*searched = append(*searched, "logs")
			logins := jsonAt(body, "aggs", "auth", "aggs", "logins").(map[string]any)
			if fmt.Sprint(jsonAt(logins, "filter", "bool", "must_not", "0", "terms", "user")) != "[ -]" ||
				jsonAt(logins, "aggs", "accounts", "terms", "order", "distinct") != "desc" ||
				jsonAt(logins, "aggs", "accounts", "aggs", "distinct", "cardinality", "field") != "source_ip" ||
				jsonAt(logins, "aggs", "sprays", "terms", "field") != "source_ip" ||
				jsonAt(logins, "aggs", "sprays", "aggs", "distinct", "cardinality", "field") != "user" {
				t.Errorf("login aggregation = %s", raw)
			}
			_, _ = w.Write(overviewSearch(60, map[string]any{"auth": map[string]any{"doc_count": 42, "sources": testBuckets("10.0.0.9", 12),
				"logins": map[string]any{
					"accounts": map[string]any{"buckets": []any{spread("admin@lab.test", 30, 6, "10.0.0.7", 9, "10.0.0.8", 8)}},
					"sprays":   map[string]any{"buckets": []any{spread("10.0.0.9", 12, 12)}}}}}))
		default:
			*searched = append(*searched, "success")
			success(w, body)
		}
	})
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "audit"}}
	return c, auth
}

func TestOverviewLoginSuccess(t *testing.T) {
	var searched []string
	okFailed := func(source string, ok, failed int) map[string]any {
		return map[string]any{"key": source, "doc_count": ok + failed, "ok": map[string]any{"doc_count": ok}, "failed": map[string]any{"doc_count": failed}}
	}
	c, auth := loginFixture(t, &searched, func(w http.ResponseWriter, body map[string]any) {
		raw, _ := json.Marshal(body)
		if jsonAt(body, "size") != float64(0) || fmt.Sprint(jsonAt(body, "aggs", "accounts", "filter", "terms", "user")) != "[admin@lab.test]" ||
			!strings.Contains(string(raw), `{"terms":{"source_ip":["10.0.0.9"]}}`) ||
			jsonAt(body, "aggs", "accounts", "aggs", "keys", "aggs", "sources", "terms", "order", "ok") != "desc" {
			t.Errorf("success body = %s", raw)
		}
		_, _ = w.Write(overviewSearch(60, map[string]any{
			"accounts": map[string]any{"doc_count": 33, "keys": map[string]any{"buckets": []any{map[string]any{"key": "admin@lab.test", "doc_count": 33,
				// The owner signs in without failing; a guesser may fail only.
				"sources": map[string]any{"buckets": []any{okFailed("192.0.2.1", 4, 0), okFailed("10.0.0.8", 1, 8), okFailed("10.0.0.7", 0, 9)}}}}}},
			"sources": map[string]any{"doc_count": 2, "keys": map[string]any{"buckets": []any{map[string]any{"key": "10.0.0.9", "doc_count": 2,
				"distinct": map[string]any{"value": 1}, "users": testBuckets("jim@lab.test", 2)}}}},
		}))
	})
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Now: overviewNow})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(searched, []string{"logs", "success", "baseline"}) || len(got.Warnings) != 0 || got.Fields.User != "user" {
		t.Fatalf("searched %v, warnings %v, fields %+v", searched, got.Warnings, got.Fields)
	}
	if len(got.Logs.Anomalies) != 2 {
		t.Fatalf("anomalies = %+v", got.Logs.Anomalies)
	}
	account, spray := got.Logs.Anomalies[0], got.Logs.Anomalies[1]
	if account.Kind != AnomalyAccountAttack || account.Severity != "high" || account.SourceCount != 6 || account.Succeeded != 1 ||
		!slices.Equal(account.SucceededBy, []OverviewTerm{{"10.0.0.8", 1}}) || !slices.Equal(account.Sources, []OverviewTerm{{"10.0.0.7", 9}, {"10.0.0.8", 8}}) {
		t.Fatalf("account = %+v", account)
	}
	if spray.Kind != AnomalyPasswordSpray || spray.Severity != "high" || spray.Accounts != 12 || spray.Succeeded != 1 ||
		!slices.Equal(spray.SucceededBy, []OverviewTerm{{"jim@lab.test", 2}}) {
		t.Fatalf("spray = %+v", spray)
	}
}

// An address that signs in to more accounts than it fails on is an office
// behind one address: it is reported, not raised.
func TestOverviewLoginSuccessShared(t *testing.T) {
	var searched []string
	c, auth := loginFixture(t, &searched, func(w http.ResponseWriter, _ map[string]any) {
		_, _ = w.Write(overviewSearch(60, map[string]any{"sources": map[string]any{"doc_count": 90, "keys": map[string]any{"buckets": []any{
			map[string]any{"key": "10.0.0.9", "doc_count": 90, "distinct": map[string]any{"value": 40}, "users": testBuckets("a@lab.test", 9)}}}}}))
	})
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Now: overviewNow})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range got.Logs.Anomalies {
		if a.Severity != "medium" || a.Kind == AnomalyPasswordSpray && a.Succeeded != 40 || a.Kind == AnomalyAccountAttack && a.Succeeded != 0 {
			t.Fatalf("anomaly = %+v", a)
		}
	}
}

// The attack is still reported when the follow-up fails, with a warning.
func TestOverviewLoginSuccessFailure(t *testing.T) {
	var searched []string
	c, auth := loginFixture(t, &searched, func(w http.ResponseWriter, _ map[string]any) { http.Error(w, "no", http.StatusForbidden) })
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Now: overviewNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Logs.Anomalies) != 2 || got.Logs.Anomalies[0].Severity != "medium" ||
		!slices.ContainsFunc(got.Warnings, func(w string) bool {
			return strings.HasPrefix(w, "로그인 공격이 성공했는지 확인하지 못했습니다")
		}) {
		t.Fatalf("anomalies %+v, warnings %q", got.Logs.Anomalies, got.Warnings)
	}
}

// An index without an account shares the search of one with it, and an
// account field that is a number or an address is not read as one.
func TestPlanOverviewPassesAccount(t *testing.T) {
	account := ""
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		fields := map[string]string{"@timestamp": "date", "status": "integer", "source_ip": "ip"}
		index := strings.Trim(strings.TrimSuffix(r.URL.Path, "/_field_caps"), "/")
		if index == "b" {
			fields["user"] = account
		}
		_, _ = w.Write(overviewCapsOn([]string{index}, fields))
	})
	for kind, want := range map[string]string{"keyword": "user", "long": "", "ip": ""} {
		account = kind
		passes, _, err := planOverviewPasses(t.Context(), c, auth, []*overviewGroup{{index: "a"}, {index: "b"}, {index: "c"}})
		if err != nil || len(passes) != 1 || passes[0].fields.User != want || len(passes[0].groups) != 3 {
			t.Fatalf("%s: %v, %d passes, fields %+v", kind, err, len(passes), passes[0].fields)
		}
	}
	if (&overviewPass{fields: OverviewFields{User: "user"}}).sameFields(OverviewFields{User: "user.name"}) {
		t.Fatal("two different account fields cannot share a search")
	}
}

func TestLoginSuccessBodyDropsBadAddress(t *testing.T) {
	p := &overviewPass{ipSource: true}
	if got := p.sourceValues([]string{"10.0.0.7", "gateway"}); !slices.Equal(got, []string{"10.0.0.7"}) {
		t.Fatalf("an ip field gets addresses only: %v", got)
	}
	body := overviewLoginSuccessBody(Config{TimestampField: "@timestamp"}, &overviewPass{groups: []*overviewGroup{{all: true}},
		fields: OverviewFields{Status: "status", SourceIP: "source_ip", User: "user"}}, overviewNow.Add(-time.Hour), overviewNow, []string{"a@lab.test"}, nil)
	if jsonAt(body, "aggs", "sources") != nil || jsonAt(body, "aggs", "accounts") == nil {
		t.Fatalf("only what was found is asked about: %v", body["aggs"])
	}
}
