package securitysource

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/investigation"
)

func TestInvestigationAgentFiltersRemainLiteralAndScoped(t *testing.T) {
	c, _ := sourceFixture(t, func(http.ResponseWriter, *http.Request) { t.Error("query preview used network") })
	query, err := BuildInvestigationFilteredSearch(c, historicalScope(), investigation.DefaultMapping(), []string{"auth"}, InvestigationFilters{User: `a" | delete | "b`, PathContains: `a.*[x]`})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(query, `sourcetype="auth"`) || !strings.Contains(query, `tostring('user') = "a\" | delete | \"b"`) || !strings.Contains(query, splunkAgentPath+investigationLiteral(investigation.PathPattern(`a.*[x]`))+")") || !strings.HasSuffix(query, " | head 10001") {
		t.Fatal("unsafe generated literal or missing bounds", query)
	}
	if !strings.Contains(query, `"user"=mvdedup('user')`) || !strings.Contains(query, `"path"=mvdedup('path')`) || strings.Contains(query, " | fields ") {
		t.Fatal("follow-up filters lost native fields or duplicate extraction protection", query)
	}
	bad := investigation.DefaultMapping()
	bad.User = ""
	if _, err = BuildInvestigationFilteredSearch(c, historicalScope(), bad, nil, InvestigationFilters{User: "alice"}); err == nil {
		t.Fatal("unmapped pivot accepted")
	}
	if _, err = BuildInvestigationFilteredSearch(c, historicalScope(), investigation.DefaultMapping(), nil, InvestigationFilters{User: "alice\n"}); err == nil {
		t.Fatal("control character accepted")
	}
}

func TestInvestigationAgentFiltersPreserveRawButExcludeUnrelatedRows(t *testing.T) {
	scope := historicalScope()
	c, auth := sourceFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if !strings.Contains(r.Form.Get("search"), `where tostring('user') = "alice"`) {
			t.Error("missing pivot")
		}
		at := scope.Start.Add(time.Hour).Format(time.RFC3339Nano)
		fmt.Fprintf(w, "{\"result\":{\"_time\":%q,\"id\":\"alice-1\",\"target\":\"juice-shop:3000\",\"path\":\"/ftp/a\",\"user\":\"alice\"}}\n", at)
		fmt.Fprintf(w, "{\"lastrow\":true,\"result\":{\"_time\":%q,\"id\":\"bob-1\",\"target\":\"juice-shop:3000\",\"path\":\"/ftp/b\",\"user\":\"bob\"}}\n", at)
	})
	result, err := FetchInvestigationFiltered(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil, InvestigationFilters{User: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Events) != 1 || result.Events[0].ID != "alice-1" || result.Stats.Selected != 1 {
		t.Fatal("wrong identity selected", result.Events)
	}
	if len(result.Files) != 2 || !strings.Contains(result.Files[1].Content, "bob-1") {
		t.Fatal("original export changed by analysis filter")
	}
}

// splunkAgentPath is what Splunk compares with a path condition: the path of a
// record or, when it has none, all of it.
const splunkAgentPath = ` | where match(if(isnull('path') OR 'path'="", _raw, tostring('path')), `

// A path condition must not lose the request that hides what it asks for. The
// log platform here applies the condition itself, as Splunk does.
func TestInvestigationAgentPathFilterFindsEncodedRequests(t *testing.T) {
	scope := historicalScope()
	scope.PathPrefix = "" // a record without a path lies in no path scope
	records := []map[string]string{
		{"id": "encoded", "path": "/ftp/..%252f..%252fetc/passwd"},
		{"id": "other field", "_raw": `{"request_uri":"/ftp/../etc/passwd"}`},
		{"id": "empty path", "path": "", "_raw": "GET /ftp/../etc/passwd"},
		{"id": "other letters", "path": "/board?word=%C7%D1%B1%DB"}, // EUC-KR
		{"id": "plain", "path": "/ftp/legal.md", "_raw": "GET /ftp/legal.md, sent from /ftp/../etc/passwd"},
	}
	c, auth := sourceFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		_, literal, found := strings.Cut(r.Form.Get("search"), splunkAgentPath+`"`)
		literal, _, _ = strings.Cut(literal, `") | head `)
		pattern, err := regexp.Compile(strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(literal))
		if !found || err != nil {
			t.Errorf("no path condition (%v): %s", err, r.Form.Get("search"))
			return
		}
		for _, record := range records {
			if text := cmp.Or(record["path"], record["_raw"]); pattern.MatchString(text) {
				row := maps.Clone(record)
				row["_time"], row["target"] = scope.Start.Add(time.Hour).Format(time.RFC3339Nano), "juice-shop:3000"
				_ = json.NewEncoder(w).Encode(map[string]any{"result": row})
			}
		}
		fmt.Fprintln(w, `{"lastrow":true}`)
	})
	for text, want := range map[string]string{"../etc/passwd": "[encoded other field empty path]", "한글": "[other letters]"} {
		result, err := FetchInvestigationFiltered(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil, InvestigationFilters{PathContains: text})
		if err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, event := range result.Events {
			ids = append(ids, event.ID)
		}
		if fmt.Sprint(ids) != want {
			t.Errorf("%s: %v, want %s", text, ids, want)
		}
	}
}
