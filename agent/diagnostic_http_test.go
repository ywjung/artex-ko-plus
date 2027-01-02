package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/targetgate"
)

func TestDiagnosticHTTPToolDoesNotFollowRedirectOrChangeState(t *testing.T) {
	var escaped atomic.Int64
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		escaped.Add(1)
		_, _ = w.Write([]byte("outside"))
	}))
	defer outside.Close()
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/allowed/redirect" {
			http.Redirect(w, r, outside.URL+"/", http.StatusFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			t.Errorf("unexpected method %s", r.Method)
		}
		if got := r.Header.Get("X-ARTEX-Verification-ID"); got != testMarkID {
			t.Errorf("검증 ID %q", got)
		}
		_, _ = w.Write([]byte("lab evidence"))
	}))
	defer inside.Close()
	g := guard.New()
	if err := g.SetDiagnosticScope([]string{inside.URL + "/allowed"}); err != nil {
		t.Fatal(err)
	}
	tool := diagnosticHTTPTool(g, testMarkID)
	for _, tc := range []struct {
		input string
		want  string
	}{
		{fmt.Sprintf(`{"url":%q,"method":"GET"}`, inside.URL+"/allowed/x"), "lab evidence"},
		{fmt.Sprintf(`{"url":%q,"method":"GET"}`, inside.URL+"/allowed/redirect"), "302"},
		{fmt.Sprintf(`{"url":%q,"method":"POST"}`, inside.URL+"/allowed/x"), "only GET and HEAD"},
		{fmt.Sprintf(`{"url":%q,"method":"GET"}`, outside.URL+"/"), "outside saved diagnostic scope"},
	} {
		result, err := tool.Call(context.Background(), []byte(tc.input), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result.Flatten(), tc.want) {
			t.Errorf("result for %s missing %q: %#v", tc.input, tc.want, result)
		}
	}
	if escaped.Load() != 0 {
		t.Fatal("HTTP redirect reached the outside target")
	}
}

type closedAddresses struct{}

func (closedAddresses) ListAssetInterceptRules() (rules []db.AssetInterceptRule, err error) {
	for _, address := range []string{"127.0.0.1", "::1"} {
		rules = append(rules, db.AssetInterceptRule{Enabled: true, Kind: "exact_ip", Pattern: address})
	}
	return rules, nil
}

func (closedAddresses) TaskInterceptRulesSplit(int64) (block, allow []db.AssetInterceptRule, err error) {
	return nil, nil, nil
}

// A name of the scope may lead to an address that a rule keeps closed.
func TestDiagnosticHTTPToolJudgesTheAddress(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	rules := intercept.New(nil)
	rules.SetTargets(targetgate.New(closedAddresses{}, func() bool { return true })) // names are not looked up before
	g := guard.NewWithInterceptor(rules)
	url := strings.Replace(target.URL, "127.0.0.1", "localhost", 1) + "/"
	if err := g.SetDiagnosticScope([]string{url}); err != nil {
		t.Fatal(err)
	}
	result, err := diagnosticHTTPTool(g, testMarkID).Call(t.Context(), fmt.Appendf(nil, `{"url":%q,"method":"GET"}`, url), nil)
	if err != nil || hits.Load() != 0 || !strings.Contains(result.Flatten(), "자산 차단 규칙") {
		t.Errorf("%d requests, %s (%v)", hits.Load(), result.Flatten(), err)
	}
}
