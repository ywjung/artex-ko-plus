package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

func TestPracticeBlockValues(t *testing.T) {
	for raw, want := range map[string]string{"10.0.0.7": "10.0.0.7", " ::ffff:10.0.0.7 ": "10.0.0.7", "2001:DB8::1": "2001:db8::1"} {
		if got, msg := practiceBlockAddress(raw); got != want || msg != "" {
			t.Errorf("practiceBlockAddress(%q) = %q %q", raw, got, msg)
		}
	}
	for _, raw := range []string{"", "10.0.0.0/8", "10.0.0.7:80", "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "fe80::1%eth0", "host"} {
		if got, msg := practiceBlockAddress(raw); msg == "" {
			t.Errorf("practiceBlockAddress(%q) = %q, accepted", raw, got)
		}
	}
	if reason, msg := practiceBlockValues(24, "  스캐너  "); reason != "스캐너" || msg != "" {
		t.Fatalf("valid values: %q %q", reason, msg)
	}
	for name, in := range map[string]struct {
		hours  int
		reason string
	}{"odd hours": {3, ""}, "no hours": {0, ""}, "long reason": {24, strings.Repeat("가", practiceBlockReasonMax+1)},
		"line break": {24, "a\nb"}, "invalid utf-8": {24, "\xff"}} {
		if _, msg := practiceBlockValues(in.hours, in.reason); msg == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

// practiceProxyFixture stands in for the audit proxy: it enforces whatever
// the file lists, from since, once enforce is set.
func practiceProxyFixture(t *testing.T, file string, since time.Time, enforce *atomic.Bool) *httptest.Server {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/__artex_health" {
			http.NotFound(w, r)
			return
		}
		blocks := []map[string]any{}
		if raw, err := os.ReadFile(file); err == nil && enforce.Load() {
			var list struct {
				Blocks []struct {
					ID int64 `json:"id"`
				} `json:"blocks"`
			}
			if err := json.Unmarshal(raw, &list); err != nil {
				t.Errorf("block list: %v", err)
			}
			for _, b := range list.Blocks {
				blocks = append(blocks, map[string]any{"id": b.ID, "since": since})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"healthy": true, "gateway": "172.18.0.1",
			"blocklist": map[string]any{"loaded_at": since, "blocks": blocks}})
	}))
	t.Cleanup(proxy.Close)
	return proxy
}

type practiceBlockReply struct {
	Block struct {
		db.PracticeBlock
		Applied bool `json:"applied"`
	} `json:"block"`
	Proxy struct {
		Reachable bool   `json:"reachable"`
		Error     string `json:"error"`
		Gateway   string `json:"gateway"`
	} `json:"proxy"`
}

func readBlocklist(t *testing.T, file string) map[string]int64 {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Blocks []struct {
			ID    int64     `json:"id"`
			IP    string    `json:"ip"`
			Until time.Time `json:"until"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, b := range list.Blocks {
		if b.Until.IsZero() {
			t.Fatalf("block without end: %s", raw)
		}
		out[b.IP] = b.ID
	}
	return out
}

// TestPracticeBlocks approves, lists, checks and lifts blocks through the
// API, against a stand-in proxy and a stubbed log trace.
func TestPracticeBlocks(t *testing.T) {
	f := newNotifyFixture(t)
	file := filepath.Join(t.TempDir(), "practice-blocklist", "blocklist.json")
	t.Setenv(practiceBlocklistEnv, file)
	since := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)
	var enforce atomic.Bool
	enforce.Store(true)
	t.Setenv(practiceProxyEnv, practiceProxyFixture(t, file, since, &enforce).URL+"/")
	t.Cleanup(func() {
		_, _ = f.pg.ExecContext(context.Background(), `DELETE FROM practice_blocks WHERE ip IN ('203.0.113.7', '203.0.113.8', '203.0.113.9')`)
	})

	r := f.request("POST", "/api/purple/practice-blocks", `{"ip":"::ffff:203.0.113.7","hours":24,"reason":"스캐너"}`)
	if r.Code != 201 {
		t.Fatalf("block: %d %s", r.Code, r.Body)
	}
	var got practiceBlockReply
	if err := json.Unmarshal(r.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	b := got.Block
	if b.IP != "203.0.113.7" || b.Reason != "스캐너" || b.ApprovedFrom != "local" || !b.Applied || b.AppliedAt == nil ||
		!b.AppliedAt.Equal(since) || b.Until.Before(time.Now().Add(23*time.Hour)) || !got.Proxy.Reachable || got.Proxy.Gateway != "172.18.0.1" {
		t.Fatalf("block = %s", r.Body)
	}
	// The proxy's list holds it, readable by the proxy's own user.
	if ids := readBlocklist(t, file); ids["203.0.113.7"] != b.ID {
		t.Fatalf("block list = %v", ids)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("block list mode: %v %v", info, err)
	}
	// The approval is in the access log, with what was approved.
	events, err := f.pg.ListAccessEvents(t.Context(), 0, 20, "practice.")
	if err != nil || !slices.ContainsFunc(events, func(e db.AccessEvent) bool {
		return e.Action == "practice.block" && strings.HasPrefix(e.Detail, "203.0.113.7 ") && strings.HasSuffix(e.Detail, "스캐너")
	}) {
		t.Fatalf("access events = %+v, %v", events, err)
	}

	for body, code := range map[string]int{
		`{"ip":"203.0.113.0/24","hours":24}`:         400,
		`{"ip":"127.0.0.1","hours":24}`:              400,
		`{"ip":"203.0.113.8","hours":3}`:             400,
		`{"ip":"203.0.113.8","hours":24,"reason":1}`: 400,
		`{"ip":"203.0.113.8","hours":24`:             400,
	} {
		if r := f.request("POST", "/api/purple/practice-blocks", body); r.Code != code {
			t.Errorf("POST %s: %d %s", body, r.Code, r.Body)
		}
	}

	// A proxy that has not taken the block up yet: kept, and said so.
	enforce.Store(false)
	practiceBlockApplyWait, practiceBlockApplyEvery = 300*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { practiceBlockApplyWait, practiceBlockApplyEvery = 5*time.Second, 250*time.Millisecond })
	r = f.request("POST", "/api/purple/practice-blocks", `{"ip":"203.0.113.8","hours":1}`)
	got = practiceBlockReply{}
	if err := json.Unmarshal(r.Body.Bytes(), &got); r.Code != 201 || err != nil || got.Block.Applied || got.Block.AppliedAt != nil {
		t.Fatalf("block not taken up: %d %s", r.Code, r.Body)
	}
	pending := got.Block.ID
	enforce.Store(true)

	// The list says what holds, and what the logs show since it held.
	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "차단 확인 연결", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "audit"}}}, true, mustSeal(t, f.s))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	var asked []securitysource.TraceRequest
	practiceBlockTrace = func(_ context.Context, _ securitysource.Config, auth securitysource.Credentials, req securitysource.TraceRequest) (*securitysource.Trace, error) {
		if auth.Username != "reader" {
			t.Errorf("trace auth = %+v", auth)
		}
		asked = append(asked, req)
		last := time.Now().Add(-time.Minute)
		return &securitysource.Trace{Total: 5, Last: &last, Actions: []securitysource.OverviewTerm{{Key: "blocked", Count: 4}, {Key: "allowed", Count: 1}}}, nil
	}
	t.Cleanup(func() { practiceBlockTrace = securitysource.OpenSearchTrace })
	r = f.request("GET", fmt.Sprintf("/api/purple/practice-blocks?source=%d", source.ID), "")
	var list struct {
		Enabled bool `json:"enabled"`
		Proxy   struct {
			Reachable bool `json:"reachable"`
		} `json:"proxy"`
		Blocks []struct {
			db.PracticeBlock
			Applied     bool                 `json:"applied"`
			Effect      *practiceBlockEffect `json:"effect"`
			EffectError string               `json:"effect_error"`
		} `json:"blocks"`
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &list) != nil || !list.Enabled || !list.Proxy.Reachable {
		t.Fatalf("list: %d %s", r.Code, r.Body)
	}
	mine := map[string]int{}
	for i, b := range list.Blocks {
		mine[b.IP] = i
	}
	first, second := list.Blocks[mine["203.0.113.7"]], list.Blocks[mine["203.0.113.8"]]
	if first.Effect == nil || *first.Effect != (practiceBlockEffect{Total: 5, Blocked: 4, Passed: 1, Last: first.Effect.Last}) {
		t.Fatalf("effect = %+v %q", first.Effect, first.EffectError)
	}
	// The one taken up only now is marked applied from the proxy's time.
	if second.ID != pending || !second.Applied || second.AppliedAt == nil || !second.AppliedAt.Equal(since) {
		t.Fatalf("pending block = %+v", second)
	}
	req := asked[slices.IndexFunc(asked, func(q securitysource.TraceRequest) bool { return q.SourceIP == "203.0.113.7" })]
	if req.Range != "1h" || !req.From.Equal(since) || req.Events != 1 {
		t.Fatalf("trace request = %+v", req)
	}
	// A connection that cannot be read is named on each block.
	r = f.request("GET", "/api/purple/practice-blocks?source=999999999", "")
	if !strings.Contains(r.Body.String(), "로그 연결을 찾지 못했습니다") {
		t.Fatalf("unknown connection: %s", r.Body)
	}

	if r := f.request("DELETE", fmt.Sprintf("/api/purple/practice-blocks/%d", b.ID), ""); r.Code != 200 {
		t.Fatalf("lift: %d %s", r.Code, r.Body)
	}
	if ids := readBlocklist(t, file); ids["203.0.113.7"] != 0 || ids["203.0.113.8"] != pending {
		t.Fatalf("block list after lift = %v", ids)
	}
	if r := f.request("DELETE", fmt.Sprintf("/api/purple/practice-blocks/%d", b.ID), ""); r.Code != 404 {
		t.Fatalf("lift again: %d %s", r.Code, r.Body)
	}

	// An unreachable proxy does not hold an approval up.
	t.Setenv(practiceProxyEnv, "http://127.0.0.1:1")
	r = f.request("POST", "/api/purple/practice-blocks", `{"ip":"203.0.113.9","hours":1}`)
	got = practiceBlockReply{}
	if err := json.Unmarshal(r.Body.Bytes(), &got); r.Code != 201 || err != nil || got.Block.Applied || got.Proxy.Reachable ||
		!strings.Contains(got.Proxy.Error, "닿지 않습니다") {
		t.Fatalf("unreachable proxy: %d %s", r.Code, r.Body)
	}

	// Without the file setting nothing can be blocked.
	t.Setenv(practiceBlocklistEnv, "")
	if r := f.request("GET", "/api/purple/practice-blocks", ""); r.Code != 200 || !strings.Contains(r.Body.String(), `"enabled":false`) {
		t.Fatalf("disabled list: %d %s", r.Code, r.Body)
	}
	if r := f.request("POST", "/api/purple/practice-blocks", `{"ip":"203.0.113.9","hours":1}`); r.Code != 409 {
		t.Fatalf("disabled block: %d %s", r.Code, r.Body)
	}
}

func mustSeal(t *testing.T, s *Server) []byte {
	t.Helper()
	c, err := s.encryptSourceCredentials(securitysource.Credentials{Username: "reader", Password: "test-only"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A block the proxy took up within this second has nothing to count yet: the
// trace reads whole seconds up to now, so asking it would be refused.
func TestPracticeBlockEffectJustApplied(t *testing.T) {
	config := securitysource.Config{Type: securitysource.TypeOpenSearch, BaseURL: "https://127.0.0.1:1",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "audit"}}}
	now := time.Date(2026, 12, 22, 12, 57, 22, 159e6, time.UTC)
	effect, err := practiceBlockEffectOf(t.Context(), config, securitysource.Credentials{}, "172.18.0.1", now.Add(-100*time.Millisecond), now)
	if err != nil || effect == nil || *effect != (practiceBlockEffect{}) {
		t.Fatalf("effect = %+v, %v", effect, err)
	}
	// One applied earlier is asked for (here it cannot reach the cluster).
	if _, err := practiceBlockEffectOf(t.Context(), config, securitysource.Credentials{}, "172.18.0.1", now.Add(-2*time.Second), now); err == nil ||
		strings.Contains(err.Error(), "조회 기간 밖") {
		t.Fatalf("earlier block: %v", err)
	}
}
