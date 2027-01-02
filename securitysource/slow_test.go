package securitysource

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/investigation"
)

// A search that takes too long is helped by a shorter period. Whoever is told to check the
// address and the certificate goes and changes settings that are right.
func TestSlowSearchIsNoConnectionProblem(t *testing.T) {
	begin, whole := answerBegin, answerWhole
	answerBegin, answerWhole = 150*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { answerBegin, answerWhole = begin, whole })

	silent := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	halfway := func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "{")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		panic(http.ErrAbortHandler) // returning would finish the answer, just before the client gives up on it
	}
	// What OpenSearch 2.19 answers when a search reaches the limit it was given.
	gaveUp := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":{"root_cause":[{"type":"query_phase_execution_exception","reason":"Time exceeded"}],"type":"search_phase_execution_exception","reason":"all shards failed"},"status":500}`)
	}
	openSearch := func(h http.HandlerFunc) error {
		c, auth := openSearchFixture(t, h)
		_, err := openSearchRequest(t.Context(), c, auth, http.MethodPost, "/logs/_search", []byte("{}"))
		return err
	}
	splunk := func(h http.HandlerFunc) error {
		c, auth := sourceFixture(t, h)
		_, err := request(t.Context(), c, auth, "/services/search/v2/jobs/export", url.Values{"search": {"search index=x"}})
		return err
	}
	check := func(h http.HandlerFunc) error {
		c, auth := sourceFixture(t, h)
		q := sourceQuery()
		b, cand := shadowRules()
		out, err := FetchClosedLoopRules(t.Context(), c, auth, q, shadowScope(q), investigation.DefaultMapping(), b, cand)
		if out.ErrorCode != "search_timeout" {
			t.Errorf("error code %q", out.ErrorCode)
		}
		return err
	}
	for name, tc := range map[string]struct {
		err  error
		want error
	}{
		"OpenSearch says nothing":    {openSearch(silent), ErrOpenSearchSearch},
		"OpenSearch stops halfway":   {openSearch(halfway), ErrOpenSearchSearch},
		"OpenSearch gives up":        {openSearch(gaveUp), ErrOpenSearchSearch},
		"Splunk says nothing":        {splunk(silent), ErrSplunkSearch},
		"Splunk stops halfway":       {splunk(halfway), ErrSplunkSearch},
		"a rule check of Splunk":     {check(silent), ErrSplunkSearch},
		"a rule check stops halfway": {check(halfway), ErrSplunkSearch},
	} {
		if !errors.Is(tc.err, tc.want) || !strings.Contains(tc.err.Error(), "조회 기간을 좁혀") || strings.Contains(tc.err.Error(), "인증서") {
			t.Errorf("%s: %v", name, tc.err)
		}
	}

	// These do point at the connection.
	deaf, err := net.Listen("tcp", "127.0.0.1:0") // takes connections and never answers one
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deaf.Close() })
	for _, address := range []string{"https://127.0.0.1:1", "https://" + deaf.Addr().String()} {
		c, auth := openSearchFixture(t, silent)
		c.BaseURL = address
		if _, err := openSearchRequest(t.Context(), c, auth, http.MethodPost, "/logs/_search", []byte("{}")); !errors.Is(err, ErrOpenSearchUnavailable) {
			t.Errorf("%s: %v", address, err)
		}
	}
	c, auth := openSearchFixture(t, silent)
	if _, err := openSearchRequest(t.Context(), c, auth, http.MethodGet, "/", nil); !errors.Is(err, ErrOpenSearchUnavailable) {
		t.Errorf("not a search: %v", err)
	}
}
