package llmpool

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// A call that ends in a caller cancel, a caller timeout or a 400 says nothing
// about the profile: it must neither count against it nor clear what earlier
// failures recorded. Complete and Stream have to agree on that.
func TestNonFailoverErrorLeavesHealthUntouched(t *testing.T) {
	for name, callErr := range map[string]error{
		"caller cancel":  context.Canceled,
		"caller timeout": context.DeadlineExceeded,
		"bad request":    fmt.Errorf("anthropic: status 400: prompt is too long"),
	} {
		for _, mode := range []string{"complete", "stream"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				reg := NewRegistry(nil, nil)
				// Two transient failures on record: one more would open the breaker.
				reg.Trip(1, "status 503", false)
				reg.Trip(1, "status 503", false)
				before := reg.Get(1)
				if before.Fails != 2 {
					t.Fatalf("fixture: Fails = %d, want 2", before.Fails)
				}
				p := New([]*Member{member(1, "a", 10, &fakeProv{name: "a", errs: []error{callErr}})}, reg)

				var err error
				if mode == "complete" {
					_, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{})
				} else {
					_, err = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
				}
				if !errors.Is(err, callErr) {
					t.Fatalf("err = %v, want %v surfaced as-is", err, callErr)
				}
				if after := reg.Get(1); after.Fails != before.Fails || after.Trips != before.Trips || after.LastError != before.LastError {
					t.Fatalf("health changed from %+v to %+v", before, after)
				}
			})
		}
	}
}
