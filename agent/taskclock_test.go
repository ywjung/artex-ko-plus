package agent

import (
	"testing"
	"time"
)

// TestWorkerBudget: a worker stops testing early enough to write down what it found, and
// leaves the others waiting their turn.
func TestWorkerBudget(t *testing.T) {
	const own = 20 * time.Minute
	in := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }
	for name, tc := range map[string]struct {
		clock   TaskClock
		own     time.Duration
		want    time.Duration
		clamped bool
	}{
		"no deadline":              {TaskClock{}, own, own, false},
		"no deadline, no budget":   {TaskClock{}, 0, 0, false},
		"far from the deadline":    {TaskClock{DeadlineUnix: in(time.Hour), WrapUp: 5 * time.Minute}, own, own, false},
		"the wrap-up is kept free": {TaskClock{DeadlineUnix: in(15 * time.Minute), WrapUp: 5 * time.Minute}, own, 10 * time.Minute, true},
		"half of a short rest":     {TaskClock{DeadlineUnix: in(4 * time.Minute), WrapUp: 5 * time.Minute}, own, 2 * time.Minute, true},
		"past the deadline":        {TaskClock{DeadlineUnix: in(-time.Minute), WrapUp: 5 * time.Minute}, own, time.Second, true},
		"others wait":              {TaskClock{DeadlineUnix: in(time.Hour), Share: 8 * time.Minute}, own, 8 * time.Minute, false},
		"others wait, no budget":   {TaskClock{Share: 8 * time.Minute}, 0, 8 * time.Minute, false},
		"a share above the budget": {TaskClock{DeadlineUnix: in(time.Hour), Share: time.Hour}, own, own, false},
	} {
		got, clamped := tc.clock.workerBudget(tc.own)
		if diff := got - tc.want; diff < -2*time.Second || diff > 2*time.Second || clamped != tc.clamped {
			t.Errorf("%s: %s %v, want %s %v", name, got, clamped, tc.want, tc.clamped)
		}
	}
}
