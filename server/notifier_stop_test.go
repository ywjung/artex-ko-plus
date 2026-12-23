package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// stopFixture is a channel with n notices waiting and a receiver that calls
// onRequest for each request it got, before it answers.
func stopFixture(t *testing.T, n int, mode string, onRequest func(r *http.Request)) (f *notifyFixture, chID int64, got *atomic.Int32) {
	t.Helper()
	f = newNotifyFixture(t)
	got = &atomic.Int32{}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		got.Add(1)
		onRequest(r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	t.Cleanup(hook.Close)
	chID = f.createChannel(t, map[string]any{"name": "종료 시험", "kind": notify.KindDingTalk, "mode": mode,
		"config": map[string]any{"webhook": hook.URL}})
	for range n {
		f.record(t, "SQL注入", "high")
	}
	if _, _, err := f.pg.FanOutPendingEvents(context.Background(), 500); err != nil {
		t.Fatal(err)
	}
	return f, chID, got
}

// states lists the channel's deliveries, the oldest first, as state/attempts.
func (f *notifyFixture) states(t *testing.T, chID int64) string {
	t.Helper()
	var out string
	if err := f.pg.QueryRow(`SELECT COALESCE(string_agg(state || '/' || attempts, ' ' ORDER BY id), '')
FROM notification_deliveries WHERE channel_id=$1`, chID).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A stop of the app while a notice is on its way lets it arrive and records
// it as sent; those not begun wait, at once due, for the next start.
func TestNotifierStopWhileSending(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	f, chID, got := stopFixture(t, 2, db.NotifyModeRealtime, func(*http.Request) { stop() })
	f.n.stepRealtime(ctx, f.channel(t, chID), 50, "")
	if want := db.NotifyStateSent + "/1 " + db.NotifyStatePending + "/0"; got.Load() != 1 || f.states(t, chID) != want {
		t.Fatalf("after the stop: %d requests, %q, want 1 and %q", got.Load(), f.states(t, chID), want)
	}
	// The next start sends only the one that waited.
	f.n.stepRealtime(context.Background(), f.channel(t, chID), 50, "")
	if want := db.NotifyStateSent + "/1 " + db.NotifyStateSent + "/1"; got.Load() != 2 || f.states(t, chID) != want {
		t.Fatalf("after the next start: %d requests, %q, want 2 and %q", got.Load(), f.states(t, chID), want)
	}
}

func TestNotifierStopWhileSendingDigest(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	f, chID, got := stopFixture(t, 2, db.NotifyModeDigest, func(*http.Request) { stop() })
	f.agePendingBatch(t, chID)
	f.n.stepDigest(ctx, f.channel(t, chID), db.MaxDigestBatchSize, "")
	if want := db.NotifyStateSent + "/1 " + db.NotifyStateSent + "/1"; got.Load() != 1 || f.states(t, chID) != want {
		t.Fatalf("after the stop: %d requests, %q, want 1 and %q", got.Load(), f.states(t, chID), want)
	}
}

// A receiver that does not answer in the time a stop allows is given up on.
// Whether the notice arrived is not known, so it goes again, with a word on
// why, and the try is not counted against it.
func TestNotifierStopGivesUp(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	f, chID, got := stopFixture(t, 1, db.NotifyModeRealtime, func(r *http.Request) {
		stop()
		<-r.Context().Done()
	})
	f.n.stopGrace = 50 * time.Millisecond
	begun := time.Now()
	f.n.stepRealtime(ctx, f.channel(t, chID), 50, "")
	if took := time.Since(begun); took > 5*time.Second {
		t.Fatalf("gave up after %s", took)
	}
	if want := db.NotifyStatePending + "/0"; got.Load() != 1 || f.states(t, chID) != want {
		t.Fatalf("after the stop: %d requests, %q, want 1 and %q", got.Load(), f.states(t, chID), want)
	}
	var reason string
	if err := f.pg.QueryRow(`SELECT last_error FROM notification_deliveries WHERE channel_id=$1`, chID).Scan(&reason); err != nil || !strings.Contains(reason, "두 번") {
		t.Fatalf("reason = %q, %v", reason, err)
	}
}

// What a stop allows the notices has to fit before Docker kills the app, ten
// seconds after the signal.
func TestNotifierStopFitsDockerGrace(t *testing.T) {
	if total := notifyStopGrace + notifyRecordTimeout; total >= 10*time.Second {
		t.Fatalf("stopping takes up to %s", total)
	}
}
