package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

func TestPracticeBlocks(t *testing.T) {
	d, _ := purpleDB(t)
	source, err := d.SaveSecuritySource(t.Context(), 0, 0, "practice block fixture", securitysource.Config{Type: securitysource.TypeOpenSearch,
		BaseURL: "https://opensearch.example.invalid:9200", Streams: []securitysource.LogStream{{Index: "logs-*", Kind: "audit"}}},
		true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	// t.Context() is already cancelled when cleanups run.
	t.Cleanup(func() {
		_, _ = d.ExecContext(context.Background(), `DELETE FROM practice_blocks WHERE ip LIKE '198.51.100.%'`)
		_ = d.DeleteSecuritySource(context.Background(), source.ID, source.Revision)
	})
	day := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)

	b, err := d.BlockPracticeAddress(t.Context(), "198.51.100.7", &source.ID, "스캐너", "local", day)
	if err != nil || b.ID == 0 || b.IP != "198.51.100.7" || b.SourceID == nil || *b.SourceID != source.ID || b.Reason != "스캐너" ||
		b.ApprovedFrom != "local" || !b.Until.Equal(day) || b.AppliedAt != nil {
		t.Fatalf("block = %+v, %v", b, err)
	}
	// Approving the address again keeps the block, with the new end.
	week := day.Add(6 * 24 * time.Hour)
	again, err := d.BlockPracticeAddress(t.Context(), "198.51.100.7", nil, "", "remote 192.0.2.9", week)
	if err != nil || again.ID != b.ID || !again.Until.Equal(week) || again.SourceID != nil || again.ApprovedFrom != "remote 192.0.2.9" {
		t.Fatalf("block again = %+v, %v", again, err)
	}
	// A connection that is gone is not kept.
	gone := int64(1 << 40)
	other, err := d.BlockPracticeAddress(t.Context(), "198.51.100.8", &gone, "", "local", day)
	if err != nil || other.SourceID != nil {
		t.Fatalf("block other = %+v, %v", other, err)
	}

	applied := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	if err := d.MarkPracticeBlockApplied(t.Context(), b.ID, applied); err != nil {
		t.Fatal(err)
	}
	if err := d.MarkPracticeBlockApplied(t.Context(), b.ID, applied.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListPracticeBlocks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	mine := map[string]*PracticeBlock{}
	for _, b := range list {
		mine[b.IP] = b
	}
	if len(mine) < 2 || mine["198.51.100.7"].AppliedAt == nil || !mine["198.51.100.7"].AppliedAt.Equal(applied) || mine["198.51.100.8"].AppliedAt != nil {
		t.Fatalf("list = %+v", list)
	}

	lifted, err := d.LiftPracticeBlock(t.Context(), b.ID)
	if err != nil || lifted.ID != b.ID {
		t.Fatalf("lift = %+v, %v", lifted, err)
	}
	if _, err := d.LiftPracticeBlock(t.Context(), b.ID); !errors.Is(err, ErrPracticeBlockNotFound) {
		t.Fatalf("lift again = %v", err)
	}
	// After a lift, a new approval is a new block.
	fresh, err := d.BlockPracticeAddress(t.Context(), "198.51.100.7", nil, "", "local", day)
	if err != nil || fresh.ID == b.ID || fresh.AppliedAt != nil {
		t.Fatalf("block after lift = %+v, %v", fresh, err)
	}
	// One that ended is closed when the address is blocked again.
	if _, err := d.ExecContext(t.Context(), `UPDATE practice_blocks SET until = now() - interval '1 second' WHERE id = $1`, fresh.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.LiftPracticeBlock(t.Context(), fresh.ID); !errors.Is(err, ErrPracticeBlockNotFound) {
		t.Fatalf("lift ended = %v", err)
	}
	renewed, err := d.BlockPracticeAddress(t.Context(), "198.51.100.7", nil, "", "local", day)
	if err != nil || renewed.ID == fresh.ID {
		t.Fatalf("block after end = %+v, %v", renewed, err)
	}
	var closed time.Time
	if err := d.QueryRowContext(t.Context(), `SELECT revoked_at FROM practice_blocks WHERE id = $1`, fresh.ID).Scan(&closed); err != nil {
		t.Fatal(err)
	}
}
