package db

import (
	"context"
	"time"
)

// AccessEvent 는 접속 기록 한 줄이다(schema.sql 의 access_events).
type AccessEvent struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Addr   string    `json:"addr"`
	Via    string    `json:"via"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
	Status int       `json:"status"`
}

// AddAccessEvent 는 기록 한 줄을 남긴다.
func (d *DB) AddAccessEvent(ctx context.Context, e AccessEvent) error {
	_, err := d.ExecContext(ctx, `INSERT INTO access_events(addr, via, action, detail, status) VALUES ($1,$2,$3,$4,$5)`,
		e.Addr, e.Via, e.Action, e.Detail, e.Status)
	return err
}

// ListAccessEvents 는 최근 것부터 limit 개를 돌려준다. before 가 0보다 크면 그 id 보다 오래된 것만,
// prefix 가 있으면 action 이 그 글자로 시작하는 것만 본다.
func (d *DB) ListAccessEvents(ctx context.Context, before int64, limit int, prefix string) ([]AccessEvent, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, at, addr, via, action, detail, status FROM access_events
WHERE ($1 <= 0 OR id < $1) AND ($2 = '' OR starts_with(action, $2))
ORDER BY id DESC LIMIT $3`, before, prefix, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccessEvent{}
	for rows.Next() {
		var e AccessEvent
		if err := rows.Scan(&e.ID, &e.At, &e.Addr, &e.Via, &e.Action, &e.Detail, &e.Status); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneAccessEvents 는 최근 keep 개만 남기고 지운다.
func (d *DB) PruneAccessEvents(ctx context.Context, keep int) error {
	_, err := d.ExecContext(ctx, `DELETE FROM access_events WHERE id <= (
SELECT id FROM access_events ORDER BY id DESC OFFSET $1 LIMIT 1)`, keep)
	return err
}
