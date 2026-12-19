package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRemoteEntriesExpire(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	entries, prefixes, err := normalizeRemoteEntriesAt([]RemoteAccessEntry{
		{CIDR: "10.20.30.15", ExpiresIn: 3600},
		{CIDR: "10.20.30.16", Expires: &past},
		{CIDR: "10.20.30.17"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || len(prefixes) != 2 {
		t.Fatalf("기한이 지난 항목은 빠져야 합니다: %+v", entries)
	}
	if entries[0].Expires == nil || !entries[0].Expires.Equal(now.Add(time.Hour)) || entries[0].ExpiresIn != 0 {
		t.Errorf("기한: %+v", entries[0])
	}
	if entries[1].Expires != nil {
		t.Errorf("기한 없는 항목: %+v", entries[1])
	}
	raw, _ := json.Marshal(entries)
	if strings.Contains(string(raw), "expires_in") {
		t.Errorf("expires_in 은 저장하지 않습니다: %s", raw)
	}
	if _, _, err := normalizeRemoteEntriesAt([]RemoteAccessEntry{{CIDR: "10.0.0.1", ExpiresIn: int64(remoteAccessMaxTTL/time.Second) + 1}}, now); err == nil {
		t.Error("너무 긴 기한은 거부해야 합니다")
	}
	if _, _, err := normalizeRemoteEntriesAt([]RemoteAccessEntry{{CIDR: "10.0.0.1", ExpiresIn: -5}}, now); err == nil {
		t.Error("음수 기한은 거부해야 합니다")
	}
}

func TestExpiredEntryStopsBeingAllowedAndIsRemoved(t *testing.T) {
	s, h := remoteTestServer(t)
	store := &fakeSettings{}
	s.remote.store = store
	logged := &fakeAccessLog{}
	s.audit.store = logged
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	s.remote.now = func() time.Time { return now }
	entries, prefixes, err := normalizeRemoteEntriesAt([]RemoteAccessEntry{
		{CIDR: "10.20.30.15", Note: "임시 PC", ExpiresIn: 3600},
		{CIDR: "10.20.30.17"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	s.setRemoteAccess(entries, prefixes)

	if got := remoteRequest(h, "GET", "/", "10.20.30.15:40000", "").Code; got != 200 {
		t.Fatalf("기한 안: %d", got)
	}
	now = now.Add(time.Hour)
	if got := remoteRequest(h, "GET", "/", "10.20.30.15:40000", "").Code; got != 403 {
		t.Fatalf("기한이 지난 뒤: %d, want 403", got)
	}
	if got := remoteRequest(h, "GET", "/", "10.20.30.17:40000", "").Code; got != 200 {
		t.Errorf("기한 없는 항목: %d", got)
	}
	var saved []RemoteAccessEntry
	if err := json.Unmarshal([]byte(store.values[remoteAccessSettingKey]), &saved); err != nil || len(saved) != 1 || saved[0].CIDR != "10.20.30.17/32" {
		t.Errorf("저장된 목록: %q", store.values[remoteAccessSettingKey])
	}
	if len(logged.events) != 1 || logged.events[0].Action != "access.expired" || logged.events[0].Detail != "10.20.30.15/32" {
		t.Errorf("접속 기록: %+v", logged.events)
	}
	if !s.remote.nextExpiry.IsZero() {
		t.Errorf("남은 기한이 없어야 합니다: %v", s.remote.nextExpiry)
	}
}

func TestDescribeRemoteChange(t *testing.T) {
	until := time.Date(2026, 12, 21, 9, 0, 0, 0, time.Local)
	before := []RemoteAccessEntry{{CIDR: "10.0.0.1/32", Note: "A"}, {CIDR: "10.0.0.2/32"}, {CIDR: "10.0.0.3/32"}}
	after := []RemoteAccessEntry{{CIDR: "10.0.0.1/32", Note: "B"}, {CIDR: "10.0.0.3/32"}, {CIDR: "10.0.0.4/32", Note: "임시", Expires: &until}}
	got := describeRemoteChange(before, after)
	want := "수정 10.0.0.1/32(B) · 추가 10.0.0.4/32(임시) ~" + until.Format("2006-01-02 15:04 MST") + " · 삭제 10.0.0.2/32"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if describeRemoteChange(before, before) != "" {
		t.Error("바뀐 것이 없으면 빈 글이어야 합니다")
	}
}
