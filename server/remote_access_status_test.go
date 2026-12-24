package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func remoteRequest(h http.Handler, method, path, from, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = from
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func remoteStatus(t *testing.T, s *Server) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	s.remoteAccessGet(w, httptest.NewRequest("GET", "/api/remote-access", nil))
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestForwarderHeartbeatIsReportedAndExpires(t *testing.T) {
	s, h := remoteTestServer(t, "192.168.50.7")
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	s.remote.now = func() time.Time { return now }

	if fwd := remoteStatus(t, s)["forwarder"].(map[string]any); fwd["active"] != false || fwd["seen_at"] != nil {
		t.Fatalf("알림을 받기 전: %v", fwd)
	}

	// 허용된 원격 주소라도 포워더인 척할 수 없다.
	if w := remoteRequest(h, "POST", remoteForwarderPath, "192.168.50.7:40000", `{"tls":true,"port":8790}`); w.Code != 403 {
		t.Errorf("원격 주소의 알림: %d, want 403", w.Code)
	}
	if w := remoteRequest(h, "GET", remoteForwarderPath, "127.0.0.1:40000", ""); w.Code != 403 {
		t.Errorf("GET: %d, want 403", w.Code)
	}
	for _, body := range []string{`{"tls":true,"port":0}`, `{"tls":true,"port":70000}`, `not json`, `{"port":8790,"pad":"` + strings.Repeat("x", 2000) + `"}`} {
		if w := remoteRequest(h, "POST", remoteForwarderPath, "127.0.0.1:40000", body); w.Code != 400 {
			t.Errorf("잘못된 알림 %.30q: %d, want 400", body, w.Code)
		}
	}
	if fwd := remoteStatus(t, s)["forwarder"].(map[string]any); fwd["active"] != false {
		t.Fatalf("거절한 알림이 반영됐습니다: %v", fwd)
	}

	if w := remoteRequest(h, "POST", remoteForwarderPath, "127.0.0.1:40000", `{"tls":true,"port":8790,"container":true,"masked":true}`); w.Code != 204 {
		t.Fatalf("알림: %d, want 204", w.Code)
	}
	fwd := remoteStatus(t, s)["forwarder"].(map[string]any)
	if fwd["active"] != true || fwd["tls"] != true || fwd["port"] != float64(8790) || fwd["container"] != true || fwd["masked"] != true {
		t.Errorf("알림 직후: %v", fwd)
	}
	now = now.Add(remoteForwarderAlive + time.Second)
	fwd = remoteStatus(t, s)["forwarder"].(map[string]any)
	if fwd["active"] != false || fwd["seen_at"] == nil || fwd["port"] != float64(8790) {
		t.Errorf("알림이 끊긴 뒤에는 꺼진 것으로 보되 마지막 상태는 남아야 합니다: %v", fwd)
	}
}

func TestLastRemoteAccessIsRecordedForAllowedRemoteOnly(t *testing.T) {
	s, h := remoteTestServer(t, "192.168.50.7")
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	s.remote.now = func() time.Time { return now }

	remoteRequest(h, "GET", "/", "127.0.0.1:40000", "")
	remoteRequest(h, "GET", "/", "10.9.9.9:40000", "") // 거부
	if got := remoteStatus(t, s)["last_remote"]; got != nil {
		t.Fatalf("루프백과 거부된 접속은 남기지 않습니다: %v", got)
	}
	remoteRequest(h, "GET", "/", "192.168.50.7:40000", "")
	last := remoteStatus(t, s)["last_remote"].(map[string]any)
	if last["ip"] != "192.168.50.7" || last["at"] != now.Format(time.RFC3339) {
		t.Errorf("last_remote = %v", last)
	}
}

func TestDeniedRecordsAreSavedAndRestored(t *testing.T) {
	store := &fakeSettings{}
	s := &Server{}
	s.remote.store = store
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	s.remote.now = func() time.Time { return now }
	h := s.RemoteAccessHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))

	remoteRequest(h, "GET", "/", "10.20.30.15:40000", "")
	remoteRequest(h, "GET", "/", "10.20.30.15:40001", "")
	remoteRequest(h, "GET", "/", "10.20.30.16:40000", "")
	s.remote.mu.RLock()
	queued := s.remote.deniedSaveQueued
	s.remote.mu.RUnlock()
	if !queued {
		t.Fatal("거부 기록 저장이 예약되지 않았습니다")
	}
	if _, saved, _ := store.GetSetting(remoteDeniedSettingKey); saved {
		t.Fatal("거부될 때마다 바로 저장하면 안 됩니다")
	}
	s.saveRemoteDenied() // 예약된 저장이 하는 일

	// 서버를 다시 띄운다.
	restarted := &Server{}
	restarted.remote.store = store
	denied := remoteStatus(t, restarted)["denied"].([]any)
	if len(denied) != 2 {
		t.Fatalf("되살린 거부 기록 %d개, want 2: %v", len(denied), denied)
	}
	first := denied[0].(map[string]any)
	if first["ip"] != "10.20.30.16" || denied[1].(map[string]any)["count"] != float64(2) {
		t.Errorf("되살린 기록: %v", denied)
	}

	// 허용 목록에 올리면 기록에서 빠지고, 그것도 저장된다.
	entries, prefixes, err := normalizeRemoteEntries([]RemoteAccessEntry{{CIDR: "10.20.30.16"}})
	if err != nil {
		t.Fatal(err)
	}
	restarted.setRemoteAccess(entries, prefixes)
	restarted.saveRemoteDenied()
	if raw := store.saved(remoteDeniedSettingKey); strings.Contains(raw, "10.20.30.16") || !strings.Contains(raw, "10.20.30.15") {
		t.Errorf("허용한 뒤 저장된 기록: %s", raw)
	}

	// 기록 지우기.
	w := httptest.NewRecorder()
	restarted.remoteAccessClearDenied(w, httptest.NewRequest("DELETE", "/api/remote-access/denied", nil))
	if w.Code != 200 || store.saved(remoteDeniedSettingKey) != "[]" {
		t.Errorf("지운 뒤: code=%d 저장=%q", w.Code, store.saved(remoteDeniedSettingKey))
	}
}

func TestStoredDeniedRecordsAreSanitized(t *testing.T) {
	var many []string
	for i := 0; i < remoteDeniedKeep+10; i++ {
		many = append(many, `{"ip":"10.1.0.`+string(rune('0'+i%10))+`","count":1,"last_at":"2026-12-20T09:00:00Z"}`)
	}
	store := &fakeSettings{values: map[string]string{
		remoteAccessSettingKey: `[{"cidr":"10.20.30.16/32","note":""}]`,
		remoteDeniedSettingKey: `[{"ip":"<script>","count":3,"last_at":"2026-12-20T09:00:00Z"},{"ip":"10.20.30.16","count":1,"last_at":"2026-12-20T09:00:00Z"},{"ip":"10.20.30.15","count":0,"last_at":"2026-12-20T09:00:00Z"},` + strings.Join(many, ",") + `]`,
	}}
	s := &Server{}
	s.remote.store = store
	denied := remoteStatus(t, s)["denied"].([]any)
	if len(denied) > remoteDeniedKeep {
		t.Errorf("되살린 기록이 한도를 넘습니다: %d", len(denied))
	}
	for _, d := range denied {
		ip := d.(map[string]any)["ip"].(string)
		if ip == "<script>" || ip == "10.20.30.16" || ip == "10.20.30.15" {
			t.Errorf("걸러야 할 기록이 남았습니다: %s", ip)
		}
	}
}
