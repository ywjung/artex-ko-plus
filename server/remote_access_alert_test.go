package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
)

func captureAlerts(s *Server) *[]notify.Message {
	var sent []notify.Message
	s.remote.alerts.send = func(m notify.Message) { sent = append(sent, m) }
	return &sent
}

func TestAccessAlertsAreOffUntilEnabledAndNotRepeated(t *testing.T) {
	s, h := remoteTestServer(t, "192.168.50.7")
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	s.remote.now = func() time.Time { return now }
	sent := captureAlerts(s)

	remoteRequest(h, "GET", "/", "10.9.9.9:40000", "")
	if len(*sent) != 0 {
		t.Fatalf("꺼져 있을 때 알림을 보냈습니다: %d", len(*sent))
	}
	s.remote.alerts.on = true
	for range 3 {
		remoteRequest(h, "GET", "/", "10.9.9.9:40000", "")
	}
	remoteRequest(h, "GET", "/", "192.168.50.7:40000", "") // 허용된 주소
	if len(*sent) != 1 {
		t.Fatalf("같은 주소는 한 번만 알려야 합니다: %d", len(*sent))
	}
	item := (*sent)[0].Items[0]
	if item.Severity != "medium" || len(item.Assets) != 1 || item.Assets[0] != "10.9.9.9" || !strings.Contains(item.Summary, "10.9.9.9") {
		t.Errorf("알림 내용: %+v", item)
	}
	remoteRequest(h, "GET", "/", "10.9.9.10:40000", "")
	if len(*sent) != 2 {
		t.Fatalf("다른 주소는 따로 알려야 합니다: %d", len(*sent))
	}
	now = now.Add(accessAlertRepeat + time.Second)
	remoteRequest(h, "GET", "/", "10.9.9.9:40000", "")
	if len(*sent) != 3 {
		t.Fatalf("한 시간이 지나면 다시 알려야 합니다: %d", len(*sent))
	}
}

func TestAccessAlertsAreCappedPerHour(t *testing.T) {
	s, h := remoteTestServer(t)
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	s.remote.now = func() time.Time { return now }
	s.remote.alerts.on = true
	sent := captureAlerts(s)
	for i := range accessAlertMaxPerHour + 5 {
		remoteRequest(h, "GET", "/", fmt.Sprintf("10.9.8.%d:40000", i+1), "")
	}
	if len(*sent) != accessAlertMaxPerHour {
		t.Fatalf("한 시간에 %d번까지만 알려야 합니다: %d", accessAlertMaxPerHour, len(*sent))
	}
	now = now.Add(time.Hour + time.Second)
	remoteRequest(h, "GET", "/", "10.9.8.200:40000", "")
	if len(*sent) != accessAlertMaxPerHour+1 {
		t.Fatalf("한 시간이 지나면 다시 알려야 합니다: %d", len(*sent))
	}
}

func TestLoginLockSendsAlert(t *testing.T) {
	s, _ := remoteTestServer(t)
	s.remote.alerts.on = true
	sent := captureAlerts(s)
	for range loginFreeFailures {
		s.loginRejected(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/auth/login", nil), "10.9.9.9")
	}
	if len(*sent) != 0 {
		t.Fatalf("잠기기 전에 알렸습니다: %d", len(*sent))
	}
	s.loginRejected(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/auth/login", nil), "10.9.9.9")
	s.loginRejected(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/auth/login", nil), "10.9.9.9")
	if len(*sent) != 1 {
		t.Fatalf("잠금은 한 번만 알려야 합니다: %d", len(*sent))
	}
	if item := (*sent)[0].Items[0]; item.Severity != "high" || !strings.Contains(item.Summary, "30초") {
		t.Errorf("알림 내용: %+v", item)
	}
}

func TestAlertSettingIsSavedAndLoaded(t *testing.T) {
	store := &fakeSettings{}
	s := &Server{}
	s.remote.store = store
	for _, body := range []string{`{}`, `not json`} {
		w := httptest.NewRecorder()
		s.remoteAccessSetAlerts(w, httptest.NewRequest("PUT", "/api/remote-access/alerts", strings.NewReader(body)))
		if w.Code != 400 {
			t.Errorf("잘못된 요청 %q: %d, want 400", body, w.Code)
		}
	}
	w := httptest.NewRecorder()
	s.remoteAccessSetAlerts(w, httptest.NewRequest("PUT", "/api/remote-access/alerts", strings.NewReader(`{"enabled":true}`)))
	if w.Code != 200 || store.values[remoteAlertSettingKey] != "true" {
		t.Fatalf("켜기: %d, 저장값 %q", w.Code, store.values[remoteAlertSettingKey])
	}
	if alerts := remoteStatus(t, s)["alerts"].(map[string]any); alerts["enabled"] != true || alerts["channels"] != float64(0) {
		t.Errorf("alerts = %v", alerts)
	}

	restarted := &Server{}
	restarted.remote.store = store
	if alerts := remoteStatus(t, restarted)["alerts"].(map[string]any); alerts["enabled"] != true {
		t.Errorf("다시 시작한 뒤: %v", alerts)
	}
}

func TestForwarderReportsInternalAddressesAndCertificateExpiry(t *testing.T) {
	store := &fakeSettings{}
	s, h := remoteTestServer(t, "192.168.65.1", "10.20.0.0/16")
	s.remote.store = store
	remoteRequest(h, "GET", "/", "172.18.0.1:40000", "") // 거부 기록에 남는다

	expires := time.Date(2029, 3, 25, 0, 0, 0, 0, time.UTC)
	body := fmt.Sprintf(`{"tls":true,"port":8790,"container":true,"masked":true,"cert_expires":%d,"internal":["192.168.65.1","172.18.0.1","not an address","127.0.0.1"]}`, expires.Unix())
	if w := remoteRequest(h, "POST", remoteForwarderPath, "127.0.0.1:40000", body); w.Code != 204 {
		t.Fatalf("알림: %d", w.Code)
	}
	out := remoteStatus(t, s)
	if got := fmt.Sprint(out["internal"]); got != "[192.168.65.1 172.18.0.1]" {
		t.Errorf("internal = %s", got)
	}
	if fwd := out["forwarder"].(map[string]any); fwd["cert_expires"] != expires.Format(time.RFC3339) {
		t.Errorf("cert_expires = %v", fwd["cert_expires"])
	}
	entries := out["entries"].([]any)
	if e := entries[0].(map[string]any); e["cidr"] != "192.168.65.1/32" || e["internal"] != true {
		t.Errorf("내부 주소를 품은 항목: %v", e)
	}
	if e := entries[1].(map[string]any); e["internal"] != false {
		t.Errorf("다른 항목: %v", e)
	}
	if d := out["denied"].([]any)[0].(map[string]any); d["ip"] != "172.18.0.1" || d["internal"] != true {
		t.Errorf("거부 기록: %v", d)
	}
	if store.values[remoteInternalSettingKey] != `["192.168.65.1","172.18.0.1"]` {
		t.Errorf("저장값 = %q", store.values[remoteInternalSettingKey])
	}

	// 다시 시작해도 남는다.
	restarted := &Server{}
	restarted.remote.store = store
	if got := fmt.Sprint(remoteStatus(t, restarted)["internal"]); got != "[192.168.65.1 172.18.0.1]" {
		t.Errorf("다시 시작한 뒤 internal = %s", got)
	}

	// 호스트에서 도는 포워더에는 실제 접속 주소가 보인다. 기록을 비운다.
	if w := remoteRequest(h, "POST", remoteForwarderPath, "127.0.0.1:40000", `{"tls":true,"port":8790}`); w.Code != 204 {
		t.Fatalf("알림: %d", w.Code)
	}
	out = remoteStatus(t, s)
	if got := fmt.Sprint(out["internal"]); got != "[]" {
		t.Errorf("호스트 방식으로 바꾼 뒤 internal = %s", got)
	}
	if e := out["entries"].([]any)[0].(map[string]any); e["internal"] != false {
		t.Errorf("호스트 방식으로 바꾼 뒤: %v", e)
	}
	if fwd := out["forwarder"].(map[string]any); fwd["cert_expires"] != nil {
		t.Errorf("인증서 정보가 없는 알림 뒤 cert_expires = %v", fwd["cert_expires"])
	}
}
