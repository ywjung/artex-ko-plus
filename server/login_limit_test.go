package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestLoginLimiterLocksAfterRepeatedFailures(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	l := &loginLimiter{now: func() time.Time { return now }}

	for i := 1; i <= loginFreeFailures; i++ {
		if wait := l.fail("10.0.0.5"); wait != 0 {
			t.Fatalf("실패 %d번: 아직 막으면 안 됩니다 (%s)", i, wait)
		}
	}
	if wait := l.retryAfter("10.0.0.5"); wait != 0 {
		t.Fatalf("실패 %d번 뒤 retryAfter = %s", loginFreeFailures, wait)
	}

	// 다음 실패부터 막고, 실패가 이어질수록 두 배로 늘다가 상한에서 멈춘다.
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want {
		if got := l.fail("10.0.0.5"); got != w {
			t.Fatalf("막힌 뒤 %d번째 실패: %s, want %s", i+1, got, w)
		}
		if got := l.retryAfter("10.0.0.5"); got != w {
			t.Fatalf("retryAfter = %s, want %s", got, w)
		}
		now = now.Add(w / 2)
		if got := l.retryAfter("10.0.0.5"); got != w-w/2 {
			t.Fatalf("절반 지난 뒤 retryAfter = %s, want %s", got, w-w/2)
		}
		now = now.Add(w)
		if got := l.retryAfter("10.0.0.5"); got != 0 {
			t.Fatalf("기한이 지났는데 retryAfter = %s", got)
		}
	}

	// 다른 주소는 영향을 받지 않는다.
	if wait := l.fail("10.0.0.6"); wait != 0 {
		t.Errorf("다른 주소가 막혔습니다: %s", wait)
	}
}

func TestLoginLimiterResetsOnSuccessAndAfterQuietPeriod(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	l := &loginLimiter{now: func() time.Time { return now }}

	for i := 0; i < loginFreeFailures; i++ {
		l.fail("a")
	}
	l.succeed("a")
	for i := 1; i <= loginFreeFailures; i++ {
		if wait := l.fail("a"); wait != 0 {
			t.Fatalf("성공 뒤 실패 %d번: 처음부터 다시 세야 합니다 (%s)", i, wait)
		}
	}

	// 마지막 실패 뒤 조용한 시간이 지나면 처음으로 돌아간다.
	now = now.Add(loginFailWindow + time.Second)
	if wait := l.fail("a"); wait != 0 {
		t.Fatalf("조용한 시간이 지난 뒤 첫 실패가 막혔습니다: %s", wait)
	}
	// 그 전이라면 이어서 센다.
	l2 := &loginLimiter{now: func() time.Time { return now }}
	for i := 0; i < loginFreeFailures; i++ {
		l2.fail("b")
	}
	now = now.Add(loginFailWindow - time.Second)
	if wait := l2.fail("b"); wait != loginLockBase {
		t.Fatalf("조용한 시간이 지나기 전 실패: %s, want %s", wait, loginLockBase)
	}
}

func TestLoginLimiterStaysBoundedWithoutUnlockingAnyone(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	l := &loginLimiter{now: func() time.Time { return now }}

	for i := 0; i <= loginFreeFailures; i++ {
		l.fail("locked")
	}
	for i := 0; i < loginLimitMaxKeys+50; i++ {
		l.fail(fmt.Sprintf("flood-%d", i))
	}
	if len(l.byKey) > loginLimitMaxKeys+1 {
		t.Fatalf("기록 %d개: 한도를 넘었습니다", len(l.byKey))
	}
	if l.retryAfter("locked") == 0 {
		t.Error("주소를 쏟아부어 남의 잠금이 풀렸습니다")
	}
	// 자리가 없을 때 온 새 주소들은 한 묶음으로 세어, 묶음 전체가 막힌다.
	if l.retryAfter("never-seen") == 0 {
		t.Error("기록이 가득 찼을 때 새 주소는 넘침 묶음의 잠금을 따라야 합니다")
	}
	// 조용한 시간이 지나면 만료된 기록을 치우고 다시 주소별로 센다.
	now = now.Add(loginFailWindow + loginLockMax + time.Second)
	if wait := l.fail("fresh"); wait != 0 {
		t.Errorf("만료된 기록을 치운 뒤 새 주소가 막혔습니다: %s", wait)
	}
	if len(l.byKey) > 2 {
		t.Errorf("만료된 기록이 남았습니다: %d개", len(l.byKey))
	}
}

func TestLoginClientKey(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/auth/login", nil)
	r.RemoteAddr = "172.19.0.1:50000"
	if got := loginClientKey(r); got != "172.19.0.1" {
		t.Errorf("기본 리스너: %q", got)
	}
	r.RemoteAddr = "[::ffff:192.168.50.7]:50000"
	if got := loginClientKey(r); got != "192.168.50.7" {
		t.Errorf("IPv4-mapped: %q", got)
	}
	// 원격 접속 리스너로 온 요청은 포워더가 알려 준 주소로 센다.
	remote := r.WithContext(context.WithValue(r.Context(), remoteClientKey{}, netip.MustParseAddr("10.20.30.15")))
	if got := loginClientKey(remote); got != "10.20.30.15" {
		t.Errorf("원격 리스너: %q", got)
	}
}

func TestLoginWaitText(t *testing.T) {
	for d, want := range map[time.Duration]string{
		500 * time.Millisecond:   "1초",
		30 * time.Second:         "30초",
		59500 * time.Millisecond: "1분",
		time.Minute:              "1분",
		61 * time.Second:         "2분",
		15 * time.Minute:         "15분",
	} {
		if got := loginWaitText(d); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}

func TestWriteLoginLocked(t *testing.T) {
	w := httptest.NewRecorder()
	writeLoginLocked(w, 29500*time.Millisecond)
	if w.Code != 429 || w.Header().Get("Retry-After") != "30" {
		t.Errorf("code = %d, Retry-After = %q", w.Code, w.Header().Get("Retry-After"))
	}
}
