package server

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// 로그인 시도 제한.
//
// 같은 주소에서 로그인 실패가 이어지면 그 주소의 시도를 잠시 막는다. 계정이 하나뿐이고 원격 접속을
// 열 수 있으므로, 비밀번호를 끝없이 대입하지 못하게 하는 것이 목적이다.
//
//   - 실패 4번까지는 바로 다시 시도할 수 있다.
//   - 5번째 실패부터 막는다. 30초에서 시작해 실패할 때마다 두 배로 늘고 15분에서 멈춘다.
//   - 막힌 동안에는 비밀번호가 맞아도 받지 않는다.
//   - 로그인에 성공하거나 마지막 실패 뒤 30분이 지나면 처음으로 돌아간다.
//
// 주소는 원격 접속 리스너로 들어온 요청이면 포워더가 알려 준 접속 주소, 아니면 연결의 상대 주소다.
// Docker 로 띄운 기본 리스너에서는 호스트의 모든 접속이 게이트웨이 주소 하나로 보이므로, 서버가
// 있는 기기에서는 한 묶음으로 센다. 원격 주소의 실패가 이 묶음을 막지는 않는다.
const (
	loginFreeFailures = 4
	loginLockBase     = 30 * time.Second
	loginLockMax      = 15 * time.Minute
	loginFailWindow   = 30 * time.Minute
	loginLimitMaxKeys = 4096
	loginOverflowKey  = "*"
)

type loginAttempt struct {
	failures    int
	last        time.Time
	lockedUntil time.Time
}

// loginLimiter 의 제로 값은 바로 쓸 수 있다.
type loginLimiter struct {
	mu    sync.Mutex
	now   func() time.Time // 테스트에서 바꾼다
	byKey map[string]*loginAttempt
}

func (l *loginLimiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// entry 는 key 의 기록을 돌려준다. create 가 false 면 없을 때 nil 이다.
// 기록이 한도까지 차면 만료된 것을 치우고, 그래도 자리가 없으면 새 주소들을 한 묶음으로 센다.
// 기록을 통째로 비우면 주소를 많이 가진 쪽이 남의 잠금을 풀 수 있기 때문이다.
func (l *loginLimiter) entry(key string, now time.Time, create bool) *loginAttempt {
	if a, ok := l.byKey[key]; ok {
		if now.After(a.lockedUntil) && now.Sub(a.last) > loginFailWindow {
			a.failures = 0
		}
		return a
	}
	if !create {
		return nil
	}
	if l.byKey == nil {
		l.byKey = map[string]*loginAttempt{}
	}
	if len(l.byKey) >= loginLimitMaxKeys {
		for k, a := range l.byKey {
			if now.After(a.lockedUntil) && now.Sub(a.last) > loginFailWindow {
				delete(l.byKey, k)
			}
		}
		if len(l.byKey) >= loginLimitMaxKeys && key != loginOverflowKey {
			return l.entry(loginOverflowKey, now, true)
		}
	}
	a := &loginAttempt{}
	l.byKey[key] = a
	return a
}

// retryAfter 는 key 가 막혀 있으면 남은 시간을 돌려준다.
func (l *loginLimiter) retryAfter(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	a := l.entry(key, now, false)
	if a == nil && len(l.byKey) >= loginLimitMaxKeys {
		a = l.entry(loginOverflowKey, now, false)
	}
	if a == nil || !now.Before(a.lockedUntil) {
		return 0
	}
	return a.lockedUntil.Sub(now)
}

// fail 은 실패를 기록하고, 이 실패로 막히게 됐으면 막는 시간을 돌려준다.
func (l *loginLimiter) fail(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	a := l.entry(key, now, true)
	a.failures++
	a.last = now
	if a.failures <= loginFreeFailures {
		return 0
	}
	lock := loginLockMax
	if shift := a.failures - loginFreeFailures - 1; shift < 10 {
		lock = min(loginLockBase<<shift, loginLockMax)
	}
	a.lockedUntil = now.Add(lock)
	return lock
}

func (l *loginLimiter) succeed(key string) {
	l.mu.Lock()
	delete(l.byKey, key)
	l.mu.Unlock()
}

// reset 은 모든 주소의 실패 기록을 지운다. 서버에서 비밀번호를 다시 정했을 때 쓴다.
func (l *loginLimiter) reset() {
	l.mu.Lock()
	l.byKey = nil
	l.mu.Unlock()
}

// loginClientKey 는 로그인 실패를 세는 단위인 접속 주소다.
func loginClientKey(r *http.Request) string {
	if a, ok := remoteClient(r); ok {
		return a.String()
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap().WithZone("").String()
	}
	return r.RemoteAddr
}

func loginWaitText(d time.Duration) string {
	seconds := int((d + time.Second - 1) / time.Second)
	if seconds < 60 {
		return fmt.Sprintf("%d초", seconds)
	}
	return fmt.Sprintf("%d분", (seconds+59)/60)
}

// writeLoginLocked 는 막힌 시도에 429 와 남은 시간을 돌려준다.
func writeLoginLocked(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
	writeErr(w, http.StatusTooManyRequests, fmt.Sprintf(authErrTooManyAttemptsFmt, loginWaitText(wait)))
}

// loginRejected 는 틀린 자격 증명에 답한다. 이 실패로 막히게 됐으면 그 사실을 알린다.
func (s *Server) loginRejected(w http.ResponseWriter, r *http.Request, key string) {
	if wait := s.loginLimit.fail(key); wait > 0 {
		log.Printf("[auth] 로그인 실패가 이어져 %s 의 시도를 %s 동안 막습니다", key, loginWaitText(wait))
		s.alertAccess(accessAlertLocked, key, loginWaitText(wait))
		s.recordAccess(r, "auth.login.locked", loginWaitText(wait), 429)
		writeLoginLocked(w, wait)
		return
	}
	// 입력한 사용자 이름은 남기지 않는다. 이름 칸에 비밀번호를 잘못 넣는 일이 있다.
	log.Printf("[auth] 로그인 실패 (%s)", key)
	s.recordAccess(r, "auth.login.fail", "", 401)
	writeErr(w, 401, authErrBadCredential)
}
