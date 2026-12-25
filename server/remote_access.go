package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// 원격 접속 허용 목록.
//
// 기본 리스너(-addr)는 그대로다. 로컬 실행에서는 호스트의 127.0.0.1 에만 게시하므로 같은 기기에서만
// 닿는다. 다른 기기에서 접속하게 하려면 두 번째 리스너(-remote-addr)를 열고 호스트에서 포워더를
// 띄운다. 이 리스너는 루프백과 허용 목록에 있는 주소만 통과시키고, 목록은 관리 화면에서 고친다.
//
// 리스너를 따로 두는 까닭: Docker Desktop 은 게시 포트로 들어온 연결의 출발지를 가상 머신 주소로
// 바꾼다. 컨테이너 안에서는 누가 접속했는지 알 수 없으므로, 호스트의 포워더가 PROXY protocol 로
// 실제 접속 주소를 넘겨야 한다(proxyproto.go).

const (
	remoteAccessSettingKey   = "remote_access_allowlist"
	remoteDeniedSettingKey   = "remote_access_denied"
	remoteInternalSettingKey = "remote_access_internal"
	remoteAccessMaxEntries   = 64
	remoteAccessMaxNote      = 80
	// 기한을 둔 허용은 길어도 이만큼이다. 더 길게 열어 둘 것이면 기한 없이 등록하고 직접 지운다.
	remoteAccessMaxTTL   = 30 * 24 * time.Hour
	remoteDeniedKeep     = 20
	remoteInternalKeep   = 8
	remoteDeniedLogEvery = time.Minute
	// 거부 기록은 바뀐 뒤 이만큼 모아서 한 번에 저장한다. 거부될 때마다 저장하면 접속을 쏟아붓는
	// 쪽이 저장소에 쓰기를 쏟아붓게 된다.
	remoteDeniedSaveDelay = 10 * time.Second
	// 포워더는 20초마다 살아 있음을 알린다(scripts/remote-access-forwarder.py). 세 번 놓치면 꺼진 것으로 본다.
	remoteForwarderAlive = 65 * time.Second
	remoteForwarderPath  = "/api/remote-access/forwarder"
)

const (
	remoteErrBadRequest = "요청 형식이 올바르지 않습니다"
	remoteErrSave       = "허용 목록을 저장하지 못했습니다: "
	remoteErrRead       = "저장된 허용 목록을 읽지 못했습니다. 데이터베이스가 켜져 있는지 확인한 뒤 다시 시도해 주세요"
)

// RemoteAccessEntry 는 접속을 허용할 주소 하나다. CIDR 은 단일 주소도 접두사 길이를 붙여 저장한다.
type RemoteAccessEntry struct {
	CIDR string `json:"cidr"`
	Note string `json:"note"`
	// Expires 가 있으면 그 시각까지만 허용한다. 지나면 서버가 목록에서 지운다. 외부 인력이나 임시 기기를
	// 잠깐 열어 주고 지우는 것을 잊는 일을 막는다.
	Expires *time.Time `json:"expires,omitempty"`
	// ExpiresIn 은 요청에만 쓴다. 「지금부터 몇 초」로 받아 서버의 시계로 Expires 를 정한다. 저장하지 않는다.
	ExpiresIn int64 `json:"expires_in,omitempty"`
}

type remoteDenied struct {
	IP     string    `json:"ip"`
	Count  int       `json:"count"`
	LastAt time.Time `json:"last_at"`
	logged time.Time
}

// remoteForwarder 는 호스트의 포워더가 마지막으로 알려 온 상태다.
type remoteForwarder struct {
	seenAt    time.Time
	tls       bool
	port      int
	container bool
	// masked 는 포워더에 실제 접속 주소가 보이지 않는다는 뜻이다(Docker Desktop 의 컨테이너). 모든 원격
	// 접속이 내부 주소 하나로 보여 기기별로 허용·차단할 수 없다. 화면이 이를 경고하는 데 쓴다.
	masked bool
	// certExpires 는 포워더가 쓰는 인증서가 끝나는 시각이다. 모르면 제로 값이다.
	certExpires time.Time
}

type remoteAccess struct {
	mu       sync.RWMutex
	loaded   bool
	listen   string // 비어 있으면 원격 접속 리스너가 꺼져 있다
	entries  []RemoteAccessEntry
	prefixes []netip.Prefix
	denied   []remoteDenied // 최근 것이 앞
	// nextExpiry 는 기한을 둔 항목 가운데 가장 먼저 끝나는 시각이다. 없으면 제로 값이다.
	nextExpiry time.Time

	deniedSaveQueued bool
	forwarder        remoteForwarder
	lastRemoteIP     string // 허용돼 통과한 마지막 원격 주소
	lastRemoteAt     time.Time
	// internal 은 포워더가 「Docker 내부 주소로 보였다」고 알려 온 접속 주소들이다. 접속 주소가 가려지는
	// 환경에서는 이 주소 하나로 모든 기기가 들어온다. 허용 목록에서 이 주소를 경고하는 데 쓴다.
	internal []string
	alerts   accessAlerts

	store settingStore     // 테스트에서 바꾼다. nil 이면 서버의 저장소를 쓴다
	now   func() time.Time // 테스트에서 바꾼다
}

func (s *Server) remoteStore() settingStore {
	if s.remote.store != nil {
		return s.remote.store
	}
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg
}

func (s *Server) remoteNow() time.Time {
	if s.remote.now != nil {
		return s.remote.now()
	}
	return time.Now()
}

type remoteClientKey struct{}

// remoteClient 는 요청이 원격 접속 리스너로 들어왔을 때의 접속 주소다.
func remoteClient(r *http.Request) (netip.Addr, bool) {
	a, ok := r.Context().Value(remoteClientKey{}).(netip.Addr)
	return a, ok
}

// normalizeRemoteEntries 는 입력을 검증하고 표준 표기로 바꾼다. 같은 범위는 한 번만 남긴다.
func normalizeRemoteEntries(in []RemoteAccessEntry) ([]RemoteAccessEntry, []netip.Prefix, error) {
	return normalizeRemoteEntriesAt(in, time.Now())
}

// normalizeRemoteEntriesAt 은 now 를 기준으로 기한을 정하고, 이미 기한이 지난 항목은 뺀다.
func normalizeRemoteEntriesAt(in []RemoteAccessEntry, now time.Time) ([]RemoteAccessEntry, []netip.Prefix, error) {
	if len(in) > remoteAccessMaxEntries {
		return nil, nil, fmt.Errorf("허용 주소는 최대 %d개까지 등록할 수 있습니다", remoteAccessMaxEntries)
	}
	out := make([]RemoteAccessEntry, 0, len(in))
	prefixes := make([]netip.Prefix, 0, len(in))
	seen := map[netip.Prefix]bool{}
	for _, e := range in {
		raw := strings.TrimSpace(e.CIDR)
		note := strings.TrimSpace(e.Note)
		if raw == "" {
			return nil, nil, errors.New("주소를 입력해 주세요")
		}
		if utf8.RuneCountInString(note) > remoteAccessMaxNote {
			return nil, nil, fmt.Errorf("메모는 %d자까지 쓸 수 있습니다", remoteAccessMaxNote)
		}
		p, err := parseRemotePrefix(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("%q: %w", raw, err)
		}
		entry := RemoteAccessEntry{CIDR: p.String(), Note: note}
		switch {
		case e.ExpiresIn < 0 || time.Duration(e.ExpiresIn)*time.Second > remoteAccessMaxTTL:
			return nil, nil, fmt.Errorf("%q: 기한은 최대 %d일까지 둘 수 있습니다", raw, int(remoteAccessMaxTTL/(24*time.Hour)))
		case e.ExpiresIn > 0:
			until := now.Add(time.Duration(e.ExpiresIn) * time.Second).UTC().Truncate(time.Second)
			entry.Expires = &until
		case e.Expires != nil:
			if !e.Expires.After(now) {
				continue // 기한이 지났다
			}
			until := e.Expires.UTC().Truncate(time.Second)
			entry.Expires = &until
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, entry)
		prefixes = append(prefixes, p)
	}
	return out, prefixes, nil
}

func parseRemotePrefix(raw string) (netip.Prefix, error) {
	if !strings.Contains(raw, "/") {
		a, err := netip.ParseAddr(raw)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, errors.New("IP 주소 또는 CIDR 형식이 아닙니다")
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, errors.New("IP 주소 또는 CIDR 형식이 아닙니다")
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("IPv4 주소는 IPv4 표기로 입력해 주세요")
	}
	if p.Bits() == 0 {
		return netip.Prefix{}, errors.New("모든 주소를 허용하는 /0 은 등록할 수 없습니다")
	}
	return p.Masked(), nil
}

// SetRemoteAccessListen 은 원격 접속 리스너가 열린 주소를 기록한다(관리 화면 표시용).
func (s *Server) SetRemoteAccessListen(addr string) {
	s.remote.mu.Lock()
	s.remote.listen = addr
	s.remote.mu.Unlock()
}

// loadRemoteAccess 는 저장된 것을 처음 한 번 읽는다. 하나라도 읽지 못하면 오류를 돌려주고 다음에 다시
// 읽는다. 그동안 목록은 비어 있어 아무도 통과하지 못한다. 그 빈 목록을 보여 주면 거기에 하나를 더해
// 저장하는 것만으로 저장된 목록이 사라지므로, 보여 주거나 고치는 쪽은 오류로 답해야 한다.
func (s *Server) loadRemoteAccess() error {
	s.remote.mu.RLock()
	loaded := s.remote.loaded
	s.remote.mu.RUnlock()
	if loaded {
		return nil
	}
	var entries []RemoteAccessEntry
	var prefixes []netip.Prefix
	var denied []remoteDenied
	var internal []string
	alertsOn := false
	if store := s.remoteStore(); store != nil {
		raw, ok, err := store.GetSetting(remoteAccessSettingKey)
		if err == nil {
			denied, err = loadRemoteDenied(store)
		}
		if err == nil {
			internal, err = loadRemoteInternal(store)
		}
		if err == nil {
			var v string
			v, _, err = store.GetSetting(remoteAlertSettingKey)
			alertsOn = v == "true"
		}
		if err != nil {
			log.Printf("[remote-access] 허용 목록을 읽지 못했습니다: %v", err)
			return err
		}
		if ok && raw != "" {
			var stored []RemoteAccessEntry
			if err := json.Unmarshal([]byte(raw), &stored); err == nil {
				entries, prefixes, err = normalizeRemoteEntries(stored)
				if err != nil {
					log.Printf("[remote-access] 저장된 허용 목록이 올바르지 않아 비웁니다: %v", err)
					entries, prefixes = nil, nil
				}
			}
		}
	}
	s.remote.mu.Lock()
	if !s.remote.loaded {
		s.remote.entries, s.remote.prefixes, s.remote.loaded = entries, prefixes, true
		s.remote.nextExpiry = nextRemoteExpiry(entries)
		// 읽기 전에 쌓인 거부 기록이 있으면 그것이 더 새것이다.
		if len(s.remote.denied) == 0 {
			s.remote.denied = dropAllowedDenied(denied, prefixes)
		}
		if len(s.remote.internal) == 0 {
			s.remote.internal = internal
		}
		s.remote.alerts.mu.Lock()
		s.remote.alerts.on = alertsOn
		s.remote.alerts.mu.Unlock()
	}
	s.remote.mu.Unlock()
	return nil
}

// loadRemoteInternal 은 저장해 둔 Docker 내부 주소들을 읽는다.
func loadRemoteInternal(store settingStore) ([]string, error) {
	raw, ok, err := store.GetSetting(remoteInternalSettingKey)
	if err != nil || !ok || raw == "" {
		return nil, err
	}
	var stored []string
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return nil, nil
	}
	return cleanRemoteInternal(stored), nil
}

// cleanRemoteInternal 은 주소 표기를 맞추고 겹치는 것을 뺀다. 최근 것부터 remoteInternalKeep 개만 남긴다.
func cleanRemoteInternal(in []string) []string {
	out := make([]string, 0, min(len(in), remoteInternalKeep))
	for _, raw := range in {
		a, err := netip.ParseAddr(raw)
		if err != nil || a.IsLoopback() || len(out) == remoteInternalKeep {
			continue
		}
		ip := a.Unmap().WithZone("").String()
		dup := false
		for _, have := range out {
			dup = dup || have == ip
		}
		if !dup {
			out = append(out, ip)
		}
	}
	return out
}

// setRemoteInternal 은 포워더가 알려 온 내부 주소를 반영한다. 호스트에서 도는 포워더에는 실제 접속 주소가
// 보이므로 목록을 비운다. 바뀌었으면 저장한다.
func (s *Server) setRemoteInternal(container bool, reported []string) {
	s.remote.mu.Lock()
	next := cleanRemoteInternal(append(append([]string{}, reported...), s.remote.internal...))
	if !container {
		next = nil
	}
	changed := strings.Join(next, ",") != strings.Join(s.remote.internal, ",")
	s.remote.internal = next
	s.remote.mu.Unlock()
	if !changed {
		return
	}
	store := s.remoteStore()
	if store == nil {
		return
	}
	raw, err := json.Marshal(next)
	if err == nil {
		err = store.SetSetting(remoteInternalSettingKey, string(raw))
	}
	if err != nil {
		log.Printf("[remote-access] Docker 내부 주소 기록을 저장하지 못했습니다: %v", err)
	}
}

// coversInternal 은 prefix 가 Docker 내부 주소를 품는지 본다.
func coversInternal(p netip.Prefix, internal []string) bool {
	for _, raw := range internal {
		if a, err := netip.ParseAddr(raw); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// loadRemoteDenied 는 저장해 둔 거부 기록을 읽는다. 형식이 맞지 않으면 빈 기록으로 시작한다.
func loadRemoteDenied(store settingStore) ([]remoteDenied, error) {
	raw, ok, err := store.GetSetting(remoteDeniedSettingKey)
	if err != nil || !ok || raw == "" {
		return nil, err
	}
	var stored []remoteDenied
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return nil, nil
	}
	out := make([]remoteDenied, 0, min(len(stored), remoteDeniedKeep))
	for _, d := range stored {
		a, err := netip.ParseAddr(d.IP)
		if err != nil || d.Count < 1 || len(out) == remoteDeniedKeep {
			continue
		}
		d.IP = a.String()
		out = append(out, d)
	}
	return out, nil
}

func dropAllowedDenied(denied []remoteDenied, prefixes []netip.Prefix) []remoteDenied {
	kept := denied[:0]
	for _, d := range denied {
		if a, err := netip.ParseAddr(d.IP); err != nil || !prefixesContain(prefixes, a) {
			kept = append(kept, d)
		}
	}
	return kept
}

// queueDeniedSaveLocked 는 거부 기록 저장을 예약한다. 이미 예약돼 있으면 그 저장에 함께 실린다.
// s.remote.mu 를 쥔 채로 부른다.
func (s *Server) queueDeniedSaveLocked() {
	if s.remote.deniedSaveQueued || s.remoteStore() == nil {
		return
	}
	s.remote.deniedSaveQueued = true
	time.AfterFunc(remoteDeniedSaveDelay, s.saveRemoteDenied)
}

func (s *Server) saveRemoteDenied() {
	s.remote.mu.Lock()
	s.remote.deniedSaveQueued = false
	denied := append([]remoteDenied{}, s.remote.denied...)
	s.remote.mu.Unlock()
	store := s.remoteStore()
	if store == nil {
		return
	}
	raw, err := json.Marshal(denied)
	if err == nil {
		err = store.SetSetting(remoteDeniedSettingKey, string(raw))
	}
	if err != nil {
		log.Printf("[remote-access] 거부 기록을 저장하지 못했습니다: %v", err)
	}
}

// nextRemoteExpiry 는 가장 먼저 끝나는 기한을 돌려준다. 기한을 둔 항목이 없으면 제로 값이다.
func nextRemoteExpiry(entries []RemoteAccessEntry) time.Time {
	var next time.Time
	for _, e := range entries {
		if e.Expires != nil && (next.IsZero() || e.Expires.Before(next)) {
			next = *e.Expires
		}
	}
	return next
}

// pruneRemoteExpired 는 기한이 지난 항목을 목록에서 지운다. 기한이 된 것이 없으면 읽기 잠금 한 번으로 끝난다.
func (s *Server) pruneRemoteExpired() {
	now := s.remoteNow()
	s.remote.mu.RLock()
	due := !s.remote.nextExpiry.IsZero() && !now.Before(s.remote.nextExpiry)
	s.remote.mu.RUnlock()
	if !due {
		return
	}
	s.remote.mu.Lock()
	entries := make([]RemoteAccessEntry, 0, len(s.remote.entries))
	prefixes := make([]netip.Prefix, 0, len(s.remote.prefixes))
	var gone []string
	for i, e := range s.remote.entries {
		if e.Expires != nil && !e.Expires.After(now) {
			gone = append(gone, e.CIDR)
			continue
		}
		entries = append(entries, e)
		if i < len(s.remote.prefixes) {
			prefixes = append(prefixes, s.remote.prefixes[i])
		}
	}
	s.remote.entries, s.remote.prefixes = entries, prefixes
	s.remote.nextExpiry = nextRemoteExpiry(entries)
	s.remote.mu.Unlock()
	if len(gone) == 0 {
		return
	}
	log.Printf("[remote-access] 기한이 지나 허용 목록에서 지웠습니다: %s", strings.Join(gone, ", "))
	s.recordAccessFrom("", accessViaLocal, "access.expired", strings.Join(gone, ", "), 0)
	store := s.remoteStore()
	if store == nil {
		return
	}
	raw, err := json.Marshal(entries)
	if err == nil {
		err = store.SetSetting(remoteAccessSettingKey, string(raw))
	}
	if err != nil {
		log.Printf("[remote-access] 기한이 지난 항목을 지운 목록을 저장하지 못했습니다: %v", err)
	}
}

func (s *Server) setRemoteAccess(entries []RemoteAccessEntry, prefixes []netip.Prefix) {
	s.remote.mu.Lock()
	s.remote.entries, s.remote.prefixes, s.remote.loaded = entries, prefixes, true
	s.remote.nextExpiry = nextRemoteExpiry(entries)
	// 방금 허용한 주소는 거부 기록에서 지운다.
	before := len(s.remote.denied)
	s.remote.denied = dropAllowedDenied(s.remote.denied, prefixes)
	if len(s.remote.denied) != before {
		s.queueDeniedSaveLocked()
	}
	s.remote.mu.Unlock()
}

func prefixesContain(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Server) remoteAllowed(a netip.Addr) bool {
	if a.IsLoopback() {
		return true
	}
	_ = s.loadRemoteAccess() // 읽지 못했으면 목록이 비어 있어 거부된다
	s.pruneRemoteExpired()
	s.remote.mu.RLock()
	defer s.remote.mu.RUnlock()
	return prefixesContain(s.remote.prefixes, a)
}

// noteRemoteDenied 는 거부한 주소를 관리 화면에 보여 줄 수 있게 남긴다. 같은 주소의 로그는 1분에
// 한 번만 쓴다.
func (s *Server) noteRemoteDenied(a netip.Addr) {
	now := s.remoteNow()
	ip := a.String()
	s.remote.mu.Lock()
	entry := remoteDenied{IP: ip}
	rest := make([]remoteDenied, 0, len(s.remote.denied)+1)
	for _, d := range s.remote.denied {
		if d.IP == ip {
			entry = d
			continue
		}
		rest = append(rest, d)
	}
	entry.Count++
	entry.LastAt = now
	if now.Sub(entry.logged) >= remoteDeniedLogEvery {
		entry.logged = now
		log.Printf("[remote-access] 허용 목록에 없는 주소의 접속을 거부했습니다: %s", ip)
	}
	s.remote.denied = append([]remoteDenied{entry}, rest...)
	if len(s.remote.denied) > remoteDeniedKeep {
		s.remote.denied = s.remote.denied[:remoteDeniedKeep]
	}
	s.queueDeniedSaveLocked()
	s.remote.mu.Unlock()
	s.alertAccess(accessAlertDenied, ip, "")
}

// noteRemoteAllowed 는 허용돼 통과한 원격 주소를 남긴다. 같은 주소는 1초에 한 번만 고쳐 쓴다.
func (s *Server) noteRemoteAllowed(a netip.Addr) {
	now := s.remoteNow()
	ip := a.String()
	s.remote.mu.RLock()
	fresh := s.remote.lastRemoteIP == ip && now.Sub(s.remote.lastRemoteAt) < time.Second
	s.remote.mu.RUnlock()
	if fresh {
		return
	}
	s.remote.mu.Lock()
	s.remote.lastRemoteIP, s.remote.lastRemoteAt = ip, now
	s.remote.mu.Unlock()
}

// forwarderHeartbeat 는 포워더가 알려 온 상태를 받는다. 호스트의 포워더만 보낼 수 있도록 루프백에서
// 온 것만 받는다. 화면에 보여 줄 정보일 뿐, 누구를 통과시킬지에는 쓰지 않는다.
func (s *Server) forwarderHeartbeat(w http.ResponseWriter, r *http.Request, a netip.Addr) {
	if !a.IsLoopback() || r.Method != http.MethodPost {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	var req struct {
		TLS         bool     `json:"tls"`
		Port        int      `json:"port"`
		Container   bool     `json:"container"`
		Masked      bool     `json:"masked"`
		CertExpires int64    `json:"cert_expires"`
		Internal    []string `json:"internal"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || req.Port < 1 || req.Port > 65535 {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	fwd := remoteForwarder{seenAt: s.remoteNow(), tls: req.TLS, port: req.Port, container: req.Container, masked: req.Masked}
	if req.CertExpires > 0 {
		fwd.certExpires = time.Unix(req.CertExpires, 0).UTC()
	}
	_ = s.loadRemoteAccess()
	s.remote.mu.Lock()
	s.remote.forwarder = fwd
	s.remote.mu.Unlock()
	s.setRemoteInternal(req.Container, req.Internal)
	w.WriteHeader(http.StatusNoContent)
}

// RemoteAccessHandler 는 원격 접속 리스너에 거는 문지기다. 허용되지 않은 주소에는 화면도 API 도
// 내주지 않는다.
func (s *Server) RemoteAccessHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		a := ap.Addr().Unmap().WithZone("")
		if !s.remoteAllowed(a) {
			s.noteRemoteDenied(a)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, "접속이 허용되지 않은 주소입니다: %s\n관리자에게 이 주소의 접속 허용을 요청하세요.\n", a)
			return
		}
		if r.URL.Path == remoteForwarderPath {
			s.forwarderHeartbeat(w, r, a)
			return
		}
		if !a.IsLoopback() {
			s.noteRemoteAllowed(a)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), remoteClientKey{}, a)))
	})
}

// remoteAccessLoaded 는 저장된 목록을 읽었는지 본다. 읽지 못했으면 오류로 답한다.
func (s *Server) remoteAccessLoaded(w http.ResponseWriter) bool {
	if err := s.loadRemoteAccess(); err != nil {
		writeErr(w, 500, remoteErrRead)
		return false
	}
	return true
}

// GET /api/remote-access
func (s *Server) remoteAccessGet(w http.ResponseWriter, r *http.Request) {
	if !s.remoteAccessLoaded(w) {
		return
	}
	channels, err := s.accessAlertChannels(r.Context())
	if err != nil {
		writeErr(w, 500, remoteErrRead)
		return
	}
	s.pruneRemoteExpired()
	s.remote.mu.RLock()
	internal := append([]string{}, s.remote.internal...)
	// internal 표시는 보여 주기만 한다. 저장하는 목록(RemoteAccessEntry)에는 넣지 않는다.
	type entryView struct {
		RemoteAccessEntry
		Internal bool `json:"internal"`
	}
	entries := make([]entryView, 0, len(s.remote.entries))
	for i, e := range s.remote.entries {
		entries = append(entries, entryView{e, i < len(s.remote.prefixes) && coversInternal(s.remote.prefixes[i], internal)})
	}
	type deniedView struct {
		remoteDenied
		Internal bool `json:"internal"`
	}
	denied := make([]deniedView, 0, len(s.remote.denied))
	for _, d := range s.remote.denied {
		known := false
		for _, ip := range internal {
			known = known || ip == d.IP
		}
		denied = append(denied, deniedView{d, known})
	}
	listen := s.remote.listen
	fwd := s.remote.forwarder
	lastIP, lastAt := s.remote.lastRemoteIP, s.remote.lastRemoteAt
	s.remote.mu.RUnlock()
	s.remote.alerts.mu.Lock()
	alertsOn := s.remote.alerts.on
	s.remote.alerts.mu.Unlock()
	forwarder := map[string]any{"active": false, "tls": false, "port": 0, "seen_at": nil, "container": false, "masked": false, "cert_expires": nil}
	if !fwd.certExpires.IsZero() {
		forwarder["cert_expires"] = fwd.certExpires
	}
	if !fwd.seenAt.IsZero() {
		forwarder["seen_at"] = fwd.seenAt
		forwarder["tls"], forwarder["port"] = fwd.tls, fwd.port
		forwarder["container"], forwarder["masked"] = fwd.container, fwd.masked
		forwarder["active"] = s.remoteNow().Sub(fwd.seenAt) < remoteForwarderAlive
	}
	var lastRemote any
	if lastIP != "" {
		lastRemote = map[string]any{"ip": lastIP, "at": lastAt}
	}
	out := map[string]any{
		"listener":    listen != "",
		"entries":     entries,
		"denied":      denied,
		"client_ip":   "",
		"forwarder":   forwarder,
		"last_remote": lastRemote,
		"internal":    internal,
		"alerts":      map[string]any{"enabled": alertsOn, "channels": channels},
	}
	if a, ok := remoteClient(r); ok {
		out["client_ip"] = a.String()
	}
	writeJSON(w, 200, out)
}

// PUT /api/remote-access — 목록 전체를 바꾼다.
func (s *Server) remoteAccessPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Entries []RemoteAccessEntry `json:"entries"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, remoteErrBadRequest)
		return
	}
	entries, prefixes, err := normalizeRemoteEntriesAt(req.Entries, s.remoteNow())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 원격으로 접속한 관리자가 자기 주소를 빼면 저장하자마자 접속이 끊긴다.
	if a, ok := remoteClient(r); ok && !a.IsLoopback() && !prefixesContain(prefixes, a) {
		writeErr(w, 409, fmt.Sprintf("지금 접속 중인 주소(%s)가 목록에서 빠집니다. 이 주소는 서버가 있는 기기에서 접속해 지워 주세요", a))
		return
	}
	pg := s.pg(w)
	if pg == nil || !s.remoteAccessLoaded(w) {
		return
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		writeErr(w, 500, remoteErrSave+err.Error())
		return
	}
	if err := pg.SetSetting(remoteAccessSettingKey, string(raw)); err != nil {
		writeErr(w, 500, remoteErrSave+err.Error())
		return
	}
	s.remote.mu.RLock()
	before := append([]RemoteAccessEntry{}, s.remote.entries...)
	s.remote.mu.RUnlock()
	s.setRemoteAccess(entries, prefixes)
	log.Printf("[remote-access] 허용 목록을 바꿨습니다: %d개", len(entries))
	if change := describeRemoteChange(before, entries); change != "" {
		s.recordAccess(r, "access.update", change, 200)
	}
	s.remoteAccessGet(w, r)
}

// DELETE /api/remote-access/denied — 거부 기록을 비운다.
func (s *Server) remoteAccessClearDenied(w http.ResponseWriter, r *http.Request) {
	if !s.remoteAccessLoaded(w) {
		return
	}
	s.remote.mu.Lock()
	s.remote.denied = nil
	s.remote.mu.Unlock()
	s.saveRemoteDenied()
	s.recordAccess(r, "access.denied_clear", "", 200)
	s.remoteAccessGet(w, r)
}

// describeRemoteChange 는 허용 목록이 어떻게 바뀌었는지 접속 기록에 남길 글로 만든다.
func describeRemoteChange(before, after []RemoteAccessEntry) string {
	label := func(e RemoteAccessEntry) string {
		out := e.CIDR
		if e.Note != "" {
			out += "(" + e.Note + ")"
		}
		if e.Expires != nil {
			out += " ~" + e.Expires.Local().Format("2006-01-02 15:04 MST")
		}
		return out
	}
	same := func(a, b RemoteAccessEntry) bool {
		return a.Note == b.Note && (a.Expires == nil) == (b.Expires == nil) && (a.Expires == nil || a.Expires.Equal(*b.Expires))
	}
	old := map[string]RemoteAccessEntry{}
	for _, e := range before {
		old[e.CIDR] = e
	}
	var parts []string
	for _, e := range after {
		prev, had := old[e.CIDR]
		delete(old, e.CIDR)
		switch {
		case !had:
			parts = append(parts, "추가 "+label(e))
		case !same(prev, e):
			parts = append(parts, "수정 "+label(e))
		}
	}
	for _, e := range before {
		if _, gone := old[e.CIDR]; gone {
			parts = append(parts, "삭제 "+e.CIDR)
		}
	}
	return strings.Join(parts, " · ")
}
