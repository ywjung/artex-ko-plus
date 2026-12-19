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
	remoteAccessSettingKey = "remote_access_allowlist"
	remoteAccessMaxEntries = 64
	remoteAccessMaxNote    = 80
	remoteDeniedKeep       = 20
	remoteDeniedLogEvery   = time.Minute
)

const (
	remoteErrBadRequest = "요청 형식이 올바르지 않습니다"
	remoteErrSave       = "허용 목록을 저장하지 못했습니다: "
)

// RemoteAccessEntry 는 접속을 허용할 주소 하나다. CIDR 은 단일 주소도 접두사 길이를 붙여 저장한다.
type RemoteAccessEntry struct {
	CIDR string `json:"cidr"`
	Note string `json:"note"`
}

type remoteDenied struct {
	IP     string    `json:"ip"`
	Count  int       `json:"count"`
	LastAt time.Time `json:"last_at"`
	logged time.Time
}

type remoteAccess struct {
	mu       sync.RWMutex
	loaded   bool
	listen   string // 비어 있으면 원격 접속 리스너가 꺼져 있다
	entries  []RemoteAccessEntry
	prefixes []netip.Prefix
	denied   []remoteDenied // 최근 것이 앞
}

type remoteClientKey struct{}

// remoteClient 는 요청이 원격 접속 리스너로 들어왔을 때의 접속 주소다.
func remoteClient(r *http.Request) (netip.Addr, bool) {
	a, ok := r.Context().Value(remoteClientKey{}).(netip.Addr)
	return a, ok
}

// normalizeRemoteEntries 는 입력을 검증하고 표준 표기로 바꾼다. 같은 범위는 한 번만 남긴다.
func normalizeRemoteEntries(in []RemoteAccessEntry) ([]RemoteAccessEntry, []netip.Prefix, error) {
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
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, RemoteAccessEntry{CIDR: p.String(), Note: note})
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

// loadRemoteAccess 는 저장된 목록을 처음 한 번 읽는다. 읽지 못하면 빈 목록(모두 거부)으로 둔다.
func (s *Server) loadRemoteAccess() {
	s.remote.mu.RLock()
	loaded := s.remote.loaded
	s.remote.mu.RUnlock()
	if loaded {
		return
	}
	var entries []RemoteAccessEntry
	var prefixes []netip.Prefix
	if s.m != nil && s.m.pg != nil {
		raw, ok, err := s.m.pg.GetSetting(remoteAccessSettingKey)
		if err != nil {
			log.Printf("[remote-access] 허용 목록을 읽지 못했습니다: %v", err)
			return // 다음 요청에서 다시 읽는다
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
	}
	s.remote.mu.Unlock()
}

func (s *Server) setRemoteAccess(entries []RemoteAccessEntry, prefixes []netip.Prefix) {
	s.remote.mu.Lock()
	s.remote.entries, s.remote.prefixes, s.remote.loaded = entries, prefixes, true
	// 방금 허용한 주소는 거부 기록에서 지운다.
	kept := s.remote.denied[:0]
	for _, d := range s.remote.denied {
		if a, err := netip.ParseAddr(d.IP); err != nil || !prefixesContain(prefixes, a) {
			kept = append(kept, d)
		}
	}
	s.remote.denied = kept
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
	s.loadRemoteAccess()
	s.remote.mu.RLock()
	defer s.remote.mu.RUnlock()
	return prefixesContain(s.remote.prefixes, a)
}

// noteRemoteDenied 는 거부한 주소를 관리 화면에 보여 줄 수 있게 남긴다. 같은 주소의 로그는 1분에
// 한 번만 쓴다.
func (s *Server) noteRemoteDenied(a netip.Addr) {
	now := time.Now()
	ip := a.String()
	s.remote.mu.Lock()
	defer s.remote.mu.Unlock()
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
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), remoteClientKey{}, a)))
	})
}

// GET /api/remote-access
func (s *Server) remoteAccessGet(w http.ResponseWriter, r *http.Request) {
	s.loadRemoteAccess()
	s.remote.mu.RLock()
	entries := append([]RemoteAccessEntry{}, s.remote.entries...)
	denied := append([]remoteDenied{}, s.remote.denied...)
	listen := s.remote.listen
	s.remote.mu.RUnlock()
	out := map[string]any{
		"listener":  listen != "",
		"entries":   entries,
		"denied":    denied,
		"client_ip": "",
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
	entries, prefixes, err := normalizeRemoteEntries(req.Entries)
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
	if pg == nil {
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
	s.setRemoteAccess(entries, prefixes)
	log.Printf("[remote-access] 허용 목록을 바꿨습니다: %d개", len(entries))
	s.remoteAccessGet(w, r)
}
