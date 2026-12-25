package server

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNormalizeRemoteEntries(t *testing.T) {
	entries, prefixes, err := normalizeRemoteEntries([]RemoteAccessEntry{
		{CIDR: " 192.168.50.7 ", Note: " 노트북 "},
		{CIDR: "10.1.2.3/8"},
		{CIDR: "10.0.0.0/8", Note: "같은 범위"},
		{CIDR: "::ffff:192.168.50.8"},
		{CIDR: "fd00::1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.168.50.7/32", "10.0.0.0/8", "192.168.50.8/32", "fd00::1/128"}
	if len(entries) != len(want) || len(prefixes) != len(want) {
		t.Fatalf("entries = %+v, want %v", entries, want)
	}
	for i, w := range want {
		if entries[i].CIDR != w {
			t.Errorf("entries[%d] = %q, want %q", i, entries[i].CIDR, w)
		}
	}
	if entries[0].Note != "노트북" {
		t.Errorf("note = %q", entries[0].Note)
	}

	for _, bad := range []string{"", "juice-shop", "192.168.1.300", "0.0.0.0/0", "::/0", "10.0.0.0/33", "fe80::1%en0", "::ffff:10.0.0.0/104"} {
		if _, _, err := normalizeRemoteEntries([]RemoteAccessEntry{{CIDR: bad}}); err == nil {
			t.Errorf("%q: 오류가 나야 합니다", bad)
		}
	}
	if _, _, err := normalizeRemoteEntries([]RemoteAccessEntry{{CIDR: "10.0.0.1", Note: strings.Repeat("가", remoteAccessMaxNote+1)}}); err == nil {
		t.Error("긴 메모는 거부해야 합니다")
	}
	if _, _, err := normalizeRemoteEntries(make([]RemoteAccessEntry, remoteAccessMaxEntries+1)); err == nil {
		t.Error("개수 한도를 넘으면 거부해야 합니다")
	}
}

func remoteTestServer(t *testing.T, cidrs ...string) (*Server, http.Handler) {
	t.Helper()
	s := &Server{m: &Manager{}}
	in := make([]RemoteAccessEntry, len(cidrs))
	for i, c := range cidrs {
		in[i].CIDR = c
	}
	entries, prefixes, err := normalizeRemoteEntries(in)
	if err != nil {
		t.Fatal(err)
	}
	s.setRemoteAccess(entries, prefixes)
	inner := http.NewServeMux()
	inner.HandleFunc("GET /api/remote-access", s.remoteAccessGet)
	inner.HandleFunc("PUT /api/remote-access", s.remoteAccessPut)
	inner.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	return s, s.RemoteAccessHandler(inner)
}

func TestRemoteAccessHandlerAllowsOnlyListedAddresses(t *testing.T) {
	s, h := remoteTestServer(t, "192.168.50.7", "10.20.0.0/16")
	cases := []struct {
		remote string
		code   int
	}{
		{"192.168.50.7:51000", 200},
		{"10.20.3.4:51000", 200},
		{"127.0.0.1:51000", 200},
		{"[::1]:51000", 200},
		{"[::ffff:192.168.50.7]:51000", 200},
		{"192.168.50.8:51000", 403},
		{"10.21.0.1:51000", 403},
		{"[fd00::1]:51000", 403},
		{"not-an-address", 403},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("%s: code = %d, want %d", c.remote, w.Code, c.code)
		}
		if c.code == 403 && strings.Contains(w.Body.String(), "ok") {
			t.Errorf("%s: 거부한 요청에 본문을 내줬습니다", c.remote)
		}
	}

	// 거부한 주소는 최근 것이 앞에 오도록 한 번씩만 남는다.
	for i := 0; i < 2; i++ {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "192.168.50.8:52000"
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	s.remote.mu.RLock()
	denied := append([]remoteDenied{}, s.remote.denied...)
	s.remote.mu.RUnlock()
	if len(denied) != 3 || denied[0].IP != "192.168.50.8" || denied[0].Count != 3 {
		t.Fatalf("denied = %+v", denied)
	}

	// 허용 목록에 넣으면 거부 기록에서 빠진다.
	entries, prefixes, _ := normalizeRemoteEntries([]RemoteAccessEntry{{CIDR: "192.168.50.0/24"}})
	s.setRemoteAccess(entries, prefixes)
	s.remote.mu.RLock()
	defer s.remote.mu.RUnlock()
	for _, d := range s.remote.denied {
		if d.IP == "192.168.50.8" {
			t.Errorf("허용한 주소가 거부 기록에 남았습니다: %+v", s.remote.denied)
		}
	}
}

func TestRemoteAccessDeniedListIsBounded(t *testing.T) {
	s, h := remoteTestServer(t)
	for i := 0; i < remoteDeniedKeep+15; i++ {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = fmt.Sprintf("172.30.0.%d:40000", i+1)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	s.remote.mu.RLock()
	defer s.remote.mu.RUnlock()
	if len(s.remote.denied) != remoteDeniedKeep {
		t.Fatalf("len(denied) = %d, want %d", len(s.remote.denied), remoteDeniedKeep)
	}
}

func TestRemoteAccessGetReportsClientOnlyOnRemoteListener(t *testing.T) {
	s, h := remoteTestServer(t, "192.168.50.7")
	s.SetRemoteAccessListen(":8789")

	r := httptest.NewRequest("GET", "/api/remote-access", nil)
	r.RemoteAddr = "192.168.50.7:51000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if body := w.Body.String(); !strings.Contains(body, `"client_ip":"192.168.50.7"`) || !strings.Contains(body, `"listener":true`) {
		t.Errorf("원격 리스너 응답: %s", body)
	}

	// 기본 리스너로 온 요청은 문지기를 거치지 않으므로 접속 주소를 알 수 없다.
	w = httptest.NewRecorder()
	s.remoteAccessGet(w, httptest.NewRequest("GET", "/api/remote-access", nil))
	if body := w.Body.String(); !strings.Contains(body, `"client_ip":""`) {
		t.Errorf("기본 리스너 응답: %s", body)
	}
}

// unreadSetting 은 key 만 읽지 못하는 저장소다.
type unreadSetting struct {
	*fakeSettings
	key string
}

func (u *unreadSetting) GetSetting(key string) (string, bool, error) {
	if key == u.key {
		return "", false, errors.New("db down")
	}
	return u.fakeSettings.GetSetting(key)
}

// 읽지 못한 동안 빈 목록을 보여 주면, 거기에 하나를 더해 저장하는 것만으로 저장된 목록이 사라진다.
func TestRemoteAccessSaysWhenTheListCannotBeRead(t *testing.T) {
	const denied = `[{"ip":"192.168.50.9","count":3}]`
	for _, key := range []string{remoteAccessSettingKey, remoteDeniedSettingKey, remoteInternalSettingKey, remoteAlertSettingKey} {
		store := &unreadSetting{&fakeSettings{values: map[string]string{
			remoteAccessSettingKey: `[{"cidr":"192.168.50.7/32"}]`,
			remoteDeniedSettingKey: denied,
		}}, key}
		s := &Server{}
		s.remote.store = store
		ask := func(handle http.HandlerFunc, body string) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			handle(w, httptest.NewRequest("GET", "/api/remote-access", strings.NewReader(body)))
			return w
		}
		for name, w := range map[string]*httptest.ResponseRecorder{
			"보기":        ask(s.remoteAccessGet, ""),
			"거부 기록 비우기": ask(s.remoteAccessClearDenied, ""),
			"알림 켜기":     ask(s.remoteAccessSetAlerts, `{"enabled":true}`),
		} {
			if w.Code != 500 || !strings.Contains(w.Body.String(), remoteErrRead) {
				t.Errorf("%s 를 읽지 못함, %s: code = %d, body = %s", key, name, w.Code, w.Body)
			}
		}
		if s.remoteAllowed(netip.MustParseAddr("192.168.50.7")) {
			t.Errorf("%s 를 읽지 못한 동안 접속을 허용했습니다", key)
		}
		if got := store.saved(remoteDeniedSettingKey); got != denied {
			t.Errorf("%s 를 읽지 못한 동안 저장된 거부 기록이 바뀌었습니다: %s", key, got)
		}

		store.key = "" // 다시 읽힌다
		if w := ask(s.remoteAccessGet, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "192.168.50.7/32") || !strings.Contains(w.Body.String(), "192.168.50.9") {
			t.Errorf("%s 가 다시 읽힌 뒤: code = %d, body = %s", key, w.Code, w.Body)
		}
		if !s.remoteAllowed(netip.MustParseAddr("192.168.50.7")) {
			t.Errorf("%s 가 다시 읽힌 뒤에도 접속을 막았습니다", key)
		}
	}
}

// 원격으로 접속한 관리자가 자기 주소를 빼려 하면 저장하기 전에 막는다.
func TestRemoteAccessPutRefusesLockingOutTheCaller(t *testing.T) {
	_, h := remoteTestServer(t, "192.168.50.7", "192.168.50.8")
	put := func(remote, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("PUT", "/api/remote-access", strings.NewReader(body))
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := put("192.168.50.7:51000", `{"entries":[{"cidr":"192.168.50.8"}]}`); w.Code != 409 || !strings.Contains(w.Body.String(), "192.168.50.7") {
		t.Errorf("자기 주소를 뺀 요청: code = %d, body = %s", w.Code, w.Body.String())
	}
	if w := put("192.168.50.7:51000", `{"entries":[{"cidr":"0.0.0.0/0"}]}`); w.Code != 400 {
		t.Errorf("잘못된 목록: code = %d", w.Code)
	}
	// 자기 주소가 남는 요청과 서버가 있는 기기에서 온 요청은 검사를 통과해 저장 단계까지 간다.
	// 이 테스트에는 저장소가 없으므로 503 이 그 표시다.
	if w := put("192.168.50.7:51000", `{"entries":[{"cidr":"192.168.50.0/24"}]}`); w.Code != 503 {
		t.Errorf("자기 주소가 남는 요청: code = %d", w.Code)
	}
	if w := put("127.0.0.1:51000", `{"entries":[]}`); w.Code != 503 {
		t.Errorf("루프백 요청: code = %d", w.Code)
	}
}

func TestParseProxyHeader(t *testing.T) {
	a, err := parseProxyHeader("PROXY TCP4 192.168.50.7 192.168.50.45 51234 8790\r\n")
	if err != nil || a.String() != "192.168.50.7:51234" {
		t.Fatalf("addr = %v, err = %v", a, err)
	}
	if a, err := parseProxyHeader("PROXY TCP6 fd00::7 fd00::1 51234 8790\r\n"); err != nil || a.String() != "[fd00::7]:51234" {
		t.Fatalf("addr = %v, err = %v", a, err)
	}
	for _, bad := range []string{
		"GET / HTTP/1.1\r\n",
		"PROXY UNKNOWN\r\n",
		"PROXY TCP4 192.168.50.7 192.168.50.45 51234 8790\n",
		"PROXY TCP4 host 192.168.50.45 51234 8790\r\n",
		"PROXY TCP4 fd00::7 192.168.50.45 51234 8790\r\n",
		"PROXY TCP6 192.168.50.7 192.168.50.45 51234 8790\r\n",
		"PROXY TCP4 192.168.50.7 192.168.50.45 99999 8790\r\n",
		"PROXY TCP4 192.168.50.7 192.168.50.45 51234\r\n",
	} {
		if _, err := parseProxyHeader(bad); err == nil {
			t.Errorf("%q: 오류가 나야 합니다", bad)
		}
	}
}

// 실제 연결로 확인한다: 헤더가 알려 준 주소로 허용 여부가 갈리고, 헤더가 없는 연결은 응답 없이 끊긴다.
func TestProxyProtocolListenerFeedsRemoteAccess(t *testing.T) {
	_, h := remoteTestServer(t, "192.168.50.7")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(NewProxyProtocolListener(ln))
	defer srv.Close()

	send := func(first string) (int, error) {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "%sGET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n", first)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}

	if code, err := send("PROXY TCP4 192.168.50.7 192.168.50.45 51234 8790\r\n"); err != nil || code != 200 {
		t.Errorf("허용 주소: code = %d, err = %v", code, err)
	}
	if code, err := send("PROXY TCP4 192.168.50.99 192.168.50.45 51234 8790\r\n"); err != nil || code != 403 {
		t.Errorf("목록에 없는 주소: code = %d, err = %v", code, err)
	}
	// 헤더 없이 바로 HTTP 를 보내면(포워더를 거치지 않은 연결) 루프백에서 왔더라도 응답하지 않는다.
	if code, err := send(""); err == nil {
		t.Errorf("헤더 없는 연결에 응답했습니다: code = %d", code)
	}
}
