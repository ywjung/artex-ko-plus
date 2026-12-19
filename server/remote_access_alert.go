package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// 접속 보안 알림.
//
// 허용 목록에 없는 주소가 접속을 시도하거나 로그인 실패가 이어져 잠기면 「알림 발송」에 등록한 채널로
// 알린다. 관리 화면을 열어 보지 않아도 알 수 있게 하려는 것이다. 기본은 꺼져 있고 「접속 허용 IP」
// 화면에서 켠다. 취약점 알림용 채널에 예고 없이 다른 종류의 글이 올라가지 않게 하기 위해서다.
//
// 알림이 쏟아지지 않도록 같은 주소의 같은 일은 한 시간에 한 번, 전체는 한 시간에 열 번까지만 보낸다.
const (
	remoteAlertSettingKey  = "remote_access_alerts"
	accessAlertRepeat      = time.Hour
	accessAlertMaxPerHour  = 10
	accessAlertSendTimeout = 30 * time.Second

	accessAlertDenied = "denied"
	accessAlertLocked = "locked"
)

type accessAlerts struct {
	mu     sync.Mutex
	on     bool
	sent   map[string]time.Time // 주소·종류별 마지막으로 알린 시각
	recent []time.Time          // 최근 한 시간에 알린 시각들
	send   func(notify.Message) // 테스트에서 바꾼다
}

// allow 는 지금 이 알림을 보내도 되는지 정하고, 된다면 보낸 것으로 기록한다.
func (a *accessAlerts) allow(key string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.on {
		return false
	}
	for k, at := range a.sent {
		if now.Sub(at) >= accessAlertRepeat {
			delete(a.sent, k)
		}
	}
	kept := a.recent[:0]
	for _, at := range a.recent {
		if now.Sub(at) < time.Hour {
			kept = append(kept, at)
		}
	}
	a.recent = kept
	if _, ok := a.sent[key]; ok || len(a.recent) >= accessAlertMaxPerHour {
		return false
	}
	if a.sent == nil {
		a.sent = map[string]time.Time{}
	}
	a.sent[key] = now
	a.recent = append(a.recent, now)
	return true
}

func accessAlertMessage(kind, addr, detail, baseURL string) notify.Message {
	item := notify.Item{VulnClass: "접속 보안", Assets: []string{addr}}
	switch kind {
	case accessAlertLocked:
		item.Name = "로그인 시도 잠금"
		item.Severity = "high"
		item.Summary = fmt.Sprintf("%s 에서 로그인 실패가 이어져 %s 동안 시도를 막았습니다. 본인이 한 일이 아니라면 비밀번호를 바꾸고 접속 허용 목록을 확인하세요.", addr, detail)
	default:
		item.Name = "허용 목록에 없는 주소의 접속 시도"
		item.Severity = "medium"
		item.Summary = fmt.Sprintf("%s 에서 원격 접속을 시도해 거부했습니다. 아는 기기라면 시스템 → 접속 허용 IP 에서 허용하세요. 같은 주소는 한 시간에 한 번만 알립니다.", addr)
	}
	if baseURL != "" {
		item.DetailURL = baseURL + "/system/access/"
	}
	return notify.Message{Items: []notify.Item{item}, HomeURL: baseURL}
}

// alertAccess 는 접속 보안 알림을 보낸다. 요청을 처리하는 흐름을 붙잡지 않도록 따로 보낸다.
func (s *Server) alertAccess(kind, addr, detail string) {
	s.loadRemoteAccess() // 켜 둔 설정을 아직 읽지 않았을 수 있다(기본 리스너의 로그인 잠금)
	if !s.remote.alerts.allow(kind+" "+addr, s.remoteNow()) {
		return
	}
	if send := s.remote.alerts.send; send != nil {
		send(accessAlertMessage(kind, addr, detail, ""))
		return
	}
	go s.sendAccessAlert(kind, addr, detail)
}

func (s *Server) sendAccessAlert(kind, addr, detail string) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	if !pg.GetBool(settingNotifyEnabled, true) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), accessAlertSendTimeout)
	defer cancel()
	channels, err := pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[remote-access] 알림 채널을 읽지 못했습니다: %v", err)
		return
	}
	msg := accessAlertMessage(kind, addr, detail, s.notifierBaseURL(pg))
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		channel, ok := notify.Get(ch.Kind)
		if !ok {
			continue
		}
		cfg := map[string]any{}
		if len(ch.Config) > 0 {
			_ = json.Unmarshal(ch.Config, &cfg)
		}
		if channel.Validate(cfg) != nil {
			continue
		}
		if _, err := channel.Send(ctx, cfg, msg); err != nil {
			log.Printf("[remote-access] 접속 보안 알림을 보내지 못했습니다 channel=%d: %v", ch.ID, err)
		}
	}
}

// accessAlertChannels 는 알림을 받을 수 있는 채널 수다. 화면이 「채널이 없다」를 알려 주는 데 쓴다.
func (s *Server) accessAlertChannels(ctx context.Context) int {
	if s.m == nil || s.m.pg == nil || !s.m.pg.GetBool(settingNotifyEnabled, true) {
		return 0
	}
	channels, err := s.m.pg.ListNotificationChannels(ctx)
	if err != nil {
		return 0
	}
	n := 0
	for _, ch := range channels {
		if ch.IsEnabled() {
			n++
		}
	}
	return n
}

// PUT /api/remote-access/alerts — 접속 보안 알림을 켜거나 끈다.
func (s *Server) remoteAccessSetAlerts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil || req.Enabled == nil {
		writeErr(w, 400, remoteErrBadRequest)
		return
	}
	s.loadRemoteAccess()
	store := s.remoteStore()
	if store == nil {
		writeErr(w, 503, remoteErrSave+"저장소를 쓸 수 없습니다")
		return
	}
	value := "false"
	if *req.Enabled {
		value = "true"
	}
	if err := store.SetSetting(remoteAlertSettingKey, value); err != nil {
		writeErr(w, 500, remoteErrSave+err.Error())
		return
	}
	s.remote.alerts.mu.Lock()
	s.remote.alerts.on = *req.Enabled
	s.remote.alerts.mu.Unlock()
	log.Printf("[remote-access] 접속 보안 알림: %s", value)
	s.remoteAccessGet(w, r)
}
