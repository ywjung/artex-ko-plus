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
	item := notify.Item{Kind: notify.EventAccessAlert, VulnClass: "접속 보안", Assets: []string{addr}, DetailPath: accessAlertPath}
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
		item.DetailURL = baseURL + accessAlertPath
	}
	return notify.Message{Items: []notify.Item{item}, HomeURL: baseURL}
}

// accessAlertPath is the screen an access alert links to: the allow list.
const accessAlertPath = "/system/access/"

// alertAccess 는 접속 보안 알림을 보낸다. 요청을 처리하는 흐름을 붙잡지 않도록 따로 보낸다.
func (s *Server) alertAccess(kind, addr, detail string) {
	_ = s.loadRemoteAccess() // 켜 둔 설정을 아직 읽지 않았을 수 있다(기본 리스너의 로그인 잠금)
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
	ctx, cancel := context.WithTimeout(context.Background(), accessAlertSendTimeout)
	defer cancel()
	s.deliverAccessAlert(ctx, func(baseURL string) notify.Message {
		return accessAlertMessage(kind, addr, detail, baseURL)
	})
}

// accessAlertResult 는 채널 하나에 보낸 결과다.
type accessAlertResult struct {
	Channel string `json:"channel"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// deliverAccessAlert 는 사용 중인 채널마다 알림을 보내고 채널별 결과를 돌려준다. 「알림 발송」 전체가
// 꺼져 있거나 채널이 없으면 빈 결과다.
func (s *Server) deliverAccessAlert(ctx context.Context, build func(baseURL string) notify.Message) []accessAlertResult {
	pg := s.m.pg
	if !pg.GetBool(settingNotifyEnabled, true) {
		return nil
	}
	channels, err := pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[remote-access] 알림 채널을 읽지 못했습니다: %v", err)
		return nil
	}
	msg := build(s.notifierBaseURL(pg))
	var out []accessAlertResult
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		res := accessAlertResult{Channel: ch.Name}
		cfg := map[string]any{}
		if len(ch.Config) > 0 {
			_ = json.Unmarshal(ch.Config, &cfg)
		}
		channel, ok := notify.Get(ch.Kind)
		switch {
		case !ok:
			res.Error = "지원하지 않는 채널 종류입니다"
		case channel.Validate(cfg) != nil:
			res.Error = "채널 설정이 올바르지 않습니다"
		default:
			if _, err := channel.Send(ctx, cfg, msg); err != nil {
				res.Error = err.Error()
				log.Printf("[remote-access] 접속 보안 알림을 보내지 못했습니다 channel=%d: %v", ch.ID, err)
			} else {
				res.OK = true
			}
		}
		out = append(out, res)
	}
	return out
}

// POST /api/remote-access/alerts/test — 사용 중인 채널로 시험 알림을 보낸다. 스위치가 꺼져 있어도 보낸다.
// 실제로 거부당해 보지 않고도 알림이 도착하는지 확인하려는 것이다.
func (s *Server) remoteAccessTestAlert(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), accessAlertSendTimeout)
	defer cancel()
	results := s.deliverAccessAlert(ctx, func(baseURL string) notify.Message {
		item := notify.Item{
			Kind:       notify.EventAccessAlert,
			DetailPath: accessAlertPath,
			Name:       "접속 보안 알림 시험",
			VulnClass:  "접속 보안",
			Severity:   "low",
			Summary:    "「접속 허용 IP」 화면에서 보낸 시험 알림입니다. 이 글이 보이면 허용 목록에 없는 주소의 접속 시도와 로그인 잠금도 이 채널로 도착합니다.",
		}
		if baseURL != "" {
			item.DetailURL = baseURL + accessAlertPath
		}
		return notify.Message{Items: []notify.Item{item}, HomeURL: baseURL}
	})
	sent := 0
	for _, res := range results {
		if res.OK {
			sent++
		}
	}
	if results == nil {
		results = []accessAlertResult{}
	}
	s.recordAccess(r, "access.alert_test", fmt.Sprintf("%d/%d", sent, len(results)), 200)
	writeJSON(w, 200, map[string]any{"sent": sent, "results": results})
}

// accessAlertChannels 는 알림을 받을 수 있는 채널 수다. 화면이 「채널이 없다」를 알려 주는 데 쓴다.
func (s *Server) accessAlertChannels(ctx context.Context) (int, error) {
	if s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	on := false
	if err := s.m.pg.SettingsRead(func() { on = s.m.pg.GetBool(settingNotifyEnabled, true) }); err != nil || !on {
		return 0, err
	}
	channels, err := s.m.pg.ListNotificationChannels(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, ch := range channels {
		if ch.IsEnabled() {
			n++
		}
	}
	return n, nil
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
	if !s.remoteAccessLoaded(w) {
		return
	}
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
	s.recordAccess(r, "access.alerts", map[string]string{"true": "켬", "false": "끔"}[value], 200)
	s.remoteAccessGet(w, r)
}
