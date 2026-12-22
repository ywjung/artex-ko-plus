package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

const (
	// siemWatchInterval is how often the anomalies are worked out again. They
	// come from 30-minute buckets, so checking more often finds nothing new.
	siemWatchInterval = 5 * time.Minute
	// siemWatchFirstDelay lets the server settle before the first check.
	siemWatchFirstDelay = 30 * time.Second
	// siemWatchRange is the SIEM screen's default range, so that a notice
	// matches what its link opens.
	siemWatchRange = "24h"
	// siemAnomalyCooldown is how long one anomaly stays quiet once notified,
	// unless it grows more severe. It spans the whole range, so a spike, which
	// keeps its bucket's time, is never sent twice.
	siemAnomalyCooldown = 24 * time.Hour
	// siemAnomalyNoticeKeep is how long a notice is kept: past the range and
	// the cooldown it can match nothing.
	siemAnomalyNoticeKeep = 48 * time.Hour
	// siemWatchLink is the screen a notice links to.
	siemWatchLink = "/defensive/siem/"
	// siemAnomalyKeyMax is the longest subject kept as is in a notice key;
	// longer ones (user agents) are hashed.
	siemAnomalyKeyMax = 200
	// siemAnomalyTitleSubject caps the subject in a notice's title.
	siemAnomalyTitleSubject = 80
)

// siemAnomalyLabels are the anomaly kinds' names, as the SIEM screen gives them.
var siemAnomalyLabels = map[string]string{
	securitysource.AnomalyRequestSpike: "요청 급증",
	securitysource.AnomalyErrorSpike:   "5xx 오류 급증",
	securitysource.AnomalyAuthFailures: "인증 실패 반복",
	securitysource.AnomalyPathScan:     "경로 탐색(스캔) 의심",
	securitysource.AnomalyAttackTool:   "공격 도구 User-Agent",
}

// siemSourceAnomalies works out one connection's anomalies over the watch
// range, with the bucket width the spikes were measured in.
type siemSourceAnomalies func(ctx context.Context, source *db.SecuritySource) ([]securitysource.OverviewAnomaly, string, error)

// siemAnomalyWatch works out the SIEM anomalies of every enabled OpenSearch
// connection on a timer and queues each new one as a notification, for the
// channels that opted in (notify.Filter.OnSIEMAnomaly). Without such a channel
// it asks OpenSearch nothing.
type siemAnomalyWatch struct {
	s         *Server
	pg        *db.DB
	anomalies siemSourceAnomalies
	// lastErr keeps each connection's last error, so that one which stays
	// unreachable is logged once and not every few minutes.
	lastErr map[int64]string
}

func newSIEMAnomalyWatch(s *Server) *siemAnomalyWatch {
	w := &siemAnomalyWatch{s: s, pg: s.m.pg, lastErr: map[int64]string{}}
	w.anomalies = w.overviewAnomalies
	return w
}

// Run checks until ctx ends. server.New starts it once.
func (w *siemAnomalyWatch) Run(ctx context.Context) {
	if w.pg == nil {
		return
	}
	wait := time.NewTimer(siemWatchFirstDelay)
	defer wait.Stop()
	select {
	case <-ctx.Done():
		return
	case <-wait.C:
	}
	t := time.NewTicker(siemWatchInterval)
	defer t.Stop()
	for {
		w.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// step checks every connection once and reports how many notices it queued.
// Failures are logged and left to the next round.
func (w *siemAnomalyWatch) step(ctx context.Context) int {
	if !w.pg.GetBool(settingNotifyEnabled, true) {
		return 0
	}
	channels, err := w.pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[siem-watch] 알림 채널 읽기 실패: %v", err)
		return 0
	}
	if !siemWatchWanted(channels) {
		return 0
	}
	sources, err := w.pg.ListSecuritySources(ctx)
	if err != nil {
		log.Printf("[siem-watch] 로그 연결 읽기 실패: %v", err)
		return 0
	}
	queued := 0
	for _, source := range sources {
		if !securitysource.IsOpenSearch(source.Config) || !source.Enabled || !source.CredentialSet {
			continue
		}
		found, interval, err := w.anomalies(ctx, source)
		if err != nil {
			w.failed(source, err)
			continue
		}
		delete(w.lastErr, source.ID)
		mutes, err := w.pg.ListSIEMAnomalyMutes(ctx, source.ID)
		if err != nil {
			log.Printf("[siem-watch] 연결 %d 무시 규칙 읽기 실패: %v", source.ID, err)
			continue // left to the next round rather than notifying what an analyst muted
		}
		n := 0
		for _, a := range found {
			if a.ARTEXOnly() {
				continue // ARTEX's own diagnosis explains it
			}
			if siemMuted(mutes, a) {
				continue // an analyst marked it as expected
			}
			key, snap := siemAnomalyNotice(source.Name, a, interval)
			ok, err := w.pg.RecordSIEMAnomaly(ctx, source.ID, key, siemAnomalyCooldown, snap)
			if err != nil {
				log.Printf("[siem-watch] 연결 %d 이상 징후 알림 기록 실패: %v", source.ID, err)
				continue
			}
			if ok {
				n++
			}
		}
		if n > 0 {
			log.Printf("[siem-watch] 연결 %d(%s): 새 이상 징후 %d건을 알림 대기열에 넣었습니다", source.ID, source.Name, n)
		}
		queued += n
	}
	if err := w.pg.PruneSIEMAnomalyNotices(ctx, time.Now().Add(-siemAnomalyNoticeKeep)); err != nil {
		log.Printf("[siem-watch] 지난 알림 기록 정리 실패: %v", err)
	}
	if err := w.pg.PruneSIEMAnomalyMutes(ctx); err != nil {
		log.Printf("[siem-watch] 끝난 무시 규칙 정리 실패: %v", err)
	}
	return queued
}

func (w *siemAnomalyWatch) failed(source *db.SecuritySource, err error) {
	msg := err.Error()
	if w.lastErr[source.ID] == msg {
		return
	}
	w.lastErr[source.ID] = msg
	log.Printf("[siem-watch] 연결 %d(%s) 이상 징후 계산 실패(같은 오류는 다시 기록하지 않습니다): %v", source.ID, source.Name, err)
}

// overviewAnomalies is the anomalies the SIEM overview finds, the same way
// the screen does: every stream, ARTEX's own runs told apart.
func (w *siemAnomalyWatch) overviewAnomalies(ctx context.Context, source *db.SecuritySource) ([]securitysource.OverviewAnomaly, string, error) {
	auth, err := w.s.securitySourceCredentials(source)
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, err := securitysource.OpenSearchOverview(ctx, source.Config, auth,
		securitysource.OverviewRequest{Range: siemWatchRange, Runs: w.s.siemRuns(ctx)})
	if err != nil {
		return nil, "", err
	}
	if out.Logs == nil {
		return nil, out.Interval, nil
	}
	return out.Logs.Anomalies, out.Interval, nil
}

// siemWatchWanted reports whether an enabled channel takes SIEM anomalies.
func siemWatchWanted(channels []*db.NotificationChannel) bool {
	for _, ch := range channels {
		if ch.IsEnabled() && notify.ParseFilter(ch.Filter).OnSIEMAnomaly {
			return true
		}
	}
	return false
}

// siemAnomalyNotice is one anomaly's dedupe key and notification. A spike is
// keyed by its bucket, the rest by their subject (a source IP or user agent).
func siemAnomalyNotice(sourceName string, a securitysource.OverviewAnomaly, interval string) (string, notify.Snapshot) {
	subject := strings.ToValidUTF8(strings.ReplaceAll(a.Subject, "\x00", ""), "")
	label := siemAnomalyLabels[a.Kind]
	if label == "" {
		label = a.Kind
	}
	title, key := label, a.Kind+":"
	if a.Time != nil {
		key += a.Time.UTC().Format(time.RFC3339)
	} else {
		title += " · " + clipRunes(subject, siemAnomalyTitleSubject)
		if len(subject) > siemAnomalyKeyMax {
			sum := sha256.Sum256([]byte(subject))
			key += "sha256:" + hex.EncodeToString(sum[:])
		} else {
			key += subject
		}
	}
	window := "최근 " + siemDuration(siemWatchRange) + " 동안 "
	var detail string
	switch a.Kind {
	case securitysource.AnomalyRequestSpike, securitysource.AnomalyErrorSpike:
		at := ""
		if a.Time != nil {
			at = a.Time.In(time.Local).Format("01/02 15:04 MST")
		}
		what := ""
		if a.Kind == securitysource.AnomalyErrorSpike {
			what = "5xx "
		}
		detail = fmt.Sprintf("%s부터 %s 동안 %s%s건 · 평소(중앙값) %s건", at, siemDuration(interval), what,
			siemCount(a.Count), siemNumber(a.Baseline))
	case securitysource.AnomalyAuthFailures:
		detail = fmt.Sprintf("%s401·403 응답 %s회", window, siemCount(a.Count))
	case securitysource.AnomalyPathScan:
		detail = fmt.Sprintf("%s경로 %s개에 %s건 요청, 그중 4xx %s%%", window, siemCount(a.Paths), siemCount(a.Count),
			siemNumber(a.Ratio*100))
	case securitysource.AnomalyAttackTool:
		detail = fmt.Sprintf("%s%s건", window, siemCount(a.Count))
		if utf8.RuneCountInString(subject) > siemAnomalyTitleSubject {
			detail += " · User-Agent " + subject // the title only has its start
		}
		if len(a.Sources) > 0 {
			parts := make([]string, len(a.Sources))
			for i, s := range a.Sources {
				parts[i] = fmt.Sprintf("%s (%s)", s.Key, siemCount(s.Count))
			}
			detail += " · 출발지 " + strings.Join(parts, ", ")
		}
	default:
		detail = fmt.Sprintf("%s%s건", window, siemCount(a.Count))
	}
	if a.New {
		if a.Kind == securitysource.AnomalyAttackTool {
			detail += " · 처음 보는 User-Agent"
		} else {
			detail += " · 처음 보는 출발지"
		}
	}
	if a.Artex > 0 {
		detail += fmt.Sprintf(" · 그중 ARTEX 진단 %s건", siemCount(a.Artex))
	}
	if a.Unverified > 0 {
		detail += fmt.Sprintf(" · 확인 안 된 검증 ID %s건", siemCount(a.Unverified))
	}
	return key, notify.Snapshot{
		Kind:      notify.EventSIEMAnomaly,
		VulnClass: "SIEM 이상 징후",
		Name:      title,
		Severity:  a.Severity,
		Summary:   sourceName + ": " + detail,
		Link:      siemWatchLink,
	}
}

// siemDuration says a bucket width such as "30m" or "1d" in Korean.
func siemDuration(width string) string {
	if strings.HasSuffix(width, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(width, "d")); err == nil {
			return fmt.Sprintf("%d일", n)
		}
	}
	d, err := time.ParseDuration(width)
	switch {
	case err != nil:
		return width
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%d시간", d/time.Hour)
	case d >= time.Minute && d%time.Minute == 0:
		return fmt.Sprintf("%d분", d/time.Minute)
	default:
		return d.String()
	}
}

// siemCount writes a count with thousands separators.
func siemCount(n int) string {
	s := strconv.Itoa(n)
	sign := ""
	if n < 0 {
		sign, s = "-", s[1:]
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return sign + s
}

// siemNumber writes a measure to one decimal place, without a trailing zero.
func siemNumber(v float64) string {
	return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64)
}

func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
