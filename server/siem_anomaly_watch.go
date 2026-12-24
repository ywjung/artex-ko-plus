package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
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
	// siemLinkValueMax is the longest condition value a SIEM screen link keeps
	// (VALUE_MAX in web/src/lib/siem-link.ts, the trace's own limit).
	siemLinkValueMax = 1024
	// siemAnomalyKeyMax is the longest subject kept as is in a notice key;
	// longer ones (user agents) are hashed.
	siemAnomalyKeyMax = 200
	// siemAnomalyTitleSubject caps the subject in a notice's title.
	siemAnomalyTitleSubject = 80
	// siemDetectionCooldown is how long one detection rule stays quiet on a
	// connection once notified. Like an anomaly's, it spans the whole range:
	// a rule that keeps matching is one notice a day with its count, not one
	// per request.
	siemDetectionCooldown = 24 * time.Hour
	// siemDetectionKeyPrefix keeps detection notices apart from anomalies,
	// whose keys start with their kind.
	siemDetectionKeyPrefix = "detection:"
	// siemIngestKeyPrefix keeps stopped-stream notices apart from anomalies
	// and detections.
	siemIngestKeyPrefix = "ingest:"
	// siemDetectorKeyPrefix keeps the notices about the detectors themselves
	// apart from those of what they found.
	siemDetectorKeyPrefix = "detector:"
	// siemDetectionSurge is how many times the count last notified a rule
	// must reach to be notified again within its cooldown: a rule that went
	// from a few matches to an attack in progress.
	siemDetectionSurge = 10
)

// siemAnomalyLabels are the anomaly kinds' names, as the SIEM screen gives them.
var siemAnomalyLabels = map[string]string{
	securitysource.AnomalyRequestSpike:  "요청 급증",
	securitysource.AnomalyErrorSpike:    "5xx 오류 급증",
	securitysource.AnomalyAuthFailures:  "인증 실패 반복",
	securitysource.AnomalyAccountAttack: "한 계정에 여러 출발지",
	securitysource.AnomalyPasswordSpray: "한 출발지가 여러 계정",
	securitysource.AnomalyPathScan:      "경로 탐색(스캔) 의심",
	securitysource.AnomalyAttackTool:    "공격 도구 User-Agent",
}

// siemSourceOverview works out one connection's SIEM overview over the watch
// range: its anomalies (with the bucket width the spikes were measured in),
// its detections per rule and, with ingest, whether each stream still
// receives data.
type siemSourceOverview func(ctx context.Context, source *db.SecuritySource, ingest bool) (*securitysource.Overview, error)

// siemAnomalyWatch works out the SIEM overview of every enabled OpenSearch
// connection on a timer and queues each new anomaly and stopped stream, each
// detection rule that matched, and each attack chain or closed incident that
// went on, as a notification, for the channels that opted in (notify.Filter
// .OnSIEMAnomaly, OnSIEMDetection, OnSIEMIncident). Without such a channel it
// asks OpenSearch nothing.
type siemAnomalyWatch struct {
	s        *Server
	pg       *db.DB
	overview siemSourceOverview
	// lastErr keeps each connection's last error, so that one which stays
	// unreachable is logged once and not every few minutes.
	lastErr map[int64]string
	// lastWatch keeps what each connection's detectors were doing a round
	// ago: missing requests, or off (all or one) or deleted, is told once two
	// rounds agree.
	lastWatch map[int64]securitysource.OverviewWatch
}

func newSIEMAnomalyWatch(s *Server) *siemAnomalyWatch {
	w := &siemAnomalyWatch{s: s, pg: s.m.pg, lastErr: map[int64]string{}, lastWatch: map[int64]securitysource.OverviewWatch{}}
	w.overview = w.sourceOverview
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
	anomalies, detections, incidents := siemWatchWanted(channels)
	if !anomalies && !detections && !incidents {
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
		out, err := w.overview(ctx, source, anomalies)
		if err != nil {
			w.failed(source, err)
			continue
		}
		delete(w.lastErr, source.ID)
		n := 0
		if anomalies && out.Logs != nil {
			n += w.queueAnomalies(ctx, source, out.Logs.Anomalies, out.Interval)
		}
		if anomalies {
			n += w.queueIngest(ctx, source, out.Ingest)
			n += w.queueDetector(ctx, source, out.Detections)
		}
		if detections && out.Detections != nil {
			n += w.queueDetections(ctx, source, out.Detections.Rules)
			n += w.queueRisk(ctx, source, out.Detections.Attackers)
		}
		if incidents && out.Detections != nil {
			n += w.queueIncidents(ctx, source, out)
		}
		if n > 0 {
			log.Printf("[siem-watch] 연결 %d(%s): 새 이상 징후·수집 멈춤·탐지기·탐지·위험 출발지·사건 알림 %d건을 대기열에 넣었습니다", source.ID, source.Name, n)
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

// queueAnomalies queues a connection's new anomalies and reports how many.
func (w *siemAnomalyWatch) queueAnomalies(ctx context.Context, source *db.SecuritySource, found []securitysource.OverviewAnomaly, interval string) int {
	mutes, err := w.pg.ListSIEMAnomalyMutes(ctx, source.ID)
	if err != nil {
		log.Printf("[siem-watch] 연결 %d 무시 규칙 읽기 실패: %v", source.ID, err)
		return 0 // left to the next round rather than notifying what an analyst muted
	}
	n := 0
	for _, a := range found {
		if a.ARTEXOnly() {
			continue // ARTEX's own diagnosis explains it
		}
		if siemMuted(mutes, a) {
			continue // an analyst marked it as expected
		}
		key, snap := siemAnomalyNotice(source.ID, source.Name, a, interval)
		ok, err := w.pg.RecordSIEMAnomaly(ctx, db.SIEMNotice{SourceID: source.ID, Key: key, Cooldown: siemAnomalyCooldown,
			Count: a.Count, Snapshot: snap})
		if err != nil {
			log.Printf("[siem-watch] 연결 %d 이상 징후 알림 기록 실패: %v", source.ID, err)
			continue
		}
		if ok {
			n++
		}
	}
	return n
}

// queueIngest queues a notice for each of a connection's stopped streams and
// reports how many: one a cooldown for the same stop, again once it turns high.
func (w *siemAnomalyWatch) queueIngest(ctx context.Context, source *db.SecuritySource, streams []securitysource.OverviewIngest) int {
	n := 0
	for _, s := range streams {
		if s.Status != securitysource.IngestStopped || s.Last == nil {
			continue
		}
		key, snap := siemIngestNotice(source.ID, source.Name, s, time.Now())
		ok, err := w.pg.RecordSIEMAnomaly(ctx, db.SIEMNotice{SourceID: source.ID, Key: key, Cooldown: siemAnomalyCooldown,
			Count: s.Count, Snapshot: snap})
		if err != nil {
			log.Printf("[siem-watch] 연결 %d 로그 수집 알림 기록 실패: %v", source.ID, err)
			continue
		}
		if ok {
			n++
		}
	}
	return n
}

// queueDetector queues a notice when a connection's detectors miss requests
// their rules match, or none is enabled, and reports how many: one a cooldown,
// and one more once ten times as many are missed. While others stay enabled,
// each detector turned off or deleted is told of once. A detector that is being
// replaced, or catches up after the machine slept, is given one round.
func (w *siemAnomalyWatch) queueDetector(ctx context.Context, source *db.SecuritySource, found *securitysource.OverviewDetections) int {
	if found == nil || found.Watch == nil {
		delete(w.lastWatch, source.ID)
		return 0
	}
	last, seen := w.lastWatch[source.ID]
	now := *found.Watch
	w.lastWatch[source.ID] = now
	if !seen {
		return 0
	}
	n := 0
	queue := func(key string, snap notify.Snapshot, count int) {
		ok, err := w.pg.RecordSIEMAnomaly(ctx, db.SIEMNotice{SourceID: source.ID, Key: key, Cooldown: siemAnomalyCooldown,
			Count: count, Surge: siemDetectionSurge, Snapshot: snap})
		if err != nil {
			log.Printf("[siem-watch] 연결 %d 탐지기 알림 기록 실패: %v", source.ID, err)
		} else if ok {
			n++
		}
	}
	if now.Detectors == 0 && last.Detectors == 0 || now.Missed > 0 && last.Missed > 0 {
		key, snap := siemDetectorNotice(source.ID, source.Name, now)
		queue(key, snap, now.Missed)
	}
	if now.Detectors > 0 { // else the notice above says all of them are off
		for _, d := range now.Stopped {
			if slices.ContainsFunc(last.Stopped, func(o securitysource.StoppedDetector) bool { return o.ID == d.ID && o.At.Equal(d.At) }) {
				key, snap := siemStoppedDetectorNotice(source.ID, source.Name, d)
				queue(key, snap, 0)
			}
		}
		for _, d := range now.Deleted {
			if slices.ContainsFunc(last.Deleted, func(o securitysource.DeletedDetector) bool { return o.ID == d.ID && o.At.Equal(d.At) }) {
				key, snap := siemDeletedDetectorNotice(source.ID, source.Name, d)
				queue(key, snap, 0)
			}
		}
	}
	return n
}

// queueDetections queues, for each detection rule that matched on a
// connection, one notice a cooldown, and one more once it matches ten times as
// often, and reports how many. A rule whose every match ARTEX's own diagnosis
// sent is left out, as such anomalies are, and so is one an analyst muted.
func (w *siemAnomalyWatch) queueDetections(ctx context.Context, source *db.SecuritySource, rules []securitysource.OverviewRule) int {
	mutes, err := w.pg.ListSIEMAnomalyMutes(ctx, source.ID)
	if err != nil {
		log.Printf("[siem-watch] 연결 %d 무시 규칙 읽기 실패: %v", source.ID, err)
		return 0 // left to the next round rather than notifying what an analyst muted
	}
	n := 0
	for _, rule := range rules {
		if rule.Count == 0 || rule.ARTEXOnly() || siemRuleMuted(mutes, rule.Name) {
			continue
		}
		key, snap := siemDetectionNotice(source.ID, source.Name, rule)
		ok, err := w.pg.RecordSIEMAnomaly(ctx, db.SIEMNotice{SourceID: source.ID, Key: key, Cooldown: siemDetectionCooldown,
			Count: rule.Count, Surge: siemDetectionSurge, Snapshot: snap, Surged: siemDetectionSurged})
		if err != nil {
			log.Printf("[siem-watch] 연결 %d 탐지 알림 기록 실패: %v", source.ID, err)
			continue
		}
		if ok {
			n++
		}
	}
	return n
}

func (w *siemAnomalyWatch) failed(source *db.SecuritySource, err error) {
	msg := err.Error()
	if w.lastErr[source.ID] == msg {
		return
	}
	w.lastErr[source.ID] = msg
	log.Printf("[siem-watch] 연결 %d(%s) 이상 징후·탐지 결과 계산 실패(같은 오류는 다시 기록하지 않습니다): %v", source.ID, source.Name, err)
}

// sourceOverview is the SIEM overview the screen shows by default: every
// stream, ARTEX's own runs told apart. What checking the stored logs again
// finds is only counted, as missed: a notice says what a detector just
// reported.
func (w *siemAnomalyWatch) sourceOverview(ctx context.Context, source *db.SecuritySource, ingest bool) (*securitysource.Overview, error) {
	auth, err := w.s.securitySourceCredentials(source)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, err := securitysource.OpenSearchOverview(ctx, source.Config, auth,
		securitysource.OverviewRequest{Range: siemWatchRange, Runs: w.s.siemRuns(ctx), Ingest: ingest, Missed: ingest, Rules: siemRules})
	if err == nil {
		w.s.joinSIEMDetectors(ctx, source.ID, source.Config.BaseURL, out)
	}
	return out, err
}

// siemWatchWanted reports whether an enabled channel takes SIEM anomalies,
// whether one takes SIEM detections and whether one takes SIEM incidents.
func siemWatchWanted(channels []*db.NotificationChannel) (anomalies, detections, incidents bool) {
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		f := notify.ParseFilter(ch.Filter)
		anomalies = anomalies || f.OnSIEMAnomaly
		detections = detections || f.OnSIEMDetection
		incidents = incidents || f.OnSIEMIncident
	}
	return anomalies, detections, incidents
}

// siemDetectionNotice is one detection rule's dedupe key and notification:
// how often it matched over the watch range, when last, and from where.
func siemDetectionNotice(sourceID int64, sourceName string, rule securitysource.OverviewRule) (string, notify.Snapshot) {
	name := strings.ToValidUTF8(strings.ReplaceAll(rule.Name, "\x00", ""), "")
	key := siemDetectionKeyPrefix + name
	if len(name) > siemAnomalyKeyMax {
		sum := sha256.Sum256([]byte(name))
		key = siemDetectionKeyPrefix + "sha256:" + hex.EncodeToString(sum[:])
	}
	detail := fmt.Sprintf("최근 %s 동안 %s건", siemDuration(siemWatchRange), siemCount(rule.Count))
	if !rule.Last.IsZero() {
		detail += " · 마지막 " + rule.Last.In(time.Local).Format("01/02 15:04 MST")
	}
	if len(rule.Sources) > 0 {
		parts := make([]string, len(rule.Sources))
		for i, s := range rule.Sources {
			parts[i] = fmt.Sprintf("%s (%s)", s.Key, siemCount(s.Count))
		}
		detail += " · 출발지 " + strings.Join(parts, ", ")
	}
	if rule.Artex > 0 {
		detail += fmt.Sprintf(" · 그중 ARTEX 진단 %s건", siemCount(rule.Artex))
	}
	if rule.Unverified > 0 {
		detail += fmt.Sprintf(" · 확인 안 된 검증 ID %s건", siemCount(rule.Unverified))
	}
	// Attempts the target answered 2xx may have worked: the reader checks
	// these first.
	if o := rule.Outcomes; o.Success > 0 {
		detail += fmt.Sprintf(" · 성공 응답(2xx) %s건", siemCount(o.Success))
		if o.Large > 0 {
			detail += fmt.Sprintf(", 그중 평소보다 큰 응답 %s건", siemCount(o.Large))
		}
	}
	return key, notify.Snapshot{
		Kind:      notify.EventSIEMDetection,
		VulnClass: "SIEM 탐지",
		Name:      "탐지 규칙 · " + clipRunes(name, siemAnomalyTitleSubject),
		Severity:  siemDetectionSeverity(rule.Level),
		Summary:   sourceName + ": " + detail,
		Link:      siemWatchLink(sourceID, siemRuleTrace(rule.Name)),
	}
}

// siemDetectionSurged marks a detection notice sent again within its
// cooldown because the rule now matches at least siemDetectionSurge times as
// often as when it was last notified.
func siemDetectionSurged(snap notify.Snapshot, last int64) notify.Snapshot {
	snap.Name = strings.Replace(snap.Name, "탐지 규칙 · ", "탐지 규칙 급증 · ", 1)
	snap.Summary += fmt.Sprintf(" · 마지막 알림 때 %s건에서 %d배 넘게 늘어 다시 알립니다", siemCount(int(last)), siemDetectionSurge)
	return snap
}

// siemWatchLink is the SIEM screen a notice links to: its connection over
// the range the notice counted, and with trace conditions the trace of them.
func siemWatchLink(sourceID int64, trace url.Values) string {
	q := url.Values{"source": {strconv.FormatInt(sourceID, 10)}, "range": {siemWatchRange}}
	if len(trace) > 0 {
		q.Set("trace", "1")
		for k, v := range trace {
			q[k] = v
		}
	}
	return "/defensive/siem/?" + q.Encode()
}

// siemRuleTrace is the trace of a detection rule's requests, or none for a
// name a link cannot carry whole (it would open a trace of everything).
func siemRuleTrace(name string) url.Values {
	if name == "" || len(name) > siemLinkValueMax || !utf8.ValidString(name) ||
		strings.ContainsFunc(name, unicode.IsControl) {
		return nil
	}
	return url.Values{"rule": {name}}
}

// siemDetectionSeverity maps a Sigma level onto the notification severities;
// informational, below low, keeps a channel's minimum severity from passing it.
func siemDetectionSeverity(level string) string {
	switch level = strings.ToLower(level); level {
	case "critical", "high", "medium", "low":
		return level
	default:
		return "info"
	}
}

// siemAnomalyNotice is one anomaly's dedupe key and notification. A spike is
// keyed by its bucket, the rest by their subject (a source IP, user agent or account).
func siemAnomalyNotice(sourceID int64, sourceName string, a securitysource.OverviewAnomaly, interval string) (string, notify.Snapshot) {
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
	case securitysource.AnomalyAccountAttack:
		detail = fmt.Sprintf("%s출발지 %s곳에서 이 계정으로 401·403 응답 %s회", window, siemCount(a.SourceCount), siemCount(a.Count))
		if len(a.Sources) > 0 {
			detail += " · 많은 곳 " + siemTermList(a.Sources)
		}
		if a.Succeeded > 0 {
			detail += fmt.Sprintf(" · 실패한 출발지 중 %s곳은 이 계정으로 2xx 응답도 받음: %s", siemCount(a.Succeeded), siemTermNames(a.SucceededBy))
		}
	case securitysource.AnomalyPasswordSpray:
		detail = fmt.Sprintf("%s계정 %s개로 401·403 응답 %s회", window, siemCount(a.Accounts), siemCount(a.Count))
		if a.Succeeded > 0 {
			detail += fmt.Sprintf(" · 계정 %s개는 2xx 응답도 받음: %s", siemCount(a.Succeeded), siemTermNames(a.SucceededBy))
		}
	case securitysource.AnomalyPathScan:
		detail = fmt.Sprintf("%s경로 %s개에 %s건 요청, 그중 4xx %s%%", window, siemCount(a.Paths), siemCount(a.Count),
			siemNumber(a.Ratio*100))
	case securitysource.AnomalyAttackTool:
		detail = fmt.Sprintf("%s%s건", window, siemCount(a.Count))
		if utf8.RuneCountInString(subject) > siemAnomalyTitleSubject {
			detail += " · User-Agent " + subject // the title only has its start
		}
		if len(a.Sources) > 0 {
			detail += " · 출발지 " + siemTermList(a.Sources)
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
		Link:      siemWatchLink(sourceID, nil),
	}
}

// siemTermList writes values with their counts: "10.0.0.7 (12), 10.0.0.8 (9)".
func siemTermList(terms []securitysource.OverviewTerm) string {
	parts := make([]string, len(terms))
	for i, t := range terms {
		parts[i] = fmt.Sprintf("%s (%s)", t.Key, siemCount(t.Count))
	}
	return strings.Join(parts, ", ")
}

// siemTermNames writes the values alone: "10.0.0.7, 10.0.0.8".
func siemTermNames(terms []securitysource.OverviewTerm) string {
	names := make([]string, len(terms))
	for i, t := range terms {
		names[i] = t.Key
	}
	return strings.Join(names, ", ")
}

// siemIngestNotice is a stopped stream's dedupe key and notification. The key
// holds the stream's latest document, so one stop is one notice a cooldown
// (again once it turns high), and a stop after data came back is news.
func siemIngestNotice(sourceID int64, sourceName string, s securitysource.OverviewIngest, now time.Time) (string, notify.Snapshot) {
	clean := func(v string) string { return strings.ToValidUTF8(strings.ReplaceAll(v, "\x00", ""), "") }
	stream, name := clean(s.Stream), clean(s.Name())
	subject := stream
	if len(subject) > siemAnomalyKeyMax {
		sum := sha256.Sum256([]byte(subject))
		subject = "sha256:" + hex.EncodeToString(sum[:])
	}
	last := s.Last.UTC()
	key := siemIngestKeyPrefix + subject + "@" + last.Format(time.RFC3339Nano)
	detail := fmt.Sprintf("마지막 수신 %s(%s 전) · 평소 24시간 중 %d시간 수신, %s건 · %s 넘게 조용하면 멈춤으로 봅니다",
		last.In(time.Local).Format("01/02 15:04 MST"), siemElapsed(now.Sub(last)), s.ActiveHours, siemCount(s.Count),
		siemElapsed(time.Duration(s.QuietMinutes)*time.Minute))
	if name != stream {
		detail += " · " + stream
	}
	return key, notify.Snapshot{
		Kind:      notify.EventSIEMAnomaly,
		VulnClass: "SIEM 로그 수집",
		Name:      "로그 수집 멈춤 · " + clipRunes(name, siemAnomalyTitleSubject),
		Severity:  s.Severity,
		Summary:   sourceName + ": " + detail,
		Link:      siemWatchLink(sourceID, nil),
	}
}

// siemDetectorNotice is the notice of detectors that miss requests, or of
// none being enabled: what a rule should have caught raised no alert.
func siemDetectorNotice(sourceID int64, sourceName string, d securitysource.OverviewWatch) (string, notify.Snapshot) {
	snap := notify.Snapshot{Kind: notify.EventSIEMAnomaly, VulnClass: "SIEM 탐지기", Name: "켜진 탐지기 없음", Severity: "high",
		Summary: sourceName + ": 켜진 탐지기가 없어 지금 들어오는 로그를 탐지 규칙으로 검사하지 않습니다 · Security Analytics에서 탐지기를 켜세요",
		Link:    siemWatchLink(sourceID, nil)}
	if d.Detectors == 0 {
		return siemDetectorKeyPrefix + "off", snap
	}
	detail := fmt.Sprintf("탐지기가 켜져 있는데도 규칙에 맞는 요청 %s건에 탐지 결과가 없습니다(최근 %s)", siemCount(d.Missed), siemDuration(siemWatchRange))
	if len(d.MissedRules) > 0 {
		parts := make([]string, len(d.MissedRules))
		for i, r := range d.MissedRules {
			parts[i] = fmt.Sprintf("%s (%s)", r.Key, siemCount(r.Count))
		}
		detail += " · 규칙 " + strings.Join(parts, ", ")
	}
	if d.MissedTo != nil {
		detail += " · 마지막 " + d.MissedTo.In(time.Local).Format("01/02 15:04 MST")
	}
	snap.Name = "탐지기가 요청을 놓침"
	if d.MissedLevel != "high" && d.MissedLevel != "critical" {
		snap.Severity = "medium"
	}
	snap.Summary = sourceName + ": " + detail + " · 탐지기가 돌고 있는지, 로그가 탐지기가 보는 인덱스에 쌓이는지 확인하세요"
	return siemDetectorKeyPrefix + "missed", snap
}

// siemStoppedDetectorNotice is the notice of one detector turned off while
// others run: nothing else tells that its rules check no logs. The key names
// this turning off, so that the next one is news again.
func siemStoppedDetectorNotice(sourceID int64, sourceName string, d securitysource.StoppedDetector) (string, notify.Snapshot) {
	name := clipRunes(cmp.Or(d.Name, d.ID), siemAnomalyTitleSubject)
	return fmt.Sprintf("%sstopped:%s:%d", siemDetectorKeyPrefix, d.ID, d.At.Unix()), notify.Snapshot{
		Kind: notify.EventSIEMAnomaly, VulnClass: "SIEM 탐지기", Name: "탐지기 꺼짐 · " + name, Severity: "high",
		Summary: fmt.Sprintf("%s: 탐지기가 %s부터 꺼져 있습니다 · 이 탐지기의 규칙 %s개로는 지금 들어오는 로그를 검사하지 않습니다"+
			" · 일부러 끈 것이 아니면 Security Analytics에서 다시 켜세요", sourceName, d.At.In(time.Local).Format("01/02 15:04 MST"), siemCount(d.Rules)),
		Link: siemWatchLink(sourceID, nil),
	}
}

// siemDeletedDetectorNotice is the notice of one detector deleted while others
// run. When exactly is not known, only that it was still there at SeenAt.
func siemDeletedDetectorNotice(sourceID int64, sourceName string, d securitysource.DeletedDetector) (string, notify.Snapshot) {
	name := clipRunes(cmp.Or(d.Name, d.ID), siemAnomalyTitleSubject)
	return fmt.Sprintf("%sdeleted:%s:%d", siemDetectorKeyPrefix, d.ID, d.At.Unix()), notify.Snapshot{
		Kind: notify.EventSIEMAnomaly, VulnClass: "SIEM 탐지기", Name: "탐지기 지워짐 · " + name, Severity: "high",
		Summary: fmt.Sprintf("%s: 탐지기가 목록에서 없어졌습니다(마지막 확인 %s) · 이 탐지기의 규칙 %s개로는 지금 들어오는 로그를 검사하지 않습니다"+
			" · 일부러 지운 것이 아니면 Security Analytics에서 다시 만드세요", sourceName, d.SeenAt.In(time.Local).Format("01/02 15:04 MST"), siemCount(d.Rules)),
		Link: siemWatchLink(sourceID, nil),
	}
}

// siemElapsed says a length of time in Korean, to the minute under two days.
func siemElapsed(d time.Duration) string {
	d = max(d, 0).Truncate(time.Minute)
	switch h, m := int(d/time.Hour), int(d%time.Hour/time.Minute); {
	case h == 0:
		return fmt.Sprintf("%d분", m)
	case h >= 48:
		return fmt.Sprintf("%d일", h/24)
	case m == 0:
		return fmt.Sprintf("%d시간", h)
	default:
		return fmt.Sprintf("%d시간 %d분", h, m)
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
