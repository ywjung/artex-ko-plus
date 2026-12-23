package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

// Risky source addresses: one notice when an address's risk score
// (securitysource/opensearch_risk.go) reaches RiskHigh, to the channels that
// take detection notices. Each finding about it may have been notified on
// its own; this one says they add up to one address worth a look.

const (
	// siemRiskKeyPrefix keeps risk notices apart from the other SIEM ones.
	siemRiskKeyPrefix = "risk:"
	// siemRiskCritical is the score from which a risk notice is critical:
	// an address already notified as high is notified again on reaching it.
	siemRiskCritical = 90
	// siemMuteRisk is the mute kind of a source address's risk notices, the
	// address its subject.
	siemMuteRisk = "risk"
	// siemRiskRules caps the rules a notice names.
	siemRiskRules = 3
)

// queueRisk queues a notice for each address of a connection whose risk is
// high, once a cooldown and again on turning critical, unless an analyst
// muted it, and reports how many.
func (w *siemAnomalyWatch) queueRisk(ctx context.Context, source *db.SecuritySource, attackers []securitysource.OverviewAttacker) int {
	mutes, err := w.pg.ListSIEMAnomalyMutes(ctx, source.ID)
	if err != nil {
		log.Printf("[siem-watch] 연결 %d 무시 규칙 읽기 실패: %v", source.ID, err)
		return 0 // left to the next round rather than notifying what an analyst muted
	}
	n := 0
	for _, a := range attackers {
		if a.Risk.Score < securitysource.RiskHigh || a.SourceIP == "" || siemRiskMuted(mutes, a.SourceIP) {
			continue
		}
		key, snap := siemRiskNotice(source.ID, source.Name, a)
		ok, err := w.pg.RecordSIEMAnomaly(ctx, db.SIEMNotice{SourceID: source.ID, Key: key, Cooldown: siemDetectionCooldown,
			Count: a.Risk.Score, Snapshot: snap})
		if err != nil {
			log.Printf("[siem-watch] 연결 %d 위험 출발지 알림 기록 실패: %v", source.ID, err)
			continue
		}
		if ok {
			n++
		}
	}
	return n
}

// siemRiskMuted reports whether a rule silences the address's risk notices.
func siemRiskMuted(mutes []*db.SIEMAnomalyMute, ip string) bool {
	return slices.ContainsFunc(mutes, func(m *db.SIEMAnomalyMute) bool {
		return m.Kind == siemMuteRisk && m.Subject == ip && m.Until.After(time.Now())
	})
}

// siemRiskNotice is one risky address's dedupe key and notification: its
// score and where the points came from, how far it got, and what it did.
func siemRiskNotice(sourceID int64, sourceName string, a securitysource.OverviewAttacker) (string, notify.Snapshot) {
	ip := strings.ToValidUTF8(strings.ReplaceAll(a.SourceIP, "\x00", ""), "")
	key := siemRiskKeyPrefix + ip
	if len(ip) > siemAnomalyKeyMax {
		sum := sha256.Sum256([]byte(ip))
		key = siemRiskKeyPrefix + "sha256:" + hex.EncodeToString(sum[:])
	}
	severity := "high"
	if a.Risk.Score >= siemRiskCritical {
		severity = "critical"
	}
	r := a.Risk
	detail := fmt.Sprintf("최근 %s 위험도 %d/%d (탐지 %d · 이상 징후 %d · 성공 응답 %d)", siemDuration(siemWatchRange), r.Score,
		securitysource.RiskMax, r.Detections, r.Anomalies, r.Success)
	// Short and telling first: a channel may clip a long summary, and the
	// rules come last.
	detail += " · 진행 " + siemStage(a.Stage)
	if len(a.SignIns) > 0 {
		detail += " · " + siemSignIns(a.SignIns, siemClock)
	}
	if o := a.Outcomes; o.Success > 0 {
		detail += fmt.Sprintf(" · 성공 응답(2xx) %s건", siemCount(o.Success))
		if o.Large > 0 {
			detail += fmt.Sprintf(", 그중 평소보다 큰 응답 %s건", siemCount(o.Large))
		}
	}
	if len(a.Anomalies) > 0 {
		names := make([]string, len(a.Anomalies))
		for i, kind := range a.Anomalies {
			names[i] = cmp.Or(siemAnomalyLabels[kind], kind)
		}
		detail += " · 이상 징후 " + strings.Join(names, ", ")
	}
	if a.Detections > 0 {
		parts := make([]string, 0, siemRiskRules)
		for _, rule := range a.Rules[:min(len(a.Rules), siemRiskRules)] {
			parts = append(parts, fmt.Sprintf("%s (%s)", clipRunes(rule.Key, siemAnomalyTitleSubject), siemCount(rule.Count)))
		}
		detail += fmt.Sprintf(" · 탐지 %s건: %s", siemCount(a.Detections), strings.Join(parts, ", "))
		if len(a.Rules) > siemRiskRules {
			detail += fmt.Sprintf(" 외 %d개 규칙", len(a.Rules)-siemRiskRules)
		}
	}
	var trace url.Values
	if ip != "" && len(ip) <= siemLinkValueMax {
		trace = url.Values{"source_ip": {ip}}
	}
	return key, notify.Snapshot{
		Kind:      notify.EventSIEMDetection,
		VulnClass: "SIEM 위험 출발지",
		Name:      "위험 출발지 · " + clipRunes(ip, siemAnomalyTitleSubject),
		Severity:  severity,
		Summary:   sourceName + ": " + detail,
		Link:      siemWatchLink(sourceID, trace),
	}
}

// siemStage names an attack stage as the SIEM screen does.
func siemStage(stage string) string {
	switch stage {
	case securitysource.StageSuccess:
		return "성공 응답"
	case securitysource.StageAttempt:
		return "공격 시도"
	default:
		return "정찰"
	}
}
