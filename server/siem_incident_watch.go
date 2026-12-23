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

// Incident notices, for the channels that opted in (notify.Filter
// .OnSIEMIncident): one when an incident (securitysource/opensearch_incident.go)
// becomes an attack chain, one when guessing passwords got it into an account,
// and one when an incident an analyst closed goes on. A detection notice says
// a rule matched and a risk notice that an address adds up; these say that one
// sitting got as far as an answered attempt, or that a finished piece of work
// is not finished.

const (
	// The notices' key prefixes. An incident has no ID and its start moves
	// as the range slides past it, so the key is the address alone and the
	// cooldown reaches back to what makes the notice news: see queueIncidents.
	siemChainKeyPrefix    = "chain:"
	siemSignInKeyPrefix   = "signin:"
	siemReopenedKeyPrefix = "reopened:"
	// siemIncidentRules caps the rules a notice names.
	siemIncidentRules = 3
	// siemSignInsNamed caps the accounts a notice or a report cell names.
	siemSignInsNamed = 3
)

// queueIncidents queues a connection's incident notices and reports how many.
// The incidents' reviews are read first: without them a closed incident would
// look like a new one, so a failed read is left to the next round.
func (w *siemAnomalyWatch) queueIncidents(ctx context.Context, source *db.SecuritySource, out *securitysource.Overview) int {
	if len(out.Detections.Incidents) == 0 {
		return 0
	}
	reviews, err := w.pg.ListSIEMIncidentReviews(ctx, source.ID, out.Start.Add(-securitysource.IncidentGap))
	if err != nil {
		log.Printf("[siem-watch] 연결 %d 사건 분류 읽기 실패: %v", source.ID, err)
		return 0
	}
	triage, err := w.pg.ListSIEMTriage(ctx, source.ID)
	if err != nil {
		log.Printf("[siem-watch] 연결 %d 탐지 분류 읽기 실패: %v", source.ID, err)
		return 0
	}
	applySIEMIncidents(out.Detections, reviews, triage, nil)
	return w.notifyIncidents(ctx, source, out.Detections.Incidents)
}

// notifyIncidents queues a notice for each reviewed incident that is news:
//   - an attack chain, unless one was notified for the address since the
//     incident started (for one longer than the range, within the range).
//   - a guessed sign-in, unless notified since its latest. One that also
//     completes the chain is told of once, as the sign-in.
//   - a closed incident that went on, unless notified since it was closed.
//
// An address whose risk notices an analyst muted is left out of all.
func (w *siemAnomalyWatch) notifyIncidents(ctx context.Context, source *db.SecuritySource, incidents []securitysource.OverviewIncident) int {
	mutes, err := w.pg.ListSIEMAnomalyMutes(ctx, source.ID)
	if err != nil {
		log.Printf("[siem-watch] 연결 %d 무시 규칙 읽기 실패: %v", source.ID, err)
		return 0 // left to the next round rather than notifying what an analyst muted
	}
	n := 0
	queue := func(key string, since time.Time, count int, snap notify.Snapshot) {
		ok, err := w.pg.RecordSIEMAnomaly(ctx, db.SIEMNotice{SourceID: source.ID, Key: key, Cooldown: time.Since(since),
			Count: count, Snapshot: snap})
		if err != nil {
			log.Printf("[siem-watch] 연결 %d 사건 알림 기록 실패: %v", source.ID, err)
			return
		}
		if ok {
			n++
		}
	}
	// The latest first: when an address has several chains to tell of at once
	// (the channel was just turned on), its latest is the one sent.
	incidents = slices.Clone(incidents)
	slices.SortStableFunc(incidents, func(a, b securitysource.OverviewIncident) int { return b.End.Compare(a.End) })
	for _, i := range incidents {
		if i.State == securitysource.TriageStateClosed || siemRiskMuted(mutes, i.SourceIP) {
			continue
		}
		if n := len(i.SignIns); n > 0 {
			key, snap := siemSignInNotice(source.ID, source.Name, i)
			queue(key, i.SignIns[n-1].At, n, snap)
		}
		if i.Chain != nil && !signInChain(i) {
			key, snap := siemChainNotice(source.ID, source.Name, i)
			queue(key, i.Start, i.Count, snap)
		}
		if i.State == securitysource.TriageStateReopened && i.Review != nil {
			key, snap := siemReopenedNotice(source.ID, source.Name, i)
			queue(key, i.Review.UpdatedAt, i.New, snap)
		}
	}
	return n
}

// signInChain reports whether a guessed sign-in is what completed the chain.
func signInChain(i securitysource.OverviewIncident) bool {
	return i.Chain != nil && slices.ContainsFunc(i.SignIns, func(s securitysource.SignIn) bool { return s.At.Equal(i.Chain.Success) })
}

// siemSignInNotice is a guessed sign-in's dedupe key and notification: which
// account after how many failures, then what the incident holds.
func siemSignInNotice(sourceID int64, sourceName string, i securitysource.OverviewIncident) (string, notify.Snapshot) {
	detail := siemSignIns(i.SignIns, siemClock)
	if signInChain(i) {
		detail += " · 공격 연쇄: " + siemChainSteps(i.Chain)
	}
	return siemIncidentNotice(sourceID, sourceName, i, siemSignInKeyPrefix, notify.Snapshot{
		VulnClass: "SIEM 로그인 공격 성공", Name: "비밀번호 대입 뒤 로그인 성공", Severity: "high", Summary: detail})
}

// siemSignIns says how an incident's accounts were got into, the latest first.
func siemSignIns(list []securitysource.SignIn, at func(time.Time) string) string {
	parts := make([]string, 0, siemSignInsNamed)
	for _, s := range slices.Backward(list) {
		if len(parts) == siemSignInsNamed {
			break
		}
		account := clipRunes(strings.ToValidUTF8(strings.ReplaceAll(s.Account, "\x00", ""), ""), siemAnomalyTitleSubject)
		if s.Accounts > 0 {
			parts = append(parts, fmt.Sprintf("계정 %s개에 %s번 실패한 뒤 %s에 %s 계정으로 로그인", siemCount(s.Accounts), siemCount(s.Failures), at(s.At), account))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s 계정에 %s번 실패한 뒤 %s에 로그인", account, siemCount(s.Failures), at(s.At)))
	}
	text := strings.Join(parts, ", ")
	if more := len(list) - len(parts); more > 0 {
		text += fmt.Sprintf(" 외 %d개 계정", more)
	}
	return text
}

// siemChainSteps is when each stage of a chain came and how long it took.
func siemChainSteps(c *securitysource.IncidentChain) string {
	took := "1분 안"
	if d := c.Success.Sub(c.Recon); d >= time.Minute {
		took = siemElapsed(d)
	}
	return fmt.Sprintf("정찰 %s → 공격 시도 %s → 성공 응답 %s, %s", siemClock(c.Recon),
		c.Attempt.In(time.Local).Format("15:04"), c.Success.In(time.Local).Format("15:04"), took)
}

// siemChainNotice is an attack chain's dedupe key and notification: when each
// stage came, then what the incident holds.
func siemChainNotice(sourceID int64, sourceName string, i securitysource.OverviewIncident) (string, notify.Snapshot) {
	return siemIncidentNotice(sourceID, sourceName, i, siemChainKeyPrefix, notify.Snapshot{
		VulnClass: "SIEM 공격 연쇄", Name: "공격 연쇄", Severity: "high", Summary: siemChainSteps(i.Chain)})
}

// siemReopenedNotice is the same for a closed incident that went on: how it
// was closed and how much came after.
func siemReopenedNotice(sourceID int64, sourceName string, i securitysource.OverviewIncident) (string, notify.Snapshot) {
	closed := siemClock(i.Review.UpdatedAt) + "에 종료"
	if verdict := siemVerdictLabels[i.Review.Verdict]; verdict != "" {
		closed += "(" + verdict + ")"
	}
	return siemIncidentNotice(sourceID, sourceName, i, siemReopenedKeyPrefix, notify.Snapshot{
		VulnClass: "SIEM 사건", Name: "종료한 사건 다시 이어짐", Severity: siemDetectionSeverity(i.Level),
		Summary: fmt.Sprintf("%s한 사건에 새 탐지 %s건 · 진행 %s", closed, siemCount(i.New), siemStage(i.Stage))})
}

// siemIncidentNotice completes a notice with the address, what the incident
// holds and a link to the trace of its requests, open-ended since it may go on.
func siemIncidentNotice(sourceID int64, sourceName string, i securitysource.OverviewIncident, prefix string, snap notify.Snapshot) (string, notify.Snapshot) {
	ip := strings.ToValidUTF8(strings.ReplaceAll(i.SourceIP, "\x00", ""), "")
	key := prefix + ip
	if len(ip) > siemAnomalyKeyMax {
		sum := sha256.Sum256([]byte(ip))
		key = prefix + "sha256:" + hex.EncodeToString(sum[:])
	}
	// Short and telling first: a channel may clip a long summary, and the
	// rules come last.
	detail := fmt.Sprintf(" · 위험도 %d/%d · 탐지 %s건, 마지막 %s", i.Risk.Score, securitysource.RiskMax, siemCount(i.Count), siemClock(i.End))
	if o := i.Outcomes; o.Success > 0 {
		detail += fmt.Sprintf(" · 성공 응답(2xx) %s건", siemCount(o.Success))
		if o.Large > 0 {
			detail += fmt.Sprintf(", 그중 평소보다 큰 응답 %s건", siemCount(o.Large))
		}
	}
	if len(i.Rules) > 0 {
		// The rules an answered attempt matched first, then the most frequent.
		rules := slices.Clone(i.Rules)
		slices.SortStableFunc(rules, func(a, b securitysource.IncidentRule) int {
			answered := func(r securitysource.IncidentRule) int {
				if r.Success != nil {
					return 0
				}
				return 1
			}
			return cmp.Or(cmp.Compare(answered(a), answered(b)), cmp.Compare(b.Count, a.Count))
		})
		parts := make([]string, 0, siemIncidentRules)
		for _, rule := range rules[:min(len(rules), siemIncidentRules)] {
			parts = append(parts, fmt.Sprintf("%s (%s)", clipRunes(rule.Rule, siemAnomalyTitleSubject), siemCount(rule.Count)))
		}
		detail += " · 규칙 " + strings.Join(parts, ", ")
		if len(rules) > siemIncidentRules {
			detail += fmt.Sprintf(" 외 %d개", len(rules)-siemIncidentRules)
		}
	}
	var trace url.Values
	if ip != "" && len(ip) <= siemLinkValueMax {
		trace = url.Values{"source_ip": {ip}, "from": {i.Start.UTC().Format(time.RFC3339Nano)}}
	}
	snap.Kind = notify.EventSIEMIncident
	snap.Name += " · " + clipRunes(ip, siemAnomalyTitleSubject)
	snap.Summary = sourceName + ": " + snap.Summary + detail
	snap.Link = siemWatchLink(sourceID, trace)
	return key, snap
}

// siemClock is a time in a notice, in the server's zone.
func siemClock(t time.Time) string { return t.In(time.Local).Format("01/02 15:04 MST") }
