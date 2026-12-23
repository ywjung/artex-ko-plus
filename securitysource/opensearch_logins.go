package securitysource

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Sign-in attacks by account. Counting an address's failures misses the two
// ways they are spread: many addresses taking turns on one account, each
// below any limit, and one address trying a few passwords on many accounts.
// Both need the audit logs to name the account a request signed in as.

const (
	loginSourcesMin  = 5  // addresses failing on one account
	loginSourcesHigh = 20 // from which it is high
	loginAccountsMin = 10 // accounts one address fails on
	loginAccountHigh = 50 // from which it is high
	loginTargets     = 20 // accounts and addresses examined, most spread first
	// loginAnswered is how many addresses per account are looked at for a 2xx,
	// those with one first.
	loginAnswered = 200
	loginNamed    = 3 // addresses or accounts named per anomaly
)

// overviewLoginAggs adds, within the 401 and 403 responses, the accounts by
// the addresses that failed on them and the addresses by the accounts.
func overviewLoginAggs(aggs map[string]any, f OverviewFields, m artexMarks) {
	if f.User == "" || f.SourceIP == "" {
		return
	}
	spread := func(by, over string) map[string]any {
		return map[string]any{
			"terms": map[string]any{"field": by, "size": loginTargets, "order": map[string]any{"distinct": "desc"}},
			"aggs":  map[string]any{"distinct": map[string]any{"cardinality": map[string]any{"field": over}}},
		}
	}
	accounts := spread(f.User, f.SourceIP)
	accounts["aggs"].(map[string]any)["sources"] = overviewTerms(f.SourceIP, loginNamed)
	aggs["logins"] = map[string]any{"filter": namesAccount(f.User),
		"aggs": map[string]any{"accounts": m.withAggs(accounts), "sprays": m.withAggs(spread(f.SourceIP, f.User))}}
}

// noAccount is how a log may write that a request names no account: an empty
// value or, as web servers do, a dash.
var noAccount = []string{"", "-"}

// namesAccount keeps the requests that name an account.
func namesAccount(field string) map[string]any {
	return map[string]any{"bool": map[string]any{"filter": []any{map[string]any{"exists": map[string]any{"field": field}}},
		"must_not": []any{map[string]any{"terms": map[string]any{field: noAccount}}}}}
}

// loginTarget is the failures on one account, or of one address.
type loginTarget struct {
	failures, distinct int
	sources            overviewTally
	marks              requestMarks
}

type loginInput struct {
	accounts map[string]*loginTarget
	sprays   map[string]*loginTarget // by address
}

func (in *loginInput) add(accounts, sprays *overviewBuckets) {
	for _, set := range []struct {
		dst  map[string]*loginTarget
		list *overviewBuckets
	}{{in.accounts, accounts}, {in.sprays, sprays}} {
		if set.list == nil {
			continue
		}
		for _, bucket := range set.list.Buckets {
			key := overviewKey(bucket.Key)
			t := set.dst[key]
			if t == nil {
				t = &loginTarget{sources: overviewTally{}}
				set.dst[key] = t
			}
			t.failures += bucket.DocCount
			if bucket.Distinct != nil && bucket.Distinct.Value != nil {
				t.distinct += int(*bucket.Distinct.Value)
			}
			t.sources.add(bucket.Sources)
			t.marks.add(bucket.Artex, bucket.Unverified)
		}
	}
}

// anomalies are the accounts and addresses spread widely enough.
func (in *loginInput) anomalies() []OverviewAnomaly {
	var out []OverviewAnomaly
	for account, t := range in.accounts {
		if t.distinct < loginSourcesMin || t.failures < anomalyAuthMin {
			continue
		}
		found := OverviewAnomaly{Kind: AnomalyAccountAttack, Severity: "medium", Subject: account, Count: t.failures,
			SourceCount: t.distinct, Sources: t.sources.top(loginNamed)}
		if t.distinct >= loginSourcesHigh || t.failures >= anomalyAuthHigh {
			found.Severity = "high"
		}
		found.mark(t.marks)
		out = append(out, found)
	}
	for source, t := range in.sprays {
		if t.distinct < loginAccountsMin {
			continue
		}
		found := OverviewAnomaly{Kind: AnomalyPasswordSpray, Severity: "medium", Subject: source, Count: t.failures, Accounts: t.distinct}
		if t.distinct >= loginAccountHigh {
			found.Severity = "high"
		}
		found.mark(t.marks)
		out = append(out, found)
	}
	return out
}

// attemptAnomaly is whether the kind is an attack attempt by the address it
// names, not reconnaissance.
func attemptAnomaly(kind string) bool {
	return kind == AnomalyAuthFailures || kind == AnomalyPasswordSpray
}

// overviewLoginSuccess looks, only when there is a sign-in attack, for the
// 2xx responses that may be a guess that worked: on the account, to an
// address that also failed on it; to the address, on any account. That makes
// it high, unless the address signs in to more accounts than it fails on, as
// an office behind one address does.
func overviewLoginSuccess(ctx context.Context, c Config, auth Credentials, passes []*overviewPass, out *Overview, logs *OverviewLogs) error {
	var accounts, sources []string
	for _, a := range logs.Anomalies {
		switch a.Kind {
		case AnomalyAccountAttack:
			accounts = append(accounts, a.Subject)
		case AnomalyPasswordSpray:
			sources = append(sources, a.Subject)
		}
	}
	if len(accounts)+len(sources) == 0 {
		return nil
	}
	guessed := map[string]overviewTally{}  // by account, the addresses that failed and got in
	signedIn := map[string]overviewTally{} // by address, the accounts it got into, the most frequent
	accountsIn := map[string]int{}         // and how many
	for _, p := range passes {
		f := p.fields
		if f.User == "" || f.SourceIP == "" || !p.numericStatus {
			continue
		}
		body, err := json.Marshal(overviewLoginSuccessBody(c, p, out.Start, out.End, accounts, p.sourceValues(sources)))
		if err != nil {
			return err
		}
		raw, resp, err := openSearchSearch(ctx, c, auth, p.target(), body)
		if err != nil {
			return fmt.Errorf("%w (감사 로그 인덱스 %s)", err, p.label())
		}
		if !resp.shardsComplete() {
			out.Warnings = append(out.Warnings, "일부 샤드가 제때 응답하지 않아 "+p.label()+"에서 로그인 공격이 성공했는지 다 확인하지 못했을 수 있습니다")
		}
		var payload struct {
			Aggregations struct {
				Accounts, Sources struct {
					Keys *overviewBuckets `json:"keys"`
				}
			} `json:"aggregations"`
		}
		if json.Unmarshal(raw, &payload) != nil {
			return fmt.Errorf("%w: 로그인 성공 집계 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		if keys := payload.Aggregations.Accounts.Keys; keys != nil {
			for _, account := range keys.Buckets {
				if account.Sources == nil {
					continue
				}
				key := overviewKey(account.Key)
				for _, source := range account.Sources.Buckets {
					if source.OK.count() > 0 && source.Failed.count() > 0 {
						if guessed[key] == nil {
							guessed[key] = overviewTally{}
						}
						guessed[key][overviewKey(source.Key)] += source.OK.count()
					}
				}
			}
		}
		if keys := payload.Aggregations.Sources.Keys; keys != nil {
			for _, source := range keys.Buckets {
				key := overviewKey(source.Key)
				if source.Distinct != nil && source.Distinct.Value != nil {
					accountsIn[key] += int(*source.Distinct.Value)
				}
				if signedIn[key] == nil {
					signedIn[key] = overviewTally{}
				}
				signedIn[key].add(source.Users)
			}
		}
	}
	for i := range logs.Anomalies {
		a := &logs.Anomalies[i]
		switch a.Kind {
		case AnomalyAccountAttack:
			if a.Succeeded = len(guessed[a.Subject]); a.Succeeded > 0 {
				a.Severity, a.SucceededBy = "high", guessed[a.Subject].top(loginNamed)
			}
		case AnomalyPasswordSpray:
			if a.Succeeded = accountsIn[a.Subject]; a.Succeeded > 0 {
				a.SucceededBy = signedIn[a.Subject].top(loginNamed)
			}
			if a.Succeeded > 0 && a.Succeeded < a.Accounts {
				a.Severity = "high"
			}
		}
	}
	sortAnomalies(logs.Anomalies)
	return nil
}

func overviewLoginSuccessBody(c Config, p *overviewPass, start, end time.Time, accounts, sources []string) map[string]any {
	f := p.fields
	failed := map[string]any{"terms": map[string]any{f.Status: []string{"401", "403"}}}
	ok := map[string]any{"range": map[string]any{f.Status: map[string]any{"gte": 200, "lt": 300}}}
	aggs := map[string]any{}
	if len(accounts) > 0 {
		bySource := overviewTerms(f.SourceIP, loginAnswered)
		bySource["terms"].(map[string]any)["order"] = map[string]any{"ok": "desc"}
		bySource["aggs"] = map[string]any{"ok": map[string]any{"filter": ok}, "failed": map[string]any{"filter": failed}}
		byAccount := overviewTerms(f.User, len(accounts))
		byAccount["aggs"] = map[string]any{"sources": bySource}
		aggs["accounts"] = map[string]any{"filter": map[string]any{"terms": map[string]any{f.User: accounts}}, "aggs": map[string]any{"keys": byAccount}}
	}
	if len(sources) > 0 {
		bySource := overviewTerms(f.SourceIP, len(sources))
		bySource["aggs"] = map[string]any{"distinct": map[string]any{"cardinality": map[string]any{"field": f.User}},
			"users": overviewTerms(f.User, loginNamed)}
		aggs["sources"] = map[string]any{"filter": map[string]any{"bool": map[string]any{"filter": []any{ok, namesAccount(f.User),
			map[string]any{"terms": map[string]any{f.SourceIP: sources}}}}}, "aggs": map[string]any{"keys": bySource}}
	}
	return map[string]any{"size": 0, "track_total_hits": false, "timeout": openSearchSearchTimeout,
		"query": map[string]any{"bool": map[string]any{"filter": slices.Concat(
			[]any{openSearchRange(c.TimestampField, start, end)}, p.scope(c))}},
		"aggs": aggs}
}
