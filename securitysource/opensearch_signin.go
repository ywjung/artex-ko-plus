package securitysource

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// Guessed sign-ins. Incidents are built from what the rules matched, and no
// rule matches the request that ends a password attack: a correct password is
// an ordinary sign-in. So for each address whose failures look like guessing,
// the logs are asked for the first 2xx on the same path as the same account.
// What is found joins the incident as its furthest stage.

const (
	// signInFailures is how often an address fails on one account before
	// getting in to it reads as a guess, not as an owner who mistyped.
	signInFailures = 10
	// signInShared is the same for an account several addresses attack at
	// once (AnomalyAccountAttack), each of them a few times.
	signInShared = 3
	signInProbes = 50 // address and account pairs looked up, the latest first
	signInPaths  = 5  // paths per pair
)

// SignIn is an account an address got into after guessing.
type SignIn struct {
	Account string    `json:"account"`
	At      time.Time `json:"at"`
	// Failures is how often the address had failed on the account or, with
	// Accounts, on that many of them.
	Failures int `json:"failures"`
	Accounts int `json:"accounts,omitempty"`
}

// failedSignIn is whether the matched request was refused as an account.
func (r *outcomeRecord) failedSignIn() bool {
	return r.account != "" && (r.status == "401" || r.status == "403")
}

// signInProbe is one address and account to look for a success of: after the
// failures that make it guessing, before the incident they belong to ends.
type signInProbe struct {
	ip, account  string
	spray        bool
	paths        []string
	after, until time.Time
	failed       []*outcomeRecord // the address's in the incident, each request once
}

// signInProbes finds what to look up in the detections' failures. An address
// failing on many accounts is looked up for the accounts its anomaly says it
// got into, unless those are more than it failed on (an office behind one
// address).
func (o *outcomeRecords) signInProbes(anomalies []OverviewAnomaly) []signInProbe {
	shared := map[string]bool{}
	sprayed := map[string][]string{}
	for _, a := range anomalies {
		switch {
		case a.Kind == AnomalyAccountAttack:
			shared[a.Subject] = true
		case a.Kind == AnomalyPasswordSpray && a.Succeeded > 0 && a.Succeeded < a.Accounts:
			for _, account := range a.SucceededBy {
				sprayed[a.Subject] = append(sprayed[a.Subject], account.Key)
			}
		}
	}
	var out []signInProbe
	for ip, sittings := range o.sittings() {
		if _, err := netip.ParseAddr(ip); err != nil {
			continue // an ip field refuses it, and then the whole search
		}
		for _, records := range sittings {
			var failed []*outcomeRecord
			seen := map[string]bool{}
			for _, r := range records {
				// One request may match several rules.
				if !r.failedSignIn() || r.docID != "" && seen[r.docID] {
					continue
				}
				seen[r.docID] = true
				failed = append(failed, r)
			}
			until := records[len(records)-1].at.Add(IncidentGap)
			add := func(account string, spray bool, tried []*outcomeRecord, after time.Time) {
				p := signInProbe{ip: ip, account: account, spray: spray, after: after, until: until, failed: failed}
				for _, r := range tried {
					if r.path != "" && len(p.paths) < signInPaths && !slices.Contains(p.paths, r.path) {
						p.paths = append(p.paths, r.path)
					}
				}
				out = append(out, p)
			}
			byAccount := map[string][]*outcomeRecord{}
			var spread time.Time // when it had failed on many accounts
			for _, r := range failed {
				byAccount[r.account] = append(byAccount[r.account], r)
				if spread.IsZero() && len(byAccount) == loginAccountsMin {
					spread = r.at
				}
			}
			guessed := map[string]bool{}
			for account, tried := range byAccount {
				limit := signInFailures
				if shared[account] {
					limit = signInShared
				}
				if len(tried) >= limit {
					guessed[account] = true
					add(account, false, tried, tried[limit-1].at)
				}
			}
			if !spread.IsZero() {
				for _, account := range sprayed[ip] {
					if !guessed[account] {
						add(account, true, failed, spread)
					}
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b signInProbe) int {
		return cmp.Or(b.after.Compare(a.after), cmp.Compare(a.ip, b.ip), cmp.Compare(a.account, b.account))
	})
	return out[:min(len(out), signInProbes)]
}

// signIn is the probe's success at at, with the failures before it.
func (p signInProbe) signIn(at time.Time) *SignIn {
	out := &SignIn{Account: p.account, At: at}
	accounts := map[string]bool{}
	for _, r := range p.failed {
		if r.at.After(at) || !p.spray && r.account != p.account {
			continue
		}
		out.Failures++
		accounts[r.account] = true
	}
	if p.spray {
		out.Accounts = len(accounts)
	}
	return out
}

// addSignIns looks the probes up in the indexes the findings streams name
// and adds a record for each success, so that it takes part in its address's
// incident as a detection does.
func (d *OverviewDetections) addSignIns(ctx context.Context, c Config, auth Credentials, plans []openSearchFindingsPlan, f OverviewFields, anomalies []OverviewAnomaly) error {
	if f.User == "" || f.SourceIP == "" || d.records.statusField == "" {
		return nil
	}
	probes := d.records.signInProbes(anomalies)
	if len(probes) == 0 {
		return nil
	}
	first := map[int]time.Time{}
	searched := map[[2]string]bool{}
	for _, plan := range plans {
		key := [2]string{plan.Index, plan.Dataset}
		if searched[key] {
			continue
		}
		searched[key] = true
		body, err := json.Marshal(signInBody(c, plan, f, d.records.statusField, probes))
		if err != nil {
			return err
		}
		raw, _, err := openSearchSearch(ctx, c, auth, plan.Index, body)
		if err != nil {
			return err
		}
		var payload struct {
			Aggregations struct {
				Probes *struct {
					Buckets map[string]struct {
						First struct {
							Hits struct {
								Hits []openSearchHit `json:"hits"`
							} `json:"hits"`
						} `json:"first"`
					} `json:"buckets"`
				} `json:"probes"`
			} `json:"aggregations"`
		}
		if json.Unmarshal(raw, &payload) != nil || payload.Aggregations.Probes == nil {
			return fmt.Errorf("%w: 로그인 성공 조회 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		for name, bucket := range payload.Aggregations.Probes.Buckets {
			i, err := strconv.Atoi(name)
			if err != nil || i < 0 || i >= len(probes) || len(bucket.First.Hits.Hits) == 0 {
				continue
			}
			if _, at, ok := openSearchHitDocument(c, bucket.First.Hits.Hits[0]); ok && (first[i].IsZero() || at.Before(first[i])) {
				first[i] = at
			}
		}
	}
	for _, i := range slices.Sorted(maps.Keys(first)) {
		d.records.list = append(d.records.list, &outcomeRecord{sourceIP: probes[i].ip, at: first[i], success: true, signIn: probes[i].signIn(first[i])})
	}
	return nil
}

func signInBody(c Config, plan openSearchFindingsPlan, f OverviewFields, statusField string, probes []signInProbe) map[string]any {
	term := func(field string, value any) any { return map[string]any{"term": map[string]any{field: value}} }
	within := func(from, to time.Time) any {
		return map[string]any{"range": map[string]any{c.TimestampField: map[string]any{
			"gt": from.UTC().Format(time.RFC3339Nano), "lt": to.UTC().Format(time.RFC3339Nano)}}}
	}
	from, to := probes[0].after, probes[0].until
	filters := map[string]any{}
	for i, p := range probes {
		if p.after.Before(from) {
			from = p.after
		}
		if p.until.After(to) {
			to = p.until
		}
		filter := []any{term(f.SourceIP, p.ip), term(f.User, p.account), within(p.after, p.until)}
		if f.Path != "" && len(p.paths) > 0 {
			filter = append(filter, map[string]any{"terms": map[string]any{f.Path: p.paths}})
		}
		filters[strconv.Itoa(i)] = map[string]any{"bool": map[string]any{"filter": filter}}
	}
	filter := []any{within(from, to), map[string]any{"range": map[string]any{statusField: map[string]any{"gte": 200, "lt": 300}}}}
	if plan.Dataset != "" {
		filter = append(filter, term(c.SourcetypeField, plan.Dataset))
	}
	return map[string]any{"size": 0, "track_total_hits": false, "timeout": openSearchSearchTimeout,
		"query": map[string]any{"bool": map[string]any{"filter": filter}},
		"aggs": map[string]any{"probes": map[string]any{"filters": map[string]any{"filters": filters},
			"aggs": map[string]any{"first": map[string]any{"top_hits": map[string]any{"size": 1, "_source": []string{c.TimestampField},
				"sort":            []any{map[string]any{c.TimestampField: map[string]any{"order": "asc", "unmapped_type": "date"}}},
				"docvalue_fields": []any{map[string]any{"field": c.TimestampField, "format": openSearchTimeFormat}}}}}}},
	}
}
