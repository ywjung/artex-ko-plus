package targetgate

import (
	"cmp"
	"context"
	"net/netip"
	"slices"

	"github.com/Autumn-27/artex/db"
)

// Limits are the block rules the way the network can apply them (package netguard): to
// an address that is connected to and to a name that is looked up.
type Limits struct {
	global, own []db.AssetInterceptRule
}

// Limits returns the global rules and those of the task.
func (g *Gate) Limits(taskID int64) (Limits, error) {
	global, err := g.blockRules(0)
	if err != nil {
		return Limits{}, err
	}
	l := Limits{global: global}
	if taskID > 0 {
		own, _, err := g.source.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return Limits{}, err
		}
		l.own = enabled(own)
	}
	return l, nil
}

// Plus adds the own rules of other.
func (l Limits) Plus(other Limits) Limits {
	l.own = slices.Concat(l.own, other.own)
	return l
}

// Empty reports whether there is no rule at all.
func (l Limits) Empty() bool { return len(l.global)+len(l.own) == 0 }

// HasOwn reports whether there are rules besides the global ones.
func (l Limits) HasOwn() bool { return len(l.own) > 0 }

// Global and Own return the addresses the rules stand for, sorted.
func (l Limits) Global() []netip.Prefix { return prefixes(l.global) }
func (l Limits) Own() []netip.Prefix    { return prefixes(l.own) }

func prefixes(rules []db.AssetInterceptRule) (out []netip.Prefix) {
	for _, r := range rules {
		if p, ok := rulePrefix(r); ok && !p.Addr().Is4In6() {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	return slices.Compact(out)
}

// Address says which rule covers an address, shown as text.
func (l Limits) Address(a netip.Addr, text string) Verdict {
	return l.find(target{span: oneAddr(a), text: text}, addressRule)
}

// Name says which rule covers a name. What a name is looked up for is not known, so the
// sites agents may read (referenceHosts) stay reachable.
func (l Limits) Name(name string) Verdict {
	t, ok := hostTarget(name)
	if !ok || t.host == "" {
		return Verdict{}
	}
	t.web = true
	return l.find(t, func(r db.AssetInterceptRule) bool { return r.Kind == "exact_domain" || r.Kind == "fuzzy_domain" })
}

func (l Limits) find(t target, kind func(db.AssetInterceptRule) bool) Verdict {
	for _, r := range slices.Concat(l.global, l.own) {
		if kind(r) && matches(r, t) {
			return blocked(r, t.text)
		}
	}
	return Verdict{}
}

// OwnService is a service of ARTEX itself with the addresses it is reached at.
type OwnService struct {
	Endpoint
	Local bool // on this machine, at any of its addresses
	Addrs []netip.Addr
}

// OwnServices finds the addresses of the services ARTEX runs on. One that shares its
// address with other sites (sharedPorts) is left out: the network cannot tell them apart.
func (g *Gate) OwnServices(ctx context.Context) (out []OwnService) {
	ctx, cancel := context.WithTimeout(ctx, lookupBudget)
	defer cancel()
	local := localAddresses()
	for _, e := range g.ownEndpoints() {
		host := normalName(e.Host)
		if sharedPorts[e.Port] && siteName(host) {
			continue
		}
		s := OwnService{Endpoint: e}
		for _, a := range g.hostAddresses(ctx, host) {
			if thisMachine(a, local) {
				s.Local = true
			} else {
				s.Addrs = append(s.Addrs, a)
			}
		}
		slices.SortFunc(s.Addrs, netip.Addr.Compare)
		out = append(out, s)
	}
	return out
}

// Refused is the verdict on a connection to s.
func (s OwnService) Refused(text string) Verdict {
	return Verdict{Blocked: true, Reason: msgOwnService + s.Name + "]" + msgTarget + text, RuleName: ruleOwnService + s.Name}
}
