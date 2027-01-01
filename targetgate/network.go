package targetgate

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"sync"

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
		for _, p := range rulePrefixes(r) {
			if !p.Addr().Is4In6() {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	return slices.Compact(out)
}

// TextOnly reports whether a rule about addresses names no range of them, so that it is only
// compared with what a command says.
func TextOnly(r db.AssetInterceptRule) bool {
	return addressRule(r) && len(prefixes([]db.AssetInterceptRule{r})) == 0
}

// Address says which rule covers an address, shown as text.
func (l Limits) Address(a netip.Addr, text string) Verdict {
	return l.find(target{span: oneAddr(a), text: text}, addressRule)
}

// Name says which rule covers a name, or one of the names it is an alias of. What a name
// is looked up for is not known, so the sites agents may read (referenceHosts) stay
// reachable.
func (l Limits) Name(name string, aliases ...string) Verdict {
	t, ok := hostTarget(name)
	if !ok || t.host == "" {
		return Verdict{}
	}
	t.web = true
	for _, t := range append([]target{t}, t.aliases(aliases)...) {
		if v := l.find(t, nameRule); v.Blocked {
			return v
		}
	}
	return Verdict{}
}

// aliases are the names t is an alias of, as targets of their own.
func (t target) aliases(names []string) (out []target) {
	for _, name := range names {
		if name = normalName(name); name != "" && name != t.host {
			out = append(out, target{text: t.text + msgAlias + clip(name) + ")", host: name, asked: t.host, web: t.web})
		}
	}
	return out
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
// One whose name server gives no answer comes without an address.
func (g *Gate) OwnServices(ctx context.Context) (out []OwnService) {
	ctx, cancel := context.WithTimeout(ctx, lookupBudget)
	defer cancel()
	for _, e := range g.ownEndpoints() {
		if !sharedPorts[e.Port] || !siteName(normalName(e.Host)) {
			out = append(out, OwnService{Endpoint: e})
		}
	}
	local := localAddresses()
	var lookups sync.WaitGroup
	for i := range out {
		s := &out[i]
		lookups.Go(func() {
			for _, a := range g.ownAddresses(ctx, normalName(s.Host)) {
				if thisMachine(a, local) {
					s.Local = true
				} else {
					s.Addrs = append(s.Addrs, a)
				}
			}
			slices.SortFunc(s.Addrs, netip.Addr.Compare)
		})
	}
	lookups.Wait()
	return out
}

// ownAddresses looks up the host of a service. One that gets no answer in time is not
// waited for again: from then on it is looked up aside, and found the next time.
func (g *Gate) ownAddresses(ctx context.Context, host string) []netip.Addr {
	g.mu.Lock()
	asking, silent := g.silent[host]
	if silent {
		g.silent[host] = true
	}
	g.mu.Unlock()
	if !silent {
		addrs := g.hostAddresses(ctx, host)
		g.answered(ctx, host)
		return addrs
	}
	if !asking {
		go func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lookupBudget)
			defer cancel()
			g.hostAddresses(ctx, host) // remembers what it finds
			g.answered(ctx, host)
		}()
	}
	return nil
}

// answered notes whether the lookup of a host was over before its time was.
func (g *Gate) answered(ctx context.Context, host string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if ctx.Err() != nil {
		g.silent[host] = false
	} else {
		delete(g.silent, host)
	}
}

// Refused is the verdict on a connection to s.
func (s OwnService) Refused(text string) Verdict {
	return Verdict{Blocked: true, Reason: msgOwnService + s.Name + "]" + msgTarget + text, RuleName: ruleOwnService + s.Name}
}
