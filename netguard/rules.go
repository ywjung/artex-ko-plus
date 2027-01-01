package netguard

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/targetgate"
)

const (
	table   = "artex_guard"
	hitKeep = 2 * time.Minute
)

// state is what the rules are made of. Equal states make equal rules.
type state struct {
	uid       int
	proxyPort int // of the recording proxy, 0 without one
	resolvers []netip.Addr
	own       []targetgate.OwnService
	blocked   []netip.Prefix // for every run
	runs      []run
	devices   []string
}

// run is what one run of an agent gets.
type run struct {
	group   int
	names   int            // the port of its resolver, 0 without one
	relay   int            // the port of its own way into the recording proxy, 0 without one
	blocked []netip.Prefix // besides those for every run
}

// families are the two address families, as nft names them.
var families = []struct {
	name, address string
	is            func(netip.Addr) bool
}{{"ip", "ipv4_addr", netip.Addr.Is4}, {"ip6", "ipv6_addr", netip.Addr.Is6}}

// inetRules filter what programs send the usual way, raw sockets included. A program of
// another user, and a packet that belongs to none, passes.
func (s state) inetRules() string {
	var b strings.Builder
	s.begin(&b, "inet")
	ports := newList[int]()
	for _, o := range s.own {
		if o.Local {
			ports.add(o.Port)
		}
	}
	for _, r := range s.runs {
		ports.add(r.names, r.relay)
	}
	writeSet(&b, "local", "inet_service", "", ports.items)
	s.sets(&b)
	b.WriteString("\tchain refuse {\n")
	for _, f := range families {
		fmt.Fprintf(&b, "\t\tmeta l4proto { tcp, udp } update @hits_%s { meta skgid . meta l4proto . %s daddr . th dport }\n", f.name, f.name)
		fmt.Fprintf(&b, "\t\tmeta l4proto != { tcp, udp } update @others_%s { meta skgid . %s daddr }\n", f.name, f.name)
	}
	b.WriteString("\t\treject with icmpx admin-prohibited\n\t}\n")

	// The ways a run has into this machine, which no rule about its address may close.
	var ways []string
	var names, relays, relayed []string
	for _, r := range s.runs {
		if r.names > 0 {
			ways = append(ways, fmt.Sprintf("%d . %d", r.group, r.names))
			names = append(names, fmt.Sprintf("%d : %d", r.group, r.names))
		}
		if r.relay > 0 {
			ways = append(ways, fmt.Sprintf("%d . %d", r.group, r.relay))
			relays = append(relays, fmt.Sprintf("%d : %d", r.group, r.relay))
			relayed = append(relayed, strconv.Itoa(r.group))
		}
	}
	b.WriteString("\tchain agent {\n")
	if s.proxyPort > 0 {
		if len(relayed) > 0 {
			// Only a new connection is led to the relay. One from before it was there is
			// reset, and the program opens another; after a refusal it would wait.
			fmt.Fprintf(&b, "\t\tmeta skgid { %s } ip daddr 127.0.0.1 tcp dport %d reject with tcp reset\n", strings.Join(relayed, ", "), s.proxyPort)
		}
		fmt.Fprintf(&b, "\t\tip daddr 127.0.0.1 tcp dport %d accept\n", s.proxyPort)
	}
	if len(ways) > 0 {
		fmt.Fprintf(&b, "\t\tip daddr 127.0.0.1 meta l4proto { tcp, udp } meta skgid . th dport { %s } accept\n", strings.Join(ways, ", "))
	}
	b.WriteString("\t\tfib daddr type local meta l4proto { tcp, udp } th dport @local goto refuse\n")
	s.match(&b, "goto refuse")
	b.WriteString("\t}\n")
	fmt.Fprintf(&b, "\tchain out {\n\t\ttype filter hook output priority filter; policy accept;\n\t\tmeta skuid %d goto agent\n\t}\n", s.uid)

	// Before the rules of Docker (-100), which lead lookups to its own name server.
	b.WriteString("\tchain lead {\n\t\ttype nat hook output priority -110; policy accept;\n")
	if len(names) > 0 && len(s.resolvers) > 0 {
		fmt.Fprintf(&b, "\t\tmeta skuid %d ip daddr { %s } meta l4proto { tcp, udp } th dport %d redirect to :meta skgid map { %s }\n", s.uid, join(s.resolvers), dnsPort, strings.Join(names, ", "))
	}
	if len(relays) > 0 && s.proxyPort > 0 {
		fmt.Fprintf(&b, "\t\tmeta skuid %d ip daddr 127.0.0.0/8 tcp dport %d redirect to :meta skgid map { %s }\n", s.uid, s.proxyPort, strings.Join(relays, ", "))
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// frameRules filter the frames that a program with a packet socket hands to a network
// card itself. They never come past the rules above.
func (s state) frameRules() string {
	if len(s.devices) == 0 {
		return ""
	}
	var b strings.Builder
	s.begin(&b, "netdev")
	s.sets(&b)
	b.WriteString("\tchain refuse {\n")
	for _, f := range families {
		fmt.Fprintf(&b, "\t\tupdate @others_%s { meta skgid . %s daddr }\n", f.name, f.name)
	}
	b.WriteString("\t\tdrop\n\t}\n\tchain agent {\n")
	s.match(&b, "goto refuse")
	b.WriteString("\t\tarp daddr ip @blocked_ip drop\n\t}\n")
	devices := make([]string, len(s.devices))
	for i, d := range s.devices {
		devices[i] = strconv.Quote(d)
	}
	fmt.Fprintf(&b, "\tchain out {\n\t\ttype filter hook egress devices = { %s } priority filter; policy accept;\n\t\tmeta skuid %d goto agent\n\t}\n}\n", strings.Join(devices, ", "), s.uid)
	return b.String()
}

// begin replaces the table in one step: a table that is not there cannot be deleted.
func (s state) begin(b *strings.Builder, family string) {
	fmt.Fprintf(b, "table %s %s\ndelete table %s %s\ntable %s %s {\n", family, table, family, table, family, table)
}

func (s state) sets(b *strings.Builder) {
	for _, f := range families {
		own := newList[string]()
		for _, o := range s.own {
			for _, a := range o.Addrs {
				if f.is(a) {
					own.add(fmt.Sprintf("%s . %d", a, o.Port))
				}
			}
		}
		writeSet(b, "own_"+f.name, f.address+" . inet_service", "", own.items)
		writeSet(b, "blocked_"+f.name, f.address, "interval", of(s.blocked, f.is))
		for _, r := range s.runs {
			if p := of(r.blocked, f.is); len(p) > 0 {
				writeSet(b, fmt.Sprintf("run%d_%s", r.group, f.name), f.address, "interval", p)
			}
		}
		fmt.Fprintf(b, "\tset hits_%s { type gid . inet_proto . %s . inet_service; flags dynamic,timeout; timeout %ds; size 65535; }\n", f.name, f.address, int(hitKeep.Seconds()))
		fmt.Fprintf(b, "\tset others_%s { type gid . %s; flags dynamic,timeout; timeout %ds; size 65535; }\n", f.name, f.address, int(hitKeep.Seconds()))
	}
}

// match sends what goes to a blocked address to verdict.
func (s state) match(b *strings.Builder, verdict string) {
	for _, f := range families {
		fmt.Fprintf(b, "\t\tmeta l4proto { tcp, udp } %s daddr . th dport @own_%s %s\n", f.name, f.name, verdict)
		fmt.Fprintf(b, "\t\t%s daddr @blocked_%s %s\n", f.name, f.name, verdict)
		for _, r := range s.runs {
			if len(of(r.blocked, f.is)) > 0 {
				fmt.Fprintf(b, "\t\tmeta skgid %d %s daddr @run%d_%s %s\n", r.group, f.name, r.group, f.name, verdict)
			}
		}
	}
}

func of(prefixes []netip.Prefix, is func(netip.Addr) bool) (out []netip.Prefix) {
	for _, p := range prefixes {
		if is(p.Addr()) {
			out = append(out, p)
		}
	}
	return out
}

func writeSet[T any](b *strings.Builder, name, kind, flags string, items []T) {
	fmt.Fprintf(b, "\tset %s { type %s; ", name, kind)
	if flags != "" {
		fmt.Fprintf(b, "flags %s; auto-merge; ", flags)
	}
	if len(items) > 0 {
		fmt.Fprintf(b, "elements = { %s }; ", join(items))
	}
	b.WriteString("}\n")
}

func join[T any](items []T) string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = fmt.Sprint(item)
	}
	return strings.Join(out, ", ")
}

// list keeps what is added once and in order; the zero value of T is left out.
type list[T comparable] struct{ items []T }

func newList[T comparable]() *list[T] { return &list[T]{} }

func (l *list[T]) add(items ...T) {
	var none T
	for _, item := range items {
		if item != none && !slices.Contains(l.items, item) {
			l.items = append(l.items, item)
		}
	}
}

// hit is a connection that was refused, as the sets of the kernel tell it.
type hit struct {
	group int
	proto string // "" when it has no ports
	addr  netip.Addr
	port  int
	at    time.Time // the last time, to the second
}

// readHits reads the sets hits_* and others_* out of what `nft -j list table` prints.
func readHits(raw []byte, now time.Time) (out []hit) {
	var list struct {
		Nftables []struct {
			Set struct {
				Name string          `json:"name"`
				Elem json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	for _, item := range list.Nftables {
		ports := strings.HasPrefix(item.Set.Name, "hits_")
		if !ports && !strings.HasPrefix(item.Set.Name, "others_") {
			continue
		}
		var elements []struct {
			Elem struct {
				Val struct {
					Concat []any `json:"concat"`
				} `json:"val"`
				Expires float64 `json:"expires"`
			} `json:"elem"`
		}
		if json.Unmarshal(item.Set.Elem, &elements) != nil {
			continue
		}
		for _, e := range elements {
			key := make([]string, len(e.Elem.Val.Concat))
			for i, v := range e.Elem.Val.Concat {
				key[i] = fmt.Sprint(v)
			}
			h := hit{at: now.Add(time.Duration(e.Elem.Expires)*time.Second - hitKeep)}
			switch {
			case ports && len(key) == 4:
				h.proto = key[1]
				h.addr, _ = netip.ParseAddr(key[2])
				h.port, _ = strconv.Atoi(key[3])
			case !ports && len(key) == 2:
				h.addr, _ = netip.ParseAddr(key[1])
			}
			if h.group, _ = strconv.Atoi(key[0]); h.addr.IsValid() {
				out = append(out, h)
			}
		}
	}
	return out
}
