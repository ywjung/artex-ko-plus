// Package netguard refuses the connections of agents to blocked targets where the
// container meets its network.
//
// targetgate reads destinations out of commands before they run. What a program works
// out while it runs is not in there. Agents run as a user of their own (agentuser), and
// every run gets a group of its own here, so that the kernel can tell its packets apart:
// the rules that apply to every task, those of the task, and the services ARTEX itself
// runs on hold for all it sends, whatever sends it. Name lookups go through a resolver
// that knows the rules about names.
//
// It needs nftables and the right to use it (NET_ADMIN), which the app has in the Docker
// images and its agents do not. Elsewhere it stays off, and what targetgate does remains.
package netguard

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agentuser"
	"github.com/Autumn-27/artex/targetgate"
)

const (
	tick     = 3 * time.Second
	nftWait  = 10 * time.Second
	maxNoted = 5  // addresses named in one note to the agent
	maxPorts = 20 // kept for an address
)

// Config says what there is to guard.
type Config struct {
	UID, GID  int // of the user that agents run as
	Gate      *targetgate.Gate
	ProxyPort int // of the recording proxy, 0 without one
	// Relay opens a way into the recording proxy that is judged by the rules of a task.
	Relay func(taskID int64) (port int, stop func(), err error)
	// Record notes that a connection of the run of ctx was refused.
	Record func(ctx context.Context, r Refusal)
	// Frame words what was refused for the agent.
	Frame func(reason string) string
}

// Refusal is a connection or a name lookup that was refused.
type Refusal struct {
	targetgate.Verdict
	Address string   // or the name
	Ports   []string // "443/tcp"
}

// Status says whether the guard works, for the user.
type Status struct {
	On     bool   `json:"on"`
	Reason string `json:"reason,omitempty"` // why it is off
	// Frames reports that programs which build their own network frames are held too.
	Frames bool `json:"frames"`
}

// Guard keeps the rules of the kernel in step with the block lists and the runs. A nil
// Guard lets everything through.
type Guard struct {
	cfg       Config
	resolvers []netip.Addr
	search    []string // the domains programs put behind a name
	nft       func(ctx context.Context, script string, args ...string) ([]byte, error)
	devices   func() []string
	wake      chan struct{}
	able      bool // nftables is here

	mu      sync.Mutex
	status  Status
	applied string
	seq     int
	lanes   map[int]*lane
	// other is for programs that lost the mark of their run.
	other *lane
	own   []targetgate.OwnService
}

// lane is what belongs to one run.
type lane struct {
	ctx     context.Context
	taskID  int64
	group   int
	names   *resolver
	relay   int
	stop    func()              // of the relay
	refused map[string]*refused // by address and rule

	mu     sync.Mutex // the resolver reads limits while the guard writes them
	limits targetgate.Limits
}

type refused struct {
	Refusal
	at     time.Time
	logged bool
	told   bool // the agent knows
}

// Start puts the rules in place and keeps them up to date until ctx ends. When that is
// not possible here, the log and Status say why.
func Start(ctx context.Context, cfg Config) *Guard {
	g := newGuard(cfg)
	if _, err := exec.LookPath("nft"); err != nil {
		g.off(errors.New("nftables 가 설치되어 있지 않습니다"))
		return g
	}
	g.able = true
	own := g.services(ctx)
	g.mu.Lock()
	g.refresh(ctx, own)
	on := g.status.On
	g.mu.Unlock()
	if on {
		log.Printf("[netguard] 에이전트가 자산 차단 대상과 ARTEX 가 쓰는 서비스로 보내는 연결을 네트워크에서 막습니다")
	}
	go g.loop(ctx)
	return g
}

func newGuard(cfg Config) *Guard {
	g := &Guard{cfg: cfg, nft: runNft, devices: devices, wake: make(chan struct{}, 1), lanes: map[int]*lane{}}
	g.resolvers, g.search = systemResolvers("/etc/resolv.conf")
	g.other = g.newLane(context.Background(), cfg.GID, 0)
	return g
}

func (g *Guard) newLane(ctx context.Context, group int, taskID int64) *lane {
	l := &lane{ctx: ctx, group: group, taskID: taskID, refused: map[string]*refused{}}
	var err error
	if len(g.resolvers) > 0 {
		servers := make([]string, len(g.resolvers))
		for i, a := range g.resolvers {
			servers[i] = netip.AddrPortFrom(a, dnsPort).String()
		}
		l.names, err = newResolver(servers, func(name string, aliases []string) bool { return g.refuseName(l, name, aliases) })
	}
	if err != nil {
		log.Printf("[netguard] 이름 조회를 검사하지 못합니다: %v", err)
	}
	return l
}

func (l *lane) close() {
	l.names.close()
	if l.stop != nil {
		l.stop()
	}
}

// Kick makes the guard look at the rules now, after they were changed.
func (g *Guard) Kick() {
	if g == nil {
		return
	}
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

func (g *Guard) loop(ctx context.Context) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		kicked := false
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-g.wake:
			kicked = true
		}
		if !kicked && !g.busy() {
			continue
		}
		own := g.services(ctx)
		g.mu.Lock()
		g.collect(ctx)
		g.refresh(ctx, own)
		g.mu.Unlock()
	}
}

func (g *Guard) busy() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.lanes) > 0
}

// services finds the services of ARTEX itself. Do not call it with g.mu held: it may wait
// for a name server, and every command that ends would wait with it.
func (g *Guard) services(ctx context.Context) []targetgate.OwnService {
	return g.cfg.Gate.OwnServices(context.WithoutCancel(ctx))
}

// Status is safe on a nil Guard.
func (g *Guard) Status() Status {
	if g == nil {
		return Status{Reason: "에이전트 명령이 앱과 같은 사용자로 실행됩니다"}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.status
}

// Enter gives the run of ctx a group of its own, with the rules in place. The returned
// function takes them back. Without the guard the group is 0.
func (g *Guard) Enter(ctx context.Context, taskID int64) (group int, leave func()) {
	if g == nil || !g.able {
		return 0, func() {}
	}
	own := g.services(ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.status.On {
		g.refresh(ctx, own)
	}
	if !g.status.On {
		return 0, func() {}
	}
	for group == 0 || g.lanes[group] != nil {
		group = agentuser.FirstGroup + g.seq%agentuser.Groups
		g.seq++
	}
	l := g.newLane(ctx, group, taskID)
	g.lanes[group] = l
	g.refresh(ctx, own)
	return group, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.collect(context.WithoutCancel(ctx))
		delete(g.lanes, group)
		l.close()
		g.Kick()
	}
}

// Refused tells the agent of a run what was refused since it was last told, "" when
// nothing was. A program only sees that a host does not answer, and the agent would take
// that for a fact about the host.
func (g *Guard) Refused(ctx context.Context, group int) string {
	if g == nil || group == 0 {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	l := g.lanes[group]
	if l == nil {
		return ""
	}
	g.collect(ctx)
	var found []*refused
	for _, r := range l.refused {
		if !r.told {
			r.told = true
			found = append(found, r)
		}
	}
	if len(found) == 0 {
		return ""
	}
	slices.SortFunc(found, func(a, b *refused) int { return cmp.Compare(a.Address, b.Address) })
	var reasons []string
	for i, r := range found {
		if i == maxNoted {
			reasons = append(reasons, fmt.Sprintf("그 밖의 주소 %d개", len(found)-i))
			break
		}
		reasons = append(reasons, r.Reason)
	}
	return g.cfg.Frame(strings.Join(reasons, "; "))
}

func (g *Guard) refuseName(l *lane, name string, aliases []string) bool {
	l.mu.Lock()
	v := l.limits.Name(name, aliases...)
	// A name that is refused, or a short one, is asked for with a domain behind it, too.
	for _, domain := range g.search {
		if short, ok := strings.CutSuffix(strings.ToLower(name), "."+domain); ok {
			if s := l.limits.Name(short, aliases...); s.Blocked {
				name, v = short, s
			}
		}
	}
	l.mu.Unlock()
	if v.Blocked {
		// The guard may hold its lock for as long as nft takes, so the lookup does not wait.
		go func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.note(l, strings.ToLower(name), "", v, time.Now())
			g.record(l)
		}()
	}
	return v.Blocked
}

// refresh puts the rules in place that hold now, own being what services found just
// before. What cannot be read stays as it was: a rule must not open because the database
// is away. Call it with g.mu held.
func (g *Guard) refresh(ctx context.Context, own []targetgate.OwnService) {
	ctx = context.WithoutCancel(ctx)
	global, err := g.cfg.Gate.Limits(0)
	if err != nil {
		log.Printf("[netguard] 자산 차단 규칙을 읽지 못해 앞서 읽은 규칙을 그대로 둡니다: %v", err)
		if g.applied != "" && len(g.lanes) == 0 {
			return
		}
		global = g.other.limits
	}
	all := global
	for _, l := range g.sorted() {
		limits, err := g.cfg.Gate.Limits(l.taskID)
		if err != nil {
			log.Printf("[netguard] 작업 %d의 차단 규칙을 읽지 못했습니다: %v", l.taskID, err)
			if limits = l.limits; limits.Empty() {
				limits = global
			}
		}
		l.set(limits)
		all = all.Plus(limits)
		if limits.HasOwn() && l.relay == 0 && g.cfg.Relay != nil && g.cfg.ProxyPort > 0 {
			if l.relay, l.stop, err = g.cfg.Relay(l.taskID); err != nil {
				log.Printf("[netguard] 작업 %d의 프록시 통로를 열지 못했습니다: %v", l.taskID, err)
			}
		}
	}
	g.other.set(all)
	g.own = keepAddresses(g.own, own)
	if g.cfg.ProxyPort > 0 { // open at 127.0.0.1 alone, where a run is led to its relay
		g.own = append(g.own, targetgate.OwnService{Endpoint: targetgate.Endpoint{Name: "기록 프록시", Port: g.cfg.ProxyPort}, Local: true})
	}

	s := state{uid: g.cfg.UID, proxyPort: g.cfg.ProxyPort, resolvers: g.resolvers, own: g.own, blocked: global.Global(), devices: g.devices()}
	for _, l := range append(g.sorted(), g.other) {
		r := run{group: l.group, relay: l.relay, blocked: l.limits.Own()}
		if l.names != nil {
			r.names = l.names.port
		}
		s.runs = append(s.runs, r)
	}
	inet, frames := s.inetRules(), s.frameRules()
	if g.status.On && g.applied == inet+frames {
		return
	}
	g.collect(ctx) // the new rules start with empty sets
	if _, err := g.nft(ctx, inet, "-f", "-"); err != nil {
		g.off(err)
		return
	}
	g.applied = inet + frames
	before := g.status
	g.status = Status{On: true}
	if frames != "" {
		if _, err := g.nft(ctx, frames, "-f", "-"); err == nil {
			g.status.Frames = true
		} else if !before.On || before.Frames {
			log.Printf("[netguard] 네트워크 카드에 직접 쓰는 프로그램은 막지 못합니다(리눅스 5.16 부터 됩니다): %v", err)
		}
	}
}

func (g *Guard) off(err error) {
	if reason := err.Error(); g.status.On || g.status.Reason != reason {
		g.status = Status{Reason: reason}
		log.Printf("[netguard] 네트워크 차단이 꺼져 있습니다. 명령에 적힌 주소만 검사합니다: %v", err)
	}
	g.applied = ""
}

func (l *lane) set(limits targetgate.Limits) {
	l.mu.Lock()
	l.limits = limits
	l.mu.Unlock()
}

func (g *Guard) sorted() []*lane {
	out := make([]*lane, 0, len(g.lanes)+1)
	for _, l := range g.lanes {
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b *lane) int { return a.group - b.group })
	return out
}

// keepAddresses takes over the last addresses of a service whose name is not found now.
func keepAddresses(old, now []targetgate.OwnService) []targetgate.OwnService {
	for i, s := range now {
		if s.Local || len(s.Addrs) > 0 {
			continue
		}
		if at := slices.IndexFunc(old, func(o targetgate.OwnService) bool { return o.Endpoint == s.Endpoint }); at >= 0 {
			now[i] = old[at]
		} else {
			log.Printf("[netguard] %s의 주소를 찾지 못했습니다. 찾을 때까지 그곳으로 가는 연결은 네트워크에서 막지 못합니다: %s", s.Name, s.Host)
		}
	}
	return now
}

// collect reads what the kernel refused since the last time. Call it with g.mu held.
func (g *Guard) collect(ctx context.Context) {
	if !g.status.On {
		return
	}
	families := []string{"inet"}
	if g.status.Frames {
		families = append(families, "netdev")
	}
	var hits []hit
	for _, family := range families { // nft lists one thing at a time
		out, err := g.nft(context.WithoutCancel(ctx), "", "-j", "list", "table", family, table)
		if err != nil {
			log.Printf("[netguard] 막은 연결을 읽지 못했습니다: %v", err)
			continue
		}
		hits = append(hits, readHits(out, time.Now())...)
	}
	changed := map[*lane]bool{}
	for _, h := range hits {
		l := g.lanes[h.group]
		if l == nil && h.group == g.cfg.GID {
			l = g.other
		}
		if l == nil {
			continue // of a run that has ended
		}
		port, text := "", h.addr.String()
		if h.proto != "" {
			port, text = fmt.Sprintf("%d/%s", h.port, h.proto), net.JoinHostPort(text, fmt.Sprint(h.port))
		}
		if v := g.why(l, h, text); v.Blocked {
			g.note(l, h.addr.String(), port, v, h.at)
			changed[l] = true
		}
	}
	for l := range changed {
		g.record(l)
	}
}

// why says which rule refused h. Nothing did when the rule is gone by now.
func (g *Guard) why(l *lane, h hit, text string) targetgate.Verdict {
	local := h.addr.IsLoopback() || slices.Contains(localAddresses(), h.addr)
	for _, s := range g.own {
		if s.Port == h.port && h.proto != "" && (s.Local && local || slices.Contains(s.Addrs, h.addr)) {
			return s.Refused(text)
		}
	}
	return l.limits.Address(h.addr, text)
}

func (g *Guard) note(l *lane, address, port string, v targetgate.Verdict, at time.Time) {
	key := address + " " + v.RuleName
	r := l.refused[key]
	if r == nil {
		r = &refused{Refusal: Refusal{Address: address}}
		l.refused[key] = r
	}
	r.Verdict = v
	if port != "" && !slices.Contains(r.Ports, port) && len(r.Ports) < maxPorts {
		r.Ports = append(r.Ports, port)
		r.told = false
	}
	// The kernel tells the time of the last one to the second.
	if at.Sub(r.at) > 1500*time.Millisecond {
		r.at, r.told = at, false
	}
}

// record passes on an address once for a rule and a run: a scan would fill the list
// otherwise.
func (g *Guard) record(l *lane) {
	for _, r := range l.refused {
		if r.logged {
			continue
		}
		r.logged = true
		log.Printf("[netguard] 작업 %d의 연결을 막음: %s", l.taskID, r.Reason)
		if g.cfg.Record != nil {
			slices.Sort(r.Ports)
			g.cfg.Record(context.WithoutCancel(l.ctx), r.Refusal)
		}
	}
}

func runNft(ctx context.Context, script string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, nftWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(script)
	var out, problem bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &problem
	if err := cmd.Run(); err != nil {
		first, _, _ := strings.Cut(strings.TrimSpace(problem.String()), "\n")
		return nil, fmt.Errorf("nft: %s (%w)", first, err)
	}
	return out.Bytes(), nil
}

// devices are the network cards, which change when the container joins a network.
func devices() (out []string) {
	all, _ := net.Interfaces()
	for _, i := range all {
		if i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 {
			out = append(out, i.Name)
		}
	}
	slices.Sort(out)
	return out
}

func localAddresses() (out []netip.Addr) {
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}
