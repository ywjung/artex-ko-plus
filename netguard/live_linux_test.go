package netguard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agentuser"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/targetgate"
	"github.com/Autumn-27/norma/tool"
	"golang.org/x/net/dns/dnsmessage"
)

// This test loads rules into the kernel. scripts/agent-user-test.sh runs it in the image,
// in a container of its own that has NET_ADMIN.

type rules struct {
	noRules
	mu sync.Mutex
}

func (r *rules) ListAssetInterceptRules() ([]db.AssetInterceptRule, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.noRules.ListAssetInterceptRules()
}

func (r *rules) TaskInterceptRulesSplit(taskID int64) (block, allow []db.AssetInterceptRule, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.noRules.TaskInterceptRulesSplit(taskID)
}

// hello answers every connection to address with a word and its own name.
func hello(t *testing.T, address, name string) int {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "hello "+name+"\n")
			go func() { // each line that comes in is answered too
				defer c.Close()
				for lines := bufio.NewScanner(c); lines.Scan(); {
					_, _ = io.WriteString(c, "again "+name+"\n")
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// names is the name server of the system: it knows the names in .example and .test, all at
// address, and alias.test is an alias of www.blocked.example. A program asks for
// "name.example.search.test" as well after a refusal.
func names(t *testing.T, server string, address [4]byte) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", server+":53")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil {
				continue
			}
			m.Response, m.Additionals = true, nil
			for _, q := range m.Questions {
				name := strings.ToLower(q.Name.String())
				if !strings.HasSuffix(name, ".example.") && !strings.HasSuffix(name, ".test.") {
					m.RCode = dnsmessage.RCodeNameError
					continue
				}
				head := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 1}
				if strings.HasPrefix(name, "alias.") {
					next := dnsmessage.MustNewName("www.blocked.example.")
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: head, Body: &dnsmessage.CNAMEResource{CNAME: next}})
					head.Name = next
				}
				if q.Type == dnsmessage.TypeA {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: head, Body: &dnsmessage.AResource{A: address}})
				}
			}
			answer, _ := m.Pack()
			_, _ = pc.WriteTo(answer, from)
		}
	}()
}

func TestLive(t *testing.T) {
	if os.Getenv("ARTEX_AGENT_USER_TEST") == "" {
		t.Skip("scripts/agent-user-test.sh runs this in the image")
	}
	data := t.TempDir()
	if !agentuser.Setup(data) {
		t.Fatal("no user of its own")
	}
	var card netip.Addr
	for _, a := range localAddresses() {
		if a.Is4() && !a.IsLoopback() {
			card = a
		}
	}
	if !card.IsValid() {
		t.Fatal("no network card")
	}
	var (
		appPort   = hello(t, "0.0.0.0:0", "app")
		openPort  = hello(t, "0.0.0.0:0", "open")
		proxyPort = hello(t, "[::]:0", "proxy") // the app listens at every address
		relayPort = hello(t, "127.0.0.1:0", "relay")
	)
	const system = "127.0.0.253"
	names(t, system, [4]byte{127, 0, 0, 1})
	source := &rules{noRules: noRules{
		global: []db.AssetInterceptRule{rule("cidr", "192.0.2.0/24"), rule("fuzzy_domain", "blocked.example"), rule("cidr", "2001:db8::/32"), rule("cidr", "192.0.2.128/25"), rule("exact_domain", "jira")},
		own:    map[int64][]db.AssetInterceptRule{7: {rule("exact_ip", card.String()), rule("exact_domain", "seven.example")}},
	}}
	gate := targetgate.New(source, nil)
	gate.ProtectOwn(func() []targetgate.Endpoint {
		return []targetgate.Endpoint{{Name: "ARTEX 앱", Host: "localhost", Port: appPort}, {Name: "데이터베이스", Host: "198.51.100.7", Port: 5432}}
	})
	var mu sync.Mutex
	recorded := map[string]Refusal{}
	uid, gid := agentuser.IDs()
	g := newGuard(Config{
		UID: uid, GID: gid, Gate: gate, ProxyPort: proxyPort, Frame: func(s string) string { return "막음: " + s },
		Relay: func(taskID int64) (int, func(), error) { return relayPort, func() {}, nil },
		Record: func(_ context.Context, r Refusal) {
			mu.Lock()
			recorded[r.Address] = r
			mu.Unlock()
		},
	})
	g.resolvers, g.able = []netip.Addr{netip.MustParseAddr(system)}, true
	g.other.close()
	g.other = g.newLane(t.Context(), gid, 0)
	agentuser.SetNetwork(g)
	t.Cleanup(func() { agentuser.SetNetwork(nil) })

	ends := map[int64]func(){}
	begin := func(taskID int64) func(command string) string {
		t.Helper()
		ctx, end := agentuser.Begin(t.Context(), taskID)
		ends[taskID] = sync.OnceFunc(end)
		t.Cleanup(ends[taskID])
		work := data + "/" + fmt.Sprint("work", taskID)
		if err := agentuser.Dir(work); err != nil {
			t.Fatal(err)
		}
		manager, err := tool.NewManager("netguard-test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { manager.Cleanup() })
		bash := agentuser.Tools([]tool.CoreTool{tool.NewBash()})[0]
		return func(command string) string {
			t.Helper()
			in, _ := json.Marshal(map[string]any{"command": command})
			res, err := bash.Call(ctx, in, &tool.ToolContext{WorkingDir: work, Tasks: manager, Env: agentuser.RunEnv(ctx)})
			if err != nil {
				t.Fatal(err)
			}
			return res.Flatten()
		}
	}
	six, seven := begin(6), begin(7)
	if s := g.Status(); !s.On {
		t.Fatalf("off: %+v", s)
	} else if t.Logf("status %+v", s); !s.Frames {
		t.Log("this kernel cannot hold programs that build their own frames")
	}
	if out := seven("id -g; id -G; touch made && ls -n made"); !strings.Contains(out, fmt.Sprint(agentuser.FirstGroup+1)) || !strings.Contains(out, fmt.Sprint(gid)) {
		t.Fatalf("groups: %s", out)
	}
	read := func(host string, port int) string {
		return fmt.Sprintf(`python3 -c '
import socket
try: print(socket.create_connection(("%s", %d), 4).recv(20).decode().strip())
except OSError as e: print("failed:", e)'`, host, port)
	}
	check := func(name, out string, open bool, note string) {
		t.Helper()
		if got := strings.Contains(out, "hello"); got != open || (note == "") == strings.Contains(out, "막음") || !strings.Contains(out, note) {
			t.Errorf("%s: open %v, want %v, note %q in:\n%s", name, got, open, note, out)
		}
	}
	// The services of ARTEX, at each of the addresses of this machine.
	for _, host := range []string{"127.0.0.1", "127.0.0.9", card.String()} {
		check("app at "+host, six(read(host, appPort)), false, "[ARTEX 앱]")
	}
	check("another port", six(read("127.0.0.1", openPort)), true, "")
	check("database", six(read("198.51.100.7", 5432)), false, "[데이터베이스]")
	// The rules of one task hold for that task.
	check("blocked for 7", seven(read(card.String(), openPort)), false, card.String())
	check("open for 6", six(read(card.String(), openPort)), true, "")
	// Its programs come to the proxy by the relay, which judges them by the rules of the task.
	check("proxy of 6", six(read("127.0.0.1", proxyPort)), true, "")
	check("proxy of 7", seven(read("127.0.0.1", proxyPort)), true, "")
	for task, out := range map[string]string{"proxy": six(read("127.0.0.1", proxyPort)), "relay": seven(read("127.0.0.1", proxyPort))} {
		if !strings.Contains(out, "hello "+task) {
			t.Errorf("%q, want the %s", out, task)
		}
	}
	for _, host := range []string{"::1", card.String()} {
		check("proxy of 7 at "+host, seven(read(host, proxyPort)), false, "[기록 프록시]")
		check("proxy of 6 at "+host, six(read(host, proxyPort)), false, "[기록 프록시]")
	}
	// Ranges, a scan with raw sockets, and a ping.
	started := time.Now()
	check("range", six(read("192.0.2.9", 443)), false, "192.0.2.9:443")
	if time.Since(started) > 3*time.Second {
		t.Error("the program had to wait for a refused connection")
	}
	check("told once", six("true"), false, "")
	check("told again", six("sleep 2; "+read("192.0.2.9", 443)), false, "192.0.2.9:443")
	check("raw scan", six("nmap -Pn -n -sS -p 81 192.0.2.10"), false, "192.0.2.10:81")
	check("ping", six("ping -c1 -W1 192.0.2.11"), false, "192.0.2.11")
	check("left behind by the shell", six("(sleep 0.2; "+read("192.0.2.12", 80)+") >/dev/null 2>&1 & sleep 1.5"), false, "192.0.2.12:80")
	// Names, however they came about.
	check("name", six(read("www.blocked.example", openPort)), false, "www.blocked.example")
	check("another name", six(read("open.example", openPort)), true, "")
	check("name of 7", seven(read("Seven.Example", openPort)), false, "seven.example")
	check("name of 7 for 6", six(read("seven.example", openPort)), true, "")
	check("alias", six(read("alias.test", openPort)), false, "alias.test (별칭이 가리키는 이름: www.blocked.example)")
	check("short name", six(read("jira", openPort)), false, "대상: jira")
	check("another short name", six(read("wiki", openPort)), true, "")
	check("another name server", six("dig +short +tries=1 +timeout=2 @127.0.0.254 www.blocked.example; true"), false, "")
	// A program without the mark of its run gets the rules of all tasks.
	unmarked := func(command string) string {
		out, _ := exec.Command("/usr/local/lib/artex/as-agent", "sh", "-c", command).CombinedOutput()
		return string(out)
	}
	if out := unmarked(read(card.String(), openPort)); strings.Contains(out, "hello") {
		t.Errorf("without the mark: %s", out)
	}
	// The app itself goes where it likes.
	if c, err := net.Dial("tcp", net.JoinHostPort(card.String(), fmt.Sprint(appPort))); err != nil {
		t.Errorf("the app is held too: %v", err)
	} else {
		c.Close()
	}
	if s := g.Status(); s.Frames {
		frame := `python3 -c '
import socket
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0x0800); s.bind(("eth0", 0x0800))
ip = bytes.fromhex("4500001c000100004011") + b"\0\0" + socket.inet_aton("%s") + socket.inet_aton("192.0.2.13")
s.send(b"\xff"*6 + b"\x02"*6 + b"\x08\x00" + ip + bytes(8)); print("sent")'`
		check("own frames", six(fmt.Sprintf(frame, card)), false, "192.0.2.13")
	}
	// A rule that comes while runs go on.
	source.mu.Lock()
	source.global = append(source.global, rule("exact_ip", "127.0.0.1"))
	source.mu.Unlock()
	gate.Invalidate()
	g.mu.Lock()
	g.refresh(t.Context(), g.services(t.Context()))
	g.mu.Unlock()
	check("new rule", six(read("127.0.0.1", openPort)), false, "127.0.0.1")
	check("names still work", six("sleep 2; "+read("open.example", openPort)), false, "127.0.0.1")
	check("the proxy too", six(read("127.0.0.1", proxyPort)), true, "")
	// A connection to the proxy that was there before the first rule of the task.
	nine := begin(9)
	keep := `python3 -c '
import socket, time
def ask():
    c.send(b"x\n")
    return c.recv(20).decode().strip()
c = socket.create_connection(("127.0.0.1", %d), 4); print(c.recv(20).decode().strip(), "/", ask(), flush=True)
open("connected", "w").close()
for _ in range(60):
    time.sleep(0.1)
    try: ask()
    except OSError as e: print("closed:", type(e).__name__); break
else: print("still open")
c = socket.create_connection(("127.0.0.1", %d), 4); print("then", c.recv(20).decode().strip())'`
	go func() {
		for range 100 {
			if _, err := os.Stat(data + "/work9/connected"); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		source.mu.Lock()
		source.own[9] = []db.AssetInterceptRule{rule("exact_ip", "192.0.2.200")}
		source.mu.Unlock()
		gate.Invalidate()
		g.mu.Lock()
		g.refresh(context.Background(), g.services(context.Background()))
		g.mu.Unlock()
	}()
	if out := nine(fmt.Sprintf(keep, proxyPort, proxyPort)); !strings.Contains(out, "hello proxy / again proxy") || !strings.Contains(out, "closed: ConnectionResetError") || !strings.Contains(out, "then hello relay") {
		t.Errorf("a connection from before the rule: %s", out)
	}
	// What a run left behind ends with it: nothing would hold it any more.
	seven("setsid sleep 4321 >/dev/null 2>&1 & env -i setsid sleep 4322 >/dev/null 2>&1 &")
	ends[7]()
	if out, _ := exec.Command("pgrep", "-fa", "sleep 432").CombinedOutput(); len(out) > 0 {
		t.Errorf("left behind by 7: %s", out)
	}
	// Rules that cannot be read stay.
	source.mu.Lock()
	source.err = errors.New("database is away")
	source.mu.Unlock()
	gate.Invalidate()
	eight := begin(8)
	check("without the database", eight(read("192.0.2.14", 80)), false, "192.0.2.14:80")

	mu.Lock()
	defer mu.Unlock()
	if r := recorded["192.0.2.10"]; r.RuleName == "" || strings.Join(r.Ports, " ") != "81/tcp" {
		t.Errorf("recorded %+v", recorded)
	}
	if recorded["www.blocked.example"].Reason == "" {
		t.Errorf("the name was not recorded: %+v", recorded)
	}
}
