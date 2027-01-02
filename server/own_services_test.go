package server

import (
	"context"
	"database/sql"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
	"github.com/Autumn-27/artex/targetgate"
)

// A test target often shares the host of the model server (host.docker.internal), so
// seeding compares the port as well: only the model server itself is refused.
func TestSeedRefusesOwnServicesByHostAndPort(t *testing.T) {
	m := diagnosticManagerFixture(t)
	s := &Server{m: m, llmCfg: agent.ConfigFrom("ollama", "test-model", "http://llm-host.example.test:11434/v1", "", "")}
	s.SetListenAddr(":8787")
	t.Setenv("ARTEX_PUBLISHED_PORTS", "18787, 18789")

	for target, want := range map[string]bool{
		"http://llm-host.example.test:3000":  true,
		"http://llm-host.example.test:11434": false,
		"http://127.0.0.1:8787":              false,
		"http://127.0.0.1:3000":              true,
		"http://host.docker.internal:18787":  false,
	} {
		task, err := m.CreateTask("own service seed", "own service seed", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })
		s.seed(task, target)
		assets, err := m.Assets().QueryByTask(mustTaskID(t, task.ID), "", 20, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(assets) > 0; got != want {
			t.Errorf("%s: seeded=%v, want %v", target, got, want)
		}
	}

	// The database the app is connected to is on the list too, without a rule.
	pg := m.pgEndpoint
	if pg.Port == 0 || !m.targets.CheckScript(context.Background(), 0, "connect(host='"+pg.Host+"', port="+strconv.Itoa(pg.Port)+")", nil).Blocked {
		t.Errorf("the database %+v is not protected", pg)
	}
	if v := m.targets.CheckCommand(context.Background(), 0, "curl http://llm-host.example.test:11434/api/tags", ""); !v.Blocked || !strings.Contains(v.Reason, ownLLM) {
		t.Errorf("the model server is not protected: %+v", v)
	}
}

// TestPublishedPortsAreKnown: every port that Docker publishes of the app leads back into it,
// past the relay of the run when it is the recording proxy.
func TestPublishedPortsAreKnown(t *testing.T) {
	raw, err := os.ReadFile("../docker-compose.local.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, app, _ := strings.Cut(string(raw), "\n  artex:\n")
	if next := regexp.MustCompile(`\n  \w`).FindStringIndex(app); next != nil {
		app = app[:next[0]]
	}
	told := regexp.MustCompile(`ARTEX_PUBLISHED_PORTS: "(.+)"`).FindString(app)
	published := regexp.MustCompile(`- "127\.0\.0\.1:(.+):\d+"`).FindAllStringSubmatch(app, -1)
	if len(published) < 3 {
		t.Fatalf("found only %v", published)
	}
	for _, port := range published {
		if !strings.Contains(told, port[1]) {
			t.Errorf("the app does not hear of %s, only of %s", port[1], told)
		}
	}
}

// The forwarder leads other devices to the app, so it is kept off limits for as long as
// it reports that it runs, on the port it reports.
func TestForwarderIsAnOwnService(t *testing.T) {
	s := &Server{m: diagnosticManagerFixture(t)}
	now := time.Now()
	s.remote.now = func() time.Time { return now }
	has := func(host string, port int) bool {
		return slices.Contains(s.ownServices(), targetgate.Endpoint{Name: ownApp, Host: host, Port: port})
	}
	if has("host.docker.internal", 9443) || has(forwarderService, forwarderPort) {
		t.Error("no forwarder runs yet")
	}
	s.remote.forwarder = remoteForwarder{seenAt: now, port: 9443, container: true}
	if !has("host.docker.internal", 9443) || !has("localhost", 9443) || !has(forwarderService, forwarderPort) {
		t.Errorf("the forwarder is not protected: %+v", s.ownServices())
	}
	now = now.Add(2 * remoteForwarderAlive)
	if has("host.docker.internal", 9443) {
		t.Error("a forwarder that stopped still takes the port")
	}
}

// 방어 검증은 SIEM 의 기록으로 판정한다. 에이전트가 그 SIEM 을 건드리면 판정이 흔들리므로 저장한 로그 연결도
// 규칙 없이 막는다.
func TestLogConnectionsAreOwnServices(t *testing.T) {
	m := diagnosticManagerFixture(t)
	s := &Server{m: m}
	s.SetListenAddr(":8787")
	t.Setenv(practiceSIEMEnv, "dashboards:5601,host.docker.internal:19201")
	blocked := func(command string) bool {
		s.targets().ProtectOwn(s.ownServices) // read the list again
		v := m.targets.CheckCommand(context.Background(), 0, command, "")
		return v.Blocked && strings.Contains(v.Reason, ownSIEM)
	}
	save := func(name, base, dashboards string) {
		t.Helper()
		src, err := m.pg.SaveSecuritySource(t.Context(), 0, 0, name, securitysource.Config{Type: "opensearch", BaseURL: base, DashboardsURL: dashboards, TimestampField: "@timestamp", Streams: []securitysource.LogStream{{Kind: "audit", Index: "logs"}}}, false, []byte("placeholder"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteSecuritySource(context.Background(), src.ID, src.Revision) })
	}
	if blocked("curl -k https://logs.example.test:9200/") || blocked("curl http://host.docker.internal:19201/") {
		t.Error("nothing is connected yet")
	}

	save("own service: remote", "https://logs.example.test:9200", "https://logs-ui.example.test:5601/app")
	for command, want := range map[string]bool{
		"curl -k https://logs.example.test:9200/_cat/indices": true,
		"curl https://logs-ui.example.test:5601/app/home":     true,
		"curl https://logs.example.test:3000/":                false,
		// The practice SIEM is not the one connected.
		"curl http://host.docker.internal:19201/": false,
	} {
		if got := blocked(command); got != want {
			t.Errorf("%s: blocked=%v, want %v", command, got, want)
		}
	}

	// The practice SIEM is also reached through the ports it publishes and by the names Compose gives it.
	save("own service: practice", "https://practice-opensearch:9200", "http://127.0.0.1:15602")
	for _, command := range []string{
		"curl -k https://practice-opensearch:9200/",
		"nmap -p 19201 host.docker.internal",
		"curl http://dashboards:5601/api/status",
		"curl http://host.docker.internal:15602/", // the address a browser on the host uses, seen from the container
	} {
		if !blocked(command) {
			t.Errorf("not blocked: %s", command)
		}
	}
}

// TestOwnServicesOutliveADatabaseError: what was read last stays protected while the lists
// cannot be read.
func TestOwnServicesOutliveADatabaseError(t *testing.T) {
	m := diagnosticManagerFixture(t)
	s := &Server{m: m, llmCfg: agent.ConfigFrom("ollama", "m", "http://llm-now.example.test:11434/v1", "", "")}
	s.SetListenAddr(":8787")
	profile, err := m.pg.SaveProfile(&db.LLMProfile{Name: "own service: other", Format: "ollama", Model: "m", BaseURL: "http://llm-other.example.test:11434/v1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(profile) })
	source, err := m.pg.SaveSecuritySource(t.Context(), 0, 0, "own service: unread", securitysource.Config{Type: "opensearch", BaseURL: "https://siem.example.test:9200", TimestampField: "@timestamp", Streams: []securitysource.LogStream{{Kind: "audit", Index: "logs"}}}, false, []byte("placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	check := func(when string, port int, want map[string]bool) {
		t.Helper()
		own := s.ownServices()
		for host, want := range want {
			if slices.ContainsFunc(own, func(e targetgate.Endpoint) bool { return e.Host == host }) != want {
				t.Errorf("%s: %s protected should be %v", when, host, want)
			}
		}
		if !slices.Contains(own, targetgate.Endpoint{Name: ownApp, Host: "localhost", Port: port}) {
			t.Errorf("%s: the app on port %d is not protected", when, port)
		}
	}
	all := map[string]bool{"llm-now.example.test": true, "llm-other.example.test": true, "siem.example.test": true}
	check("read", 8787, all)

	gone, err := sql.Open("pgx", "postgres://localhost/none")
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	s.m = &Manager{pg: &db.DB{DB: gone}, pgEndpoint: m.pgEndpoint, targets: m.targets}
	s.SetListenAddr(":9797") // what is known without the database still changes
	check("not read", 9797, all)
	check("not read again", 9797, all)

	s.m = m
	if err := m.pg.DeleteSecuritySource(t.Context(), source.ID, source.Revision); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.DeleteProfile(profile); err != nil {
		t.Fatal(err)
	}
	check("read, with both deleted", 9797, map[string]bool{"llm-now.example.test": true, "llm-other.example.test": false, "siem.example.test": false})
}
