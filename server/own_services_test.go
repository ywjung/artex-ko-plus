package server

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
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
	db := m.pgEndpoint
	if db.Port == 0 || !m.targets.CheckScript(context.Background(), 0, "connect(host='"+db.Host+"', port="+strconv.Itoa(db.Port)+")", nil).Blocked {
		t.Errorf("the database %+v is not protected", db)
	}
	if v := m.targets.CheckCommand(context.Background(), 0, "curl http://llm-host.example.test:11434/api/tags", ""); !v.Blocked || !strings.Contains(v.Reason, ownLLM) {
		t.Errorf("the model server is not protected: %+v", v)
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
