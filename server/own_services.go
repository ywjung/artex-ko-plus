package server

import (
	"context"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/targetgate"
)

const ownApp, ownLLM, ownSIEM = "ARTEX 앱", "ARTEX가 쓰는 LLM 서버", "연결한 로그 시스템"

// practiceSIEMEnv lists, as host:port with commas, where else the practice OpenSearch of
// docker-compose.local.yml is reached: Dashboards and the ports published on the host.
const practiceSIEMEnv = "ARTEX_PRACTICE_SIEM"

// The forwarder as a service of docker-compose.local.yml. The port is the one inside;
// the one other devices use may differ.
const forwarderService, forwarderPort = "remote-access", 8790

// SetListenAddr records where the app listens, so agents can be kept away from it.
func (s *Server) SetListenAddr(addr string) {
	s.cfgMu.Lock()
	s.listenAddr = addr
	s.cfgMu.Unlock()
	if g := s.targets(); g != nil {
		g.ProtectOwn(s.ownServices) // read the list again
	}
}

// ownServices lists what ARTEX itself runs on: the app, the model servers of every
// profile, the database and the connected log systems. targetgate keeps agents from
// testing them.
func (s *Server) ownServices() []targetgate.Endpoint {
	s.remote.mu.RLock()
	remoteAddr, forwarder := s.remote.listen, s.remote.forwarder
	s.remote.mu.RUnlock()
	s.cfgMu.Lock()
	appAddr, urls := s.listenAddr, []string{s.llmCfg.BaseURL}
	s.cfgMu.Unlock()
	var out []targetgate.Endpoint
	for _, addr := range []string{appAddr, remoteAddr} {
		if _, p, err := net.SplitHostPort(addr); err == nil {
			if port, _ := strconv.Atoi(p); port > 0 {
				out = append(out, targetgate.Endpoint{Name: ownApp, Host: "localhost", Port: port})
			}
		}
	}
	// The app is also reached through the ports Docker publishes on the host. Compose
	// passes them, since they may differ from the ones inside.
	for _, p := range strings.Split(os.Getenv("ARTEX_PUBLISHED_PORTS"), ",") {
		if port, _ := strconv.Atoi(strings.TrimSpace(p)); port > 0 {
			out = append(out, targetgate.Endpoint{Name: ownApp, Host: "host.docker.internal", Port: port})
		}
	}
	// Other devices come in through the forwarder, which tells the app its port. It runs
	// on the host, or next to the app in Compose.
	if forwarder.port > 0 && s.remoteNow().Sub(forwarder.seenAt) < remoteForwarderAlive {
		for _, host := range []string{"localhost", "host.docker.internal"} {
			out = append(out, targetgate.Endpoint{Name: ownApp, Host: host, Port: forwarder.port})
		}
		if forwarder.container {
			out = append(out, targetgate.Endpoint{Name: ownApp, Host: forwarderService, Port: forwarderPort})
		}
	}
	if s.m.pgEndpoint.Port > 0 {
		out = append(out, s.m.pgEndpoint)
	}

	for _, raw := range append(urls, s.modelServers()...) {
		if e, ok := urlEndpoint(ownLLM, raw); ok {
			out = append(out, e)
		}
	}
	return append(out, s.logSystems()...)
}

// modelServers are the addresses of the model servers in the saved profiles.
func (s *Server) modelServers() []string {
	if s.m.pg == nil {
		return nil
	}
	profiles, err := s.m.pg.ListProfiles()
	s.ownMu.Lock()
	defer s.ownMu.Unlock()
	if err != nil {
		log.Printf("[targetgate] LLM 설정을 읽지 못했습니다. 지금 쓰는 LLM 서버와 앞서 읽은 %d개를 계속 보호합니다: %v", len(s.ownModels), err)
		return s.ownModels
	}
	s.ownModels = nil
	for _, p := range profiles {
		s.ownModels = append(s.ownModels, agent.ConfigFrom(p.Format, p.Model, p.BaseURL, "", "").BaseURL)
	}
	return s.ownModels
}

// logSystems lists the saved log connections. Defense validation judges by what these
// systems recorded, so an agent must not be able to change them.
func (s *Server) logSystems() []targetgate.Endpoint {
	if s.m.pg == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sources, err := s.m.pg.ListSecuritySources(ctx)
	s.ownMu.Lock()
	defer s.ownMu.Unlock()
	if err != nil {
		log.Printf("[targetgate] 로그 연결을 읽지 못했습니다. 앞서 읽은 주소 %d개를 계속 보호합니다: %v", len(s.ownLogs), err)
		return s.ownLogs
	}
	s.ownLogs = logEndpoints(sources)
	return s.ownLogs
}

func logEndpoints(sources []*db.SecuritySource) (out []targetgate.Endpoint) {
	practice := false
	for _, src := range sources {
		if e, ok := urlEndpoint(ownSIEM, src.Config.BaseURL); ok {
			out = append(out, e)
			practice = practice || e.Host == "practice-opensearch" || e.Host == "opensearch"
		}
		// The address of Dashboards is the one for the user's browser. What the browser
		// calls this machine is host.docker.internal from inside the container.
		if e, ok := urlEndpoint(ownSIEM, src.Config.DashboardsURL); ok {
			out = append(out, e)
			if a, err := netip.ParseAddr(e.Host); e.Host == "localhost" || err == nil && a.IsLoopback() {
				e.Host = "host.docker.internal"
				out = append(out, e)
			}
		}
	}
	if !practice {
		return out
	}
	for _, at := range strings.Split(os.Getenv(practiceSIEMEnv), ",") {
		if host, p, err := net.SplitHostPort(strings.TrimSpace(at)); err == nil {
			if port, _ := strconv.Atoi(p); host != "" && port > 0 {
				out = append(out, targetgate.Endpoint{Name: ownSIEM, Host: host, Port: port})
			}
		}
	}
	return out
}

func urlEndpoint(name, raw string) (targetgate.Endpoint, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return targetgate.Endpoint{}, false
	}
	port := portOr(u.Port(), defaultPort(u.Scheme))
	return targetgate.Endpoint{Name: name, Host: u.Hostname(), Port: port}, true
}
