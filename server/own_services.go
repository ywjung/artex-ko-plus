package server

import (
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/targetgate"
)

const ownApp, ownLLM = "ARTEX 앱", "ARTEX가 쓰는 LLM 서버"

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
// profile and the database. targetgate keeps agents from testing them.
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

	if s.m.pg != nil {
		profiles, err := s.m.pg.ListProfiles()
		if err != nil {
			log.Printf("[targetgate] LLM 설정을 읽지 못해 지금 쓰는 LLM 서버만 보호: %v", err)
		}
		for _, p := range profiles {
			urls = append(urls, agent.ConfigFrom(p.Format, p.Model, p.BaseURL, "", "").BaseURL)
		}
	}
	for _, raw := range urls {
		if e, ok := urlEndpoint(raw); ok {
			out = append(out, e)
		}
	}
	return out
}

func urlEndpoint(raw string) (targetgate.Endpoint, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return targetgate.Endpoint{}, false
	}
	port := portOr(u.Port(), defaultPort(u.Scheme))
	return targetgate.Endpoint{Name: ownLLM, Host: u.Hostname(), Port: port}, true
}
