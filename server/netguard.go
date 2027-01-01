package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	"github.com/Autumn-27/artex/agentuser"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/netguard"
)

// refusedTool is the tool a refused connection is recorded under: no call of the agent
// says what a program does while it runs.
const refusedTool = "network"

// GuardNetwork refuses the connections of agents to blocked targets in the kernel, where
// that is possible. Call it after agentuser.Setup and before any agent runs.
func (m *Manager) GuardNetwork(ctx context.Context) {
	if !agentuser.Active() || m.targets == nil {
		return
	}
	cfg := netguard.Config{Gate: m.targets, Frame: guard.BlockMessage, Record: m.recordRefusal}
	cfg.UID, cfg.GID = agentuser.IDs()
	if m.traffic != nil {
		if u, err := url.Parse(m.traffic.ProxyAddr()); err == nil {
			cfg.ProxyPort, _ = strconv.Atoi(u.Port())
			cfg.Relay = m.traffic.Relay
		}
	}
	m.network = netguard.Start(ctx, cfg)
	agentuser.SetNetwork(m.network)
}

// blockRulesChanged applies the block rules to what is open already: the connections of the
// agents' programs, and those that the recording proxy made. Call it after any change.
func (m *Manager) blockRulesChanged() {
	m.network.Kick()
	if m.traffic != nil {
		go m.traffic.Recheck() // it may have to look names up
	}
}

func (m *Manager) recordRefusal(ctx context.Context, r netguard.Refusal) {
	input, _ := json.Marshal(map[string]any{"address": r.Address, "ports": r.Ports})
	go m.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), intercept.TargetDecision(r.Verdict), refusedTool, input, "denied")
}

// assetInterceptNetwork tells whether the rules hold for connections too.
func (s *Server) assetInterceptNetwork(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.m.network.Status())
}
