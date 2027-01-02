package server

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
)

func TestCheckOllamaContextBudget(t *testing.T) {
	t.Parallel()
	cfg := agent.Config{ProviderID: "ollama", ContextWindowK: 32}
	small := llm.CompletionRequest{
		System:    []string{"Follow the assigned intent."},
		Messages:  []llm.Message{llm.UserText("Inspect the authorized fixture.")},
		Tools:     []llm.ToolSchema{{Name: "read_fact", Description: "Read one fact", InputSchema: map[string]any{"type": "object"}}},
		MaxTokens: 4096,
	}
	if err := checkOllamaContextBudget(cfg, small); err != nil {
		t.Fatalf("small request rejected: %v", err)
	}
	// A substantial request below the 32K estimate must still pass. This guard
	// is for clear overflows, not an arbitrary low prompt-size limit.
	moderate := llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("a", 80000))}, MaxTokens: 4096}
	if err := checkOllamaContextBudget(cfg, moderate); err != nil {
		t.Fatalf("moderate request rejected: %v", err)
	}

	secret := "sensitive-value-must-not-appear"
	cases := []struct {
		name string
		req  llm.CompletionRequest
	}{
		{"system", llm.CompletionRequest{System: []string{strings.Repeat(secret, 5000)}, MaxTokens: 4096}},
		{"messages", llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat(secret, 5000))}, MaxTokens: 4096}},
		{"tools", llm.CompletionRequest{Tools: []llm.ToolSchema{{Name: "lookup", Description: strings.Repeat(secret, 5000), InputSchema: map[string]any{"type": "object"}}}, MaxTokens: 4096}},
		{"output", llm.CompletionRequest{Messages: []llm.Message{llm.UserText("short")}, MaxTokens: 33000}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkOllamaContextBudget(cfg, tc.req)
			if err == nil || !strings.Contains(err.Error(), "context length budget exceeded") {
				t.Fatalf("expected clear budget error, got %v", err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("budget error disclosed request content: %v", err)
			}
		})
	}
}

func TestCheckOllamaContextBudgetOnlyAppliesToOllama(t *testing.T) {
	t.Parallel()
	large := llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("large", 100000))}}
	if err := checkOllamaContextBudget(agent.Config{ProviderID: "openai", ContextWindowK: 32}, large); err != nil {
		t.Fatalf("non-Ollama request was rejected: %v", err)
	}
}

// TestOllamaReplyFitsTheWindow: a profile without an output limit leaves it to the agent
// library how long a reply may be.
func TestOllamaReplyFitsTheWindow(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		profile agent.Config
		chars   int // of the message
		reply   int // that the request asks for
		want    int // -1: what the window has left, 0: refused
	}{
		"more than the window":           {agent.Config{ProviderID: "ollama", ContextWindowK: 32}, 20_000, 32768, -1},
		"more than is left":              {agent.Config{ProviderID: "ollama", ContextWindowK: 64}, 140_000, 32768, -1},
		"a wide window":                  {agent.Config{ProviderID: "ollama", ContextWindowK: 128}, 20_000, 32768, 32768},
		"a remote server":                {agent.Config{ProviderID: "ollama-remote", ContextWindowK: 32}, 20_000, 32768, -1},
		"no room for a reply":            {agent.Config{ProviderID: "ollama", ContextWindowK: 32}, 112_000, 32768, 0},
		"a limit of the user":            {agent.Config{ProviderID: "ollama", ContextWindowK: 32, MaxTokens: 4096}, 20_000, 4096, 4096},
		"a limit of the user, too large": {agent.Config{ProviderID: "ollama", ContextWindowK: 32, MaxTokens: 32768}, 20_000, 32768, 0},
		// The run began on a profile without one, whose quota is used up.
		"a limit of the next profile": {agent.Config{ProviderID: "ollama", ContextWindowK: 32, MaxTokens: 4096}, 20_000, 32768, 4096},
		// Correcting a long reply takes more than the limit, and there is room for it.
		"more than the limit": {agent.Config{ProviderID: "ollama", ContextWindowK: 64, MaxTokens: 4096}, 20_000, 11744, 11744},
		"another provider":    {agent.Config{ProviderID: "openai", ContextWindowK: 32}, 20_000, 32768, 32768},
	} {
		req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("a", c.chars))}, MaxTokens: c.reply}
		got, err := fitOllamaContext(c.profile, req)
		if c.want == 0 {
			if err == nil || !strings.Contains(err.Error(), "context length") {
				t.Errorf("%s: sent with %d tokens for the reply: %v", name, got.MaxTokens, err)
			}
			continue
		}
		if c.want < 0 {
			estimate, _ := estimateOllamaBudget(req)
			c.want = c.profile.CompactionWindow() - estimate.input()
		}
		if err != nil || got.MaxTokens != c.want {
			t.Errorf("%s: %d tokens for the reply, want %d (%v)", name, got.MaxTokens, c.want, err)
		}
	}
}

// askedProvider keeps how many tokens it was asked for.
type askedProvider struct{ asked []int }

func (p *askedProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.asked = append(p.asked, req.MaxTokens)
	return func(yield func(llm.StreamEvent, error) bool) {
		_ = yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) && yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *askedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// TestTaskRunsOnAnOllamaProfileAsItIs: with the values that the settings screen starts from
// (0 and 0), no request of a task ever reached the model.
func TestTaskRunsOnAnOllamaProfileAsItIs(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	local := agent.ConfigFrom("ollama", "test-model", "", "", "")
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprint("local-", time.Now().UnixNano()), Format: "ollama", Model: "test-model"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.SetAgentLLMProfile("planner", nil); _ = m.pg.DeleteProfile(id) }()
	for _, source := range []string{"the active profile", "the task's profile", "the agent's profile"} {
		model, opts := &askedProvider{}, db.TaskCreateOptions{}
		s := &Server{m: m, provByProfile: map[int64]*provEntry{id: {prov: model, cfg: local}}}
		switch source {
		case "the active profile":
			s.llmOn, s.llmProv, s.llmCfg = true, model, local
		case "the task's profile":
			opts.LLMProfileIDs = []int64{id}
		case "the agent's profile":
			if err := m.pg.SetAgentLLMProfile("planner", &id); err != nil {
				t.Fatal(err)
			}
		}
		task, err := m.CreateTaskWithOptions("local model", "fixture", opts)
		if err != nil {
			t.Fatal(err)
		}
		runtime := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "planner"}
		for _, whole := range []bool{false, true} {
			answer, err := agentcore.Run(t.Context(), agentcore.Options{Provider: runtime, MaxTokens: runtime.maxTokens(), NonStreaming: whole}, "점검해 줘")
			if err != nil || answer != "ok" {
				t.Errorf("%s, whole=%v: %q, %v", source, whole, answer, err)
			}
		}
		if len(model.asked) != 2 || model.asked[0] < 20_000 || model.asked[0] >= 32_000 || model.asked[1] != model.asked[0] {
			t.Errorf("%s: the model was asked for replies of %v tokens, in a window of 32000", source, model.asked)
		}
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}
}

// TestNextProfileGetsWhatFits: the profile that takes over in the middle of a request may
// have a smaller window than the one that the request was made for.
func TestNextProfileGetsWhatFits(t *testing.T) {
	t.Parallel()
	for _, whole := range []bool{false, true} {
		for name, c := range map[string]struct {
			chars, limit int
			least        int // tokens for the reply. 0: refused
		}{"a short conversation": {20_000, 0, 20_000}, "a limit in the profile": {20_000, 4096, 4096}, "a long one": {200_000, 0, 0}} {
			local := agent.Config{ProviderID: "ollama", ContextWindowK: 32, MaxTokens: c.limit}
			cloud, model := &scriptedLLMProvider{err: errors.New("openai: status 402: insufficient_quota")}, &askedProvider{}
			active := taskLLMSelection{profileID: 11, provider: cloud}
			hooks := taskLLMStreamHooks{
				current: func() (taskLLMSelection, error) { return active, nil },
				exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
					active = taskLLMSelection{profileID: 22, provider: model, cfg: local}
					return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &active.profileID, Advanced: true}, nil
				},
			}
			req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("a", c.chars))}, MaxTokens: 32768}
			var err error
			if whole {
				_, _, _, err = completeTaskLLM(t.Context(), "7", req, hooks)
			} else {
				_, err = collectTaskLLMStream(streamTaskLLM(t.Context(), "7", req, hooks))
			}
			if c.least == 0 {
				if err == nil || !strings.Contains(err.Error(), "context length") || len(model.asked) != 0 {
					t.Errorf("%s, whole=%v: sent for %v tokens, %v", name, whole, model.asked, err)
				}
				continue
			}
			if err != nil || len(model.asked) != 1 || model.asked[0] >= 32_000 || model.asked[0] < c.least || c.limit > 0 && model.asked[0] > c.limit {
				t.Errorf("%s, whole=%v: the model was asked for %v tokens in a window of 32000 (%v)", name, whole, model.asked, err)
			}
		}
	}
}

// TestFailoverFitsTheWindow: with 폴백 on, one provider stands for all the profiles. A task
// fitted its request to the first of them only, whoever answered in the end.
func TestFailoverFitsTheWindow(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skip(err)
	}
	defer m.Close()
	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.SetLLMPoolEnabled(false) }()
	task, err := m.CreateTaskWithOptions("폴백", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	local, cloud := agent.Config{ProviderID: "ollama", ContextWindowK: 32}, agent.Config{ProviderID: "openai", ContextWindowK: 200}
	limited := local
	limited.MaxTokens = 4096
	for name, c := range map[string]struct {
		first, next agent.Config
		refuses     bool // the first
		chars       int
		asked       string // the reply that each is asked for, in tokens
	}{
		"too much for the first":               {local, cloud, false, 120_000, "[] [32768]"},
		"the next is a local model":            {cloud, local, true, 110_000, "[] [4224]"},
		"the next is a local model with limit": {cloud, limited, true, 20_000, "[] [4096]"},
		"too much for both":                    {local, local, false, 200_000, "[] []"},
	} {
		s := &Server{m: m, provByProfile: map[int64]*provEntry{}, llmHealth: llmpool.NewRegistry(nil, nil), llmOn: true, llmCfg: c.first}
		models, ids := [2]*askedProvider{{}, {}}, [2]int64{}
		for i, cfg := range []agent.Config{c.first, c.next} {
			if ids[i], err = m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprint(i, "-", time.Now().UnixNano()), Format: cfg.ProviderID, Model: "test-model", APIKey: "x", Priority: 9 - i}); err != nil {
				t.Fatal(err)
			}
			s.provByProfile[ids[i]] = &provEntry{prov: models[i], cfg: cfg}
		}
		if c.refuses {
			s.provByProfile[ids[0]].prov = &scriptedLLMProvider{err: errors.New("openai: status 401: invalid api key")}
		}
		pool := s.poolChain(ids[0], s.provByProfile[ids[0]].prov, c.first)
		if pool == nil || len(pool.Members()) != 2 {
			t.Fatalf("%s: %+v", name, pool)
		}
		s.llmProv = pool
		req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("a", c.chars))}, MaxTokens: 32768}
		_, err := collectTaskLLMStream((&taskLLMRuntime{s: s, taskID: task.ID, agentKey: "worker"}).Stream(t.Context(), req))
		if asked := fmt.Sprint(models[0].asked, models[1].asked); asked != c.asked {
			t.Errorf("%s: they were asked for %s, %v", name, asked, err)
		}
		if refused := c.asked == "[] []"; refused != (err != nil) || refused && (!requestTooLong(err) || len(s.llmHealth.Snapshot()) != 0) {
			t.Errorf("%s: %v, %v", name, err, s.llmHealth.Snapshot())
		}
		for _, id := range ids {
			_ = m.pg.DeleteProfile(id)
		}
	}
}
