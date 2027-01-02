package agent

import (
	"context"
	"encoding/json"
	"iter"
	"slices"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// Reserve a conservative UTF-8 byte/token envelope before every request, not
// just after usage arrives. This also bounds gateways that omit token usage.
// The model output cap is part of every request. No automatic retry is added by
// this wrapper; the caller's existing provider policy remains in effect.
type investigatorProvider struct {
	mu        sync.Mutex
	base      llm.Provider
	budget    InvestigatorBudget
	maxOutput int
	usage     InvestigatorUsage
	limit     bool
	cut       bool   // the last reply ran into the output limit before it used a tool
	replies   int    // what the running session has left
	final     string // the only tool its last reply can use, if any
	unsaved   bool   // the session has been given something that it has not recorded
	size      int    // bytes of the last request
	given     int    // bytes of the tool results the next request adds to it
	sent      func() // called when a request is on its way to the model
}

const (
	investigatorRequestBytes = 64000
	// The next request also carries the reply that asked for the tool results.
	investigatorRequestSpare = 8000
	// The harness cuts a tool result of more than 30,000 bytes in the middle.
	investigatorResultBytes = 28000
	// A reply that only asks for records is short. It is what has to fit the
	// tokens of the run, along with the request that it leads to.
	investigatorReplyBytes = 2000
)

// begin starts a session of so many replies. What a tool returns to the last one
// reaches nobody, so that one can only use the tool that keeps the results.
func (p *investigatorProvider) begin(replies int, final string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.replies, p.final, p.unsaved = replies, final, true
}

// saved notes that everything the model has been given is recorded. What the same
// reply has just read only comes with the next request.
func (p *investigatorProvider) saved() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.unsaved = p.given > 0
}

func (p *investigatorProvider) lastReply(req *llm.CompletionRequest) {
	text := "이번 회차의 마지막 답입니다. 지금까지 읽은 내용으로 " + p.final + "을 호출하세요. 다 읽지 못했으면 읽은 범위까지만 쓰세요."
	if !p.unsaved {
		text = "이번 회차의 마지막 답입니다. 아직 저장하지 않은 관측이 있으면 " + p.final + "으로 저장하고, 없으면 도구를 부르지 말고 끝내세요."
	}
	req.Tools = slices.DeleteFunc(slices.Clone(req.Tools), func(t llm.ToolSchema) bool { return t.Name != p.final })
	req.Messages = slices.Clone(req.Messages)
	last := &req.Messages[len(req.Messages)-1]
	last.Content = append(slices.Clone(last.Content), llm.TextBlock(text))
}

func (p *investigatorProvider) reserve(req *llm.CompletionRequest) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if req.MaxTokens <= 0 || req.MaxTokens > p.maxOutput {
		req.MaxTokens = p.maxOutput
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	// The next request carries this one. Without tokens for it this is the last, too.
	after := p.usage.ReservedTokens + 2*(len(b)+p.maxOutput+256) + investigatorReplyBytes
	if p.final != "" && len(req.Messages) > 0 && (min(p.replies, p.budget.MaxModelCalls-p.usage.ModelCalls) <= 1 || after > p.budget.MaxTokens) {
		p.lastReply(req)
		if b, err = json.Marshal(req); err != nil {
			return err
		}
	}
	reserved := len(b) + req.MaxTokens + 256
	if p.limit || len(b) > investigatorRequestBytes || p.usage.ModelCalls >= p.budget.MaxModelCalls || p.usage.ReservedTokens+reserved > p.budget.MaxTokens {
		p.limit = true
		return ErrInvestigationBudget
	}
	p.usage.ModelCalls++
	p.replies--
	p.usage.ReservedTokens += reserved
	p.size, p.given = len(b), 0
	return nil
}

// admit reserves a request and reports it as sent. The report takes the run's
// lock, so it must not happen under this one.
func (p *investigatorProvider) admit(req *llm.CompletionRequest) error {
	if err := p.reserve(req); err != nil {
		return err
	}
	if p.sent != nil {
		p.sent()
	}
	return nil
}

// take keeps room in the next request for a tool result, if there is any. A
// request over its own limit or that of the run would end the run with everything
// it has read.
func (p *investigatorProvider) take(result string) bool {
	b, _ := json.Marshal(result)
	size := len(b) + 300 // and what the message wraps around it
	p.mu.Lock()
	defer p.mu.Unlock()
	next := p.size + p.given + size
	if next > investigatorRequestBytes-investigatorRequestSpare || p.usage.ReservedTokens+next+investigatorReplyBytes+p.maxOutput+256 > p.budget.MaxTokens {
		return false
	}
	p.given += size
	p.unsaved = true
	return true
}
func (p *investigatorProvider) addUsage(u llm.Usage) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.usage.InputTokens += u.InputTokens + u.CacheReadTokens + u.CacheWriteTokens
	p.usage.OutputTokens += u.OutputTokens
}
func (p *investigatorProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := ctx.Err(); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	if err := p.admit(&req); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	m, stop, u, err := p.base.Complete(p.after(ctx), req)
	p.addUsage(u)
	p.ended(stop, m)
	return m, stop, u, err
}

// after is the context of the next call. A local model can spend a whole reply
// on thinking, and would do so again if it were asked the same way.
func (p *investigatorProvider) after(ctx context.Context) context.Context {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cut {
		return WithoutThinking(ctx)
	}
	return ctx
}

func (p *investigatorProvider) ended(stop string, m llm.Message) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cut = stop == "max_tokens" && len(m.ToolUses()) == 0; p.cut {
		p.replies++ // the session asks for the same reply again
	}
}
func (p *investigatorProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if err := ctx.Err(); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if err := p.admit(&req); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		acc := llm.NewAccumulator()
		defer func() {
			p.addUsage(acc.Usage)
			p.ended(acc.StopReason, acc.Message())
		}()
		for ev, err := range p.base.Stream(p.after(ctx), req) {
			if err == nil {
				acc.Add(ev)
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}
func (p *investigatorProvider) snapshot() InvestigatorUsage {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.usage
}
func (p *investigatorProvider) exhausted() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.limit }

// left is how many more calls the budget allows.
func (p *investigatorProvider) left() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.budget.MaxModelCalls - p.usage.ModelCalls
}
func (p *investigatorProvider) query() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.usage.Queries >= p.budget.MaxQueries {
		p.limit = true
		return ErrInvestigationBudget
	}
	p.usage.Queries++
	return nil
}
