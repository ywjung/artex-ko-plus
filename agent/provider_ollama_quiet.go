package agent

import (
	"context"
	"iter"

	"github.com/Autumn-27/norma/llm"
)

type withoutThinkingKey struct{}

// WithoutThinking marks the calls made with ctx as ones the model need not think
// about, such as a short rewrite. Only an Ollama profile acts on it: there a local
// model spent over a thousand tokens thinking before it corrected one line, which
// ran into koGuardTimeout. Other providers' requests stay as they were, because
// some of them refuse a field that turns thinking off.
func WithoutThinking(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutThinkingKey{}, true)
}

// ollamaThinkingProvider sends the calls marked by WithoutThinking through quiet,
// the same endpoint with reasoning_effort "none". Norma fixes that field per
// provider, and its per-request switch is a field Ollama does not read.
type ollamaThinkingProvider struct {
	llm.Provider
	quiet llm.Provider
}

func (p ollamaThinkingProvider) pick(ctx context.Context) llm.Provider {
	if off, _ := ctx.Value(withoutThinkingKey{}).(bool); off {
		return p.quiet
	}
	return p.Provider
}

func (p ollamaThinkingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.pick(ctx).Complete(ctx, req)
}

func (p ollamaThinkingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return p.pick(ctx).Stream(ctx, req)
}
