package agent

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// fakeKoProvider is a minimal llm.Provider for the Korean output guard: it records
// how many times Complete ran and the last request, and returns a scripted reply.
type fakeKoProvider struct {
	reply   string
	stop    string
	err     error
	calls   int
	lastReq llm.CompletionRequest
}

func (p *fakeKoProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	p.lastReq = req
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	stop := p.stop
	if stop == "" {
		stop = "end_turn"
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.reply)}}, stop, llm.Usage{}, nil
}

func (p *fakeKoProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestContainsHan(t *testing.T) {
	cases := []struct {
		s    string
		want bool
	}{
		{"관리자 페이지에서 권한 상승 확인", false},                     // pure Korean
		{"GET /admin?id=1 http://juice-shop:3000", false}, // ASCII technical
		{"", false},
		{"서버 版本 노출", true},   // Korean with a Chinese word
		{"任务执行期间自动关联", true}, // pure Chinese
		{"status 200, body_len=1024 响应正常", true},
	}
	for _, c := range cases {
		if got := containsHan(c.s); got != c.want {
			t.Errorf("containsHan(%q) = %v, want %v", c.s, got, c.want)
		}
	}
}

func TestGuardKoreanSkipsCleanText(t *testing.T) {
	prov := &fakeKoProvider{reply: "SHOULD NOT BE USED"}
	in := "로그인 우회 확인: /rest/user/login 에 ' OR 1=1-- 주입 성공"
	got := guardKorean(context.Background(), prov, in)
	if got != in {
		t.Fatalf("clean Korean must pass through unchanged: got %q", got)
	}
	if prov.calls != 0 {
		t.Fatalf("provider must not be called for Han-free text, calls=%d", prov.calls)
	}
}

func TestGuardKoreanTranslatesHan(t *testing.T) {
	prov := &fakeKoProvider{reply: "서버 버전이 노출됨"}
	in := "服务器版本泄露"
	got := guardKorean(context.Background(), prov, in)
	if got != "서버 버전이 노출됨" {
		t.Fatalf("Han text must be re-rendered: got %q", got)
	}
	if prov.calls != 1 {
		t.Fatalf("expected exactly one translate call, got %d", prov.calls)
	}
	body := messagesText(prov.lastReq)
	if !strings.Contains(body, in) {
		t.Fatalf("translate request must carry the original text, got %q", body)
	}
}

func TestGuardKoreanFailsOpen(t *testing.T) {
	in := "参数未过滤" // contains Han so the guard will try to translate
	cases := []struct {
		name string
		prov *fakeKoProvider
	}{
		{"nil provider", nil},
		{"provider error", &fakeKoProvider{err: errors.New("model down")}},
		{"truncated reply", &fakeKoProvider{reply: "파라미터가", stop: "length"}},
		{"empty reply", &fakeKoProvider{reply: "   "}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var prov llm.Provider
			if c.prov != nil {
				prov = c.prov
			}
			if got := guardKorean(context.Background(), prov, in); got != in {
				t.Fatalf("fail-open must return the original, got %q", got)
			}
		})
	}
}

func TestToolSetGuardKoNoopWhenUnset(t *testing.T) {
	ts := &ToolSet{}
	in := "任意中文"
	if got := ts.guardKo(context.Background(), in); got != in {
		t.Fatalf("guardKo with no koGuard must return input unchanged, got %q", got)
	}
}

// messagesText flattens a request's message text for assertion.
func messagesText(req llm.CompletionRequest) string {
	var b strings.Builder
	for _, m := range req.Messages {
		for _, blk := range m.Content {
			if blk.Type == llm.BlockText {
				b.WriteString(blk.Text)
			}
		}
	}
	return b.String()
}
