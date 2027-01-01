package agent

import (
	"bytes"
	"context"
	"errors"
	"iter"
	"log"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// fakeKoProvider is a minimal llm.Provider for the Korean output guard: it records
// how many times Complete ran and the last request, and returns a scripted reply.
type fakeKoProvider struct {
	reply   string
	stop    string
	err     error
	slow    time.Duration
	calls   int
	lastReq llm.CompletionRequest
}

func (p *fakeKoProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	p.lastReq = req
	if p.slow > 0 {
		select {
		case <-time.After(p.slow):
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
	}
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
	resetGuardCache()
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

func TestGuardKoreanCachesTranslation(t *testing.T) {
	resetGuardCache()
	prov := &fakeKoProvider{reply: "인증 우회 가능"}
	in := "可绕过认证登录"
	if got := guardKorean(context.Background(), prov, in); got != "인증 우회 가능" {
		t.Fatalf("first call must translate: got %q", got)
	}
	if got := guardKorean(context.Background(), prov, in); got != "인증 우회 가능" {
		t.Fatalf("second call must return the cached translation: got %q", got)
	}
	if prov.calls != 1 {
		t.Fatalf("identical input must be translated once, got %d calls", prov.calls)
	}
}

func TestGuardKoreanDoesNotCacheFailOpen(t *testing.T) {
	resetGuardCache()
	// A fail-open (here: empty reply) must NOT be cached, so a later healthy call
	// still gets a real translation rather than the stuck Chinese.
	prov := &fakeKoProvider{reply: "   "}
	in := "未发现注入点"
	if got := guardKorean(context.Background(), prov, in); got != in {
		t.Fatalf("empty reply must fail open to the original, got %q", got)
	}
	prov.reply = "주입 지점 미발견"
	if got := guardKorean(context.Background(), prov, in); got != "주입 지점 미발견" {
		t.Fatalf("retry after a fail-open must translate, got %q", got)
	}
	if prov.calls != 2 {
		t.Fatalf("fail-open must not be cached (expected 2 calls), got %d", prov.calls)
	}
}

// resetGuardCache clears the process-wide translation cache so call-count
// assertions are deterministic under repeated runs.
func resetGuardCache() {
	guardCache.mu.Lock()
	guardCache.m = map[string]string{}
	guardCache.mu.Unlock()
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

func TestReportLineFixer(t *testing.T) {
	if ReportLineFixer(context.Background()) != nil {
		t.Fatal("a fixer without a run's model")
	}
	line := "MD5는 不安全합니다"
	prov := &fakeKoProvider{reply: " MD5는 안전하지 않습니다\n"}
	if got := ReportLineFixer(withKoModel(context.Background(), prov))(line); got != "MD5는 안전하지 않습니다" {
		t.Fatalf("got %q", got)
	}
	if prov.lastReq.System[0] != koReportSystem || messagesText(prov.lastReq) != line {
		t.Fatalf("asked %+v", prov.lastReq)
	}
	for _, failing := range []*fakeKoProvider{{err: errors.New("down")}, {reply: "MD5는", stop: "max_tokens"}, {}} {
		if got := ReportLineFixer(withKoModel(context.Background(), failing))(line); got != line {
			t.Errorf("failure gave %q", got)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := prov.calls
	if got := ReportLineFixer(withKoModel(ctx, prov))(line); got != line || prov.calls != calls {
		t.Errorf("a run that ended still asked the model: %q", got)
	}
}

func TestHuntSentenceFixer(t *testing.T) {
	sentence, words := "성공与否를 알 수 없고 与否도 모른다", []string{"与否", "与否"}
	prov := &fakeKoProvider{reply: " 성공 여부를 알 수 없고 여부도 모른다\n"}
	if got := HuntSentenceFixer(context.Background(), prov)(sentence, words); got != "성공 여부를 알 수 없고 여부도 모른다" {
		t.Fatalf("got %q", got)
	}
	if asked := messagesText(prov.lastReq); prov.lastReq.System[0] != koHuntSystem || asked != "문장: "+sentence+"\n낱말: 与否\n뜻: 与否 여부" {
		t.Fatalf("asked %q", asked)
	}
	// A meaning goes along only with its word: the model used those it was given
	// for others, too.
	HuntSentenceFixer(context.Background(), prov)("수집窗外的 기록", []string{"窗外的"})
	if asked := messagesText(prov.lastReq); asked != "문장: 수집窗外的 기록\n낱말: 窗外的" {
		t.Fatalf("asked %q", asked)
	}
	for _, failing := range []*fakeKoProvider{{err: errors.New("down")}, {reply: "성공", stop: "max_tokens"}, {}} {
		if got := HuntSentenceFixer(context.Background(), failing)(sentence, words); got != "" {
			t.Errorf("failure gave %q", got)
		}
	}
	// A model that is down is not asked for every sentence of the hunt.
	down := &fakeKoProvider{err: errors.New("down")}
	for fix, n := HuntSentenceFixer(context.Background(), down), 0; n < 9; n++ {
		fix(sentence, words)
	}
	if down.calls != 3 {
		t.Errorf("a model that is down was asked %d times", down.calls)
	}
	now := &fakeKoProvider{reply: "성공"}
	fix := HuntSentenceFixer(context.Background(), now)
	for n := range 9 { // every third answer comes
		if now.err = errors.New("busy"); n%3 == 2 {
			now.err = nil
		}
		fix(sentence, words)
	}
	if now.calls != 9 {
		t.Errorf("a model that fails now and then was asked %d times of 9", now.calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	fix, calls := HuntSentenceFixer(ctx, prov), prov.calls
	cancel()
	if got := fix(sentence, words); got != "" || prov.calls != calls {
		t.Errorf("a stopped hunt still asked the model: %q", got)
	}
}

// All sentences of a hunt share one budget, so a slow model does not hold up the
// result for a minute with each.
func TestHuntSentenceFixerSharesItsTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slow, start := &fakeKoProvider{reply: "성공", slow: 40 * time.Second}, time.Now()
		fix, answers := HuntSentenceFixer(t.Context(), slow), 0
		for range 9 {
			if fix("성공与否", []string{"与否"}) != "" {
				answers++
			}
		}
		if took := time.Since(start); took != koGuardBatchBudget || answers != 2 || slow.calls != 3 {
			t.Errorf("%d answers of %d calls in %s", answers, slow.calls, took)
		}
	})
}

// A failed rewrite leaves the Chinese in place, so the log has to say so, without
// the text (it may quote the target). A run the user stopped is not a failure.
func TestKoreanGuardLogsFailures(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	in := "登录接口存在注入"
	for _, prov := range []*fakeKoProvider{{err: errors.New("deadline exceeded")}, {reply: "로그인", stop: "length"}, {}} {
		resetGuardCache()
		logged.Reset()
		guardKorean(context.Background(), prov, in)
		if got := logged.String(); !strings.Contains(got, "[ko-guard] 한국어 보정 실패") || strings.Contains(got, in) {
			t.Errorf("logged %q", got)
		}
	}
	logged.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	guardKorean(ctx, &fakeKoProvider{err: context.Canceled}, in)
	if logged.Len() > 0 {
		t.Errorf("a stopped run was logged: %q", logged.String())
	}
}
