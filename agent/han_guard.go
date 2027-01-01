package agent

import (
	"context"
	"errors"
	"log"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
)

// han_guard is the artex-ko OUTPUT-side localization safety net. langDirective()
// (prompt.go) already instructs every user-facing role to write Korean, but a
// local model (e.g. ollama qwen) does not always comply and sometimes leaks the
// Chinese of the system prompt into user-visible text. This file detects Chinese
// Han characters in a finished, user-facing string and, only then, asks the same
// model to re-render it in Korean while keeping technical fragments verbatim.
//
// Scope: user-facing fields only — record_fact summary/detail, report_finding
// name/summary, the free-form chat / main-agent reply, the prose of a finding's
// report (ReportLineFixer) and the texts of a hunt's result (HuntSentenceFixer).
// It is NEVER applied to
// the model's internal reasoning (intentionally Chinese) or to evidence/commands/
// payloads/URLs (must stay byte-for-byte). Internal reasoning never reaches here.

// hanPattern matches Chinese Han characters: CJK Unified Ideographs (and Ext-A)
// plus CJK Compatibility Ideographs. Hangul (U+AC00–D7A3), Jamo and kana are all
// outside these ranges, so Korean text and ASCII technical fragments never match.
var hanPattern = regexp.MustCompile(`[\x{3400}-\x{4dbf}\x{4e00}-\x{9fff}\x{f900}-\x{faff}]`)

// containsHan reports whether s holds any Chinese Han character.
func containsHan(s string) bool { return hanPattern.MatchString(s) }

// koTranslateSystem tells the model to render natural-language text in Korean
// while leaving technical fragments untouched. It is written in Korean so the
// model is primed toward Korean output; it must not add any preamble.
const koTranslateSystem = "당신은 번역기입니다. 입력 텍스트의 자연어(설명·문장)는 모두 자연스러운 한국어로 바꾸되, 명령어·payload·코드·파일 경로·URL·파라미터 이름·로그/요청/응답 원문 조각은 절대 번역하거나 바꾸지 말고 그대로 두세요. 의미를 더하거나 빼지 말고, 설명·머리말·코드펜스 없이 변환된 본문만 출력하세요. 입력이 이미 한국어라면 그대로 출력합니다."

// koGuardTimeout caps one re-translation call so a slow or stuck model never
// stalls the agent loop (the guard fails open on timeout). A re-render is short,
// so this is deliberately tight — the previous 120s meant a stuck call could
// burn two minutes and still ship the Chinese (fail-open).
const koGuardTimeout = 45 * time.Second

// koGuardBatchBudget bounds the TOTAL guard work for one tool call that guards
// several fields (record_fact over a batch, report_finding's name+summary):
// callers share one deadline so N Chinese-containing fields can add at most this
// much latency, not N × koGuardTimeout. Once spent, remaining fields fail open
// (keep the pre-existing Chinese) — cached translations still apply, since the
// cache is consulted before the deadline.
const koGuardBatchBudget = 90 * time.Second

// guardCache memoizes successful re-translations so a repeated leaked string
// (boilerplate negative conclusions, finding names repeated across assets) is
// translated once, not every occurrence. It is process-wide and bounded; at the
// cap the whole map is dropped (a coarse, allocation-free eviction — a reset only
// costs a re-translation, never correctness). Only successful translations are
// stored, so a transient failure is retried rather than cached as Chinese.
var guardCache = &koCache{m: map[string]string{}, cap: 512}

type koCache struct {
	mu  sync.Mutex
	m   map[string]string
	cap int
}

func (c *koCache) get(k string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[k]
	return v, ok
}

func (c *koCache) put(k, v string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.cap {
		c.m = make(map[string]string, c.cap)
	}
	c.m[k] = v
}

// koTranslateMaxTokens bounds the output generously relative to the input so a
// normal re-render is never truncated. A model that thinks before it answers
// spends from the same allowance: a line took qwen4 up to 600 tokens of it, so
// room for the text alone left no answer now and then.
func koTranslateMaxTokens(s string) int {
	n := utf8.RuneCountInString(s)*3 + 2048
	if n > 16000 {
		n = 16000
	}
	return n
}

// guardKorean returns s unchanged when it has no Chinese Han characters (the
// common case — zero cost beyond a regex scan). Otherwise it asks prov to
// re-render s in Korean, keeping technical fragments verbatim, and returns the
// result. It FAILS OPEN: on a nil provider, any error, a truncated reply, or an
// empty result it returns the original s, so a translation hiccup can only leave
// the pre-existing Chinese in place — it never drops or mangles content.
func guardKorean(ctx context.Context, prov llm.Provider, s string) string {
	if prov == nil || !containsHan(s) {
		return s
	}
	if cached, ok := guardCache.get(s); ok {
		return cached // identical string already translated this process
	}
	out, ok := koComplete(ctx, prov, koTranslateSystem, s)
	if !ok {
		return s
	}
	guardCache.put(s, out) // only successful translations are cached
	return out
}

// koComplete asks prov to rewrite s as system says. Not ok is any error, a
// truncated reply (half a text) or an empty one. The caller then keeps the
// Chinese, so each failure is logged: without that nobody learns of it. The text
// itself is not, since it may quote the target.
func koComplete(ctx context.Context, prov llm.Provider, system, s string) (string, bool) {
	start := time.Now()
	run := ctx
	ctx, cancel := context.WithTimeout(WithoutThinking(ctx), koGuardTimeout)
	defer cancel()
	msg, stop, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{system},
		Messages:  []llm.Message{llm.UserText(s)},
		MaxTokens: koTranslateMaxTokens(s),
	})
	out := strings.TrimSpace(msg.Text())
	reason := ""
	switch {
	case err != nil:
		reason = err.Error()
	case strings.EqualFold(stop, "length") || strings.EqualFold(stop, "max_tokens"):
		reason = "답이 길이 제한에서 잘림"
	case out == "":
		reason = "빈 답"
	default:
		return out, true
	}
	if !errors.Is(run.Err(), context.Canceled) { // a stopped run is no failure
		log.Printf("[ko-guard] 한국어 보정 실패, 중국어가 섞인 원문을 그대로 둠 (%d자, %.1f초): %s",
			utf8.RuneCountInString(s), time.Since(start).Seconds(), reason)
	}
	return "", false
}

// koReportSystem is for one line of a finding's report that is Korean already
// but for some Chinese words.
const koReportSystem = "당신은 한국어 교정자입니다. 입력은 한국어 보안 보고서의 한 줄이고, 중국어(한자) 낱말이 섞여 있습니다. 한자로 쓰인 낱말과 문장을 뜻이 같은 자연스러운 한국어로 바꾸고, 뒤에 붙는 조사를 맞게 고치세요. 고칠 한자를 하나도 남기지 마세요. 나머지는 그대로 두세요: `백틱` 안의 코드, 따옴표로 인용한 중국어 원문, URL, 경로, 숫자, 영문 이름, **굵게** 표시는 글자 하나도 바꾸지 마세요. 뜻을 더하거나 빼지 말고, 설명 없이 고친 한 줄만 출력하세요."

// koHuntSystem is for one sentence of a hunt's result. A local model left the
// words alone that it was not told of one by one, read Chinese out by its sound,
// and lost a denial.
const koHuntSystem = "당신은 한국어 교정자입니다. 보안 로그 조사 결과에서 뽑은 한 문장과, 그 문장에 잘못 섞인 다른 나라 낱말을 받습니다. 그 낱말을 모두 문맥에 맞는 쉬운 한국어로 바꾸고, 붙어 있는 조사와 띄어쓰기를 맞게 고치세요. 한자를 소리대로 읽어 적지 말고 뜻을 옮기세요. 아니다·없다는 뜻(非, 不, 未, 无)을 빠뜨리지 마세요. 나머지는 글자, 숫자, 문장 부호 하나도 바꾸지 마세요. 영문 낱말과 다른 오타도 그대로 둡니다.\n받은 문장을 되풀이하거나 풀이, 까닭, 다른 안을 쓰지 말고, 고친 문장만 한 줄로 출력하세요.\n\n보기\n문장: 侵害 여부는 응답 크기로 알 수 없다.\n낱말: 侵害\n출력: 침해 여부는 응답 크기로 알 수 없다."

// koHuntWords are words that came up often in hunts and that a local model got
// wrong or read out by their sound.
var koHuntWords = [][2]string{
	{"应用", "애플리케이션"}, {"字段", "필드"}, {"出站", "아웃바운드"}, {"受影响", "영향을 받는"}, {"试探", "탐색"},
	{"告警", "경보"}, {"与否", "여부"}, {"可疑", "의심스러운"}, {"此类", "이러한"}, {"分区", "파티션"}, {"多变", "다양한"},
}

// HuntSentenceFixer gives the function that puts the given words of a sentence
// into Korean. The sentences of a hunt share koGuardBatchBudget: once it is
// spent, when ctx ends, and on any failure the answer is empty. After three
// failures in a row the model is not asked again. Nothing checks the answer here;
// hunting.InKorean does.
func HuntSentenceFixer(ctx context.Context, prov llm.Provider) func(sentence string, words []string) string {
	deadline, failures := time.Now().Add(koGuardBatchBudget), 0
	return func(sentence string, words []string) string {
		ctx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		if ctx.Err() != nil || failures == 3 {
			return ""
		}
		unique := []string{}
		for _, word := range words {
			if !slices.Contains(unique, word) {
				unique = append(unique, word)
			}
		}
		ask, meanings := "문장: "+sentence+"\n낱말: "+strings.Join(unique, ", "), []string{}
		for _, known := range koHuntWords {
			if strings.Contains(strings.Join(unique, " "), known[0]) {
				meanings = append(meanings, known[0]+" "+known[1])
			}
		}
		if len(meanings) > 0 {
			ask += "\n뜻: " + strings.Join(meanings, ", ")
		}
		out, ok := koComplete(ctx, prov, koHuntSystem, ask)
		if failures++; ok {
			failures = 0
		}
		return out
	}
}

type koModelKey struct{}

// withKoModel lets a host tool the run calls put what the run wrote into
// Korean with the run's own model.
func withKoModel(ctx context.Context, prov llm.Provider) context.Context {
	return context.WithValue(ctx, koModelKey{}, prov)
}

// ReportLineFixer gives the function that puts the Chinese words of a report's
// line into Korean, for the run ctx belongs to; nil without a run. The lines
// share koGuardBatchBudget: once it is spent, and on any failure, a line comes
// back as it was. Nothing checks the answer here; report.InKorean does.
func ReportLineFixer(ctx context.Context) func(line string) string {
	prov, _ := ctx.Value(koModelKey{}).(llm.Provider)
	if prov == nil {
		return nil
	}
	deadline := time.Now().Add(koGuardBatchBudget)
	return func(line string) string {
		ctx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		if ctx.Err() != nil {
			return line
		}
		if out, ok := koComplete(ctx, prov, koReportSystem, line); ok {
			return out
		}
		return line
	}
}
