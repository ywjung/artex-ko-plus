package agent

import (
	"context"
	"regexp"
	"strings"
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
// name/summary, and the free-form chat / main-agent reply. It is NEVER applied to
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
// stalls the agent loop (the guard fails open on timeout).
const koGuardTimeout = 120 * time.Second

// koTranslateMaxTokens bounds the output generously relative to the input so a
// normal re-render is never truncated.
func koTranslateMaxTokens(s string) int {
	n := utf8.RuneCountInString(s)*3 + 512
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
	ctx, cancel := context.WithTimeout(ctx, koGuardTimeout)
	defer cancel()
	msg, stop, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{koTranslateSystem},
		Messages:  []llm.Message{llm.UserText(s)},
		MaxTokens: koTranslateMaxTokens(s),
	})
	if err != nil {
		return s
	}
	if strings.EqualFold(stop, "length") || strings.EqualFold(stop, "max_tokens") {
		return s // truncated: keep the whole original rather than a half translation
	}
	out := strings.TrimSpace(msg.Text())
	if out == "" {
		return s
	}
	return out
}
