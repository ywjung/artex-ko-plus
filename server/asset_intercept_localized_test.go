package server

import (
	"strings"
	"testing"
)

// asset_intercept.go·task_intercept.go 의 가로채기 규칙 검증기가 돌려주는 사용자 노출
// 오류 문구를 한국어로 유지하는 회귀 방어 테스트다. 두 검증기
// (validateAssetInterceptRuleReq·validateTaskInterceptRuleReq)는 DB 를 쓰지 않는 순수
// 함수라, 상수 핀 고정에 더해 실제 오류 경로를 직접 호출해 반환 문구까지 검증한다.
// 한국어 판정은 F3a 가 만든 assertKoreanError(한글 포함·중국어 한자 0)를 재사용한다.
// 필드명·열거값(pattern·exact_ip·cidr·kind·action·block·allow)은 와이어 식별자라 ASCII 로
// 남으며 한자 판정에서 걸리지 않는다. 누군가 둘러싼 설명을 중국어로 되돌리면 실패한다.
func TestAssetInterceptErrorsLocalized(t *testing.T) {
	// 상수 핀 고정
	for _, c := range []struct{ label, msg string }{
		{"pattern_empty", errAssetInterceptPatternEmpty},
		{"bad_exact_ip", errAssetInterceptInvalidExactIPFmt},
		{"bad_cidr", errAssetInterceptInvalidCIDRFmt},
		{"bad_kind", errAssetInterceptInvalidKindFmt},
		{"bad_action", errTaskInterceptInvalidAction},
	} {
		assertKoreanError(t, c.label, c.msg)
	}

	// 실제 경로: validateAssetInterceptRuleReq 의 네 거부 분기
	for _, c := range []struct {
		label string
		req   assetInterceptRuleReq
	}{
		{"empty_pattern", assetInterceptRuleReq{Kind: "exact_ip", Pattern: "   "}},
		{"invalid_exact_ip", assetInterceptRuleReq{Kind: "exact_ip", Pattern: "not-an-ip"}},
		{"invalid_cidr", assetInterceptRuleReq{Kind: "cidr", Pattern: "nonsense"}},
		{"invalid_kind", assetInterceptRuleReq{Kind: "nope", Pattern: "example.com"}},
	} {
		req := c.req
		err := validateAssetInterceptRuleReq(&req)
		if err == nil {
			t.Fatalf("%s: 오류가 없습니다(검증을 통과함)", c.label)
		}
		assertKoreanError(t, c.label, err.Error())
	}

	// 유효 입력은 거부되지 않는다
	okReq := assetInterceptRuleReq{Kind: "cidr", Pattern: "192.168.0.0/16"}
	if err := validateAssetInterceptRuleReq(&okReq); err != nil {
		t.Fatalf("유효한 CIDR 가 거부되었습니다: %v", err)
	}

	// 실제 경로: validateTaskInterceptRuleReq 의 action 거부 분기
	badAction := taskInterceptRuleReq{Action: "nope", Kind: "exact_domain", Pattern: "example.com"}
	if err := validateTaskInterceptRuleReq(&badAction); err == nil {
		t.Fatalf("bad_action_path: 오류가 없습니다(검증을 통과함)")
	} else {
		assertKoreanError(t, "bad_action_path", err.Error())
	}

	// action 공란은 block 기본값으로 정규화되어 통과한다
	defaultAction := taskInterceptRuleReq{Action: "", Kind: "exact_domain", Pattern: "example.com"}
	if err := validateTaskInterceptRuleReq(&defaultAction); err != nil {
		t.Fatalf("기본 action 정규화에 실패했습니다: %v", err)
	}
	if defaultAction.Action != "block" {
		t.Fatalf("기본 action 이 block 으로 정규화되지 않았습니다: %q", defaultAction.Action)
	}
}

// 어떤 주소와도 맞을 수 없는 규칙은 켜져 있어도 아무것도 막지 못한다. 저장하지 않고, 어떻게
// 적어야 하는지를 화면에 나오는 유형 이름으로 알린다.
func TestRuleThatCanNeverMatchIsRefused(t *testing.T) {
	check := func(kind, pattern string) (string, error) {
		task := taskInterceptRuleReq{Kind: kind, Pattern: pattern}
		own := validateTaskInterceptRuleReq(&task)
		req := assetInterceptRuleReq{Kind: kind, Pattern: pattern}
		err := validateAssetInterceptRuleReq(&req)
		if (own == nil) != (err == nil) || task.Pattern != req.Pattern {
			t.Errorf("%s %q: 전역 %v %q, 작업 %v %q", kind, pattern, err, req.Pattern, own, task.Pattern)
		}
		return req.Pattern, err
	}
	for _, c := range []struct{ kind, pattern, says string }{
		{"exact_domain", "https://example.com/path?x=1", "도메인 하나만"},
		{"fuzzy_ip", "10.0.5.9:8080", "포트"},
		{"fuzzy_ip", "::ffff:10.0.5.", "포트"},
		{"exact_domain", "example.com:8443", "도메인 하나만"},
		{"exact_domain", "a.example,b.example", "도메인 하나만"},
		{"exact_domain", "exa mple.com", "빈칸"},
		{"exact_domain", "*.example.com", "* 는"},
		{"exact_domain", ".example.com", "도메인(부분 일치)"},
		{"exact_domain", "203.0.113.5", "IP"},
		{"fuzzy_domain", "https://example.com", "도메인 하나만"},
		{"fuzzy_domain", "*.example.com", "* 는"},
		{"fuzzy_domain", "2001:db8::1", "IP"},
		{"exact_url", "not a url", "빈칸"},
		{"exact_url", "example.com/login", "https://example.com/login"},
		{"exact_url", "/login", "URL(부분 일치)"},
		{"exact_url", "https://example.com/*", "* 는"},
		{"fuzzy_url", "/admin login", "빈칸"},
		{"fuzzy_ip", "10.0.5.0/24", "CIDR 대역"},
		{"fuzzy_ip", "app.example", "203.0.113."},
		{"fuzzy_ip", "10.0.*", "* 는"},
		{"exact_ip", "999.1.1.1", "IP(완전 일치)"},
		{"cidr", "10.0.0.0/99", "CIDR 대역"},
	} {
		if _, err := check(c.kind, c.pattern); err == nil || !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), c.pattern) {
			t.Errorf("%s %q: %v", c.kind, c.pattern, err)
		} else if strings.Contains(err.Error(), c.kind) {
			t.Errorf("%s %q: 내부 이름이 나온다: %v", c.kind, c.pattern, err)
		}
	}
	for _, c := range []struct{ kind, pattern, saved string }{
		{"exact_domain", " Example.com. ", "Example.com"},
		{"exact_domain", "한글.example", "한글.example"},
		{"exact_domain", "db_1", "db_1"},
		{"fuzzy_domain", ".go.kr", ".go.kr"},
		{"fuzzy_domain", "internal-", "internal-"},
		{"exact_url", "https://example.com/login?next=%2Fhome", "https://example.com/login?next=%2Fhome"},
		{"exact_url", "wss://[2001:db8::1]:8443/live", "wss://[2001:db8::1]:8443/live"},
		{"fuzzy_url", "/admin", "/admin"},
		{"fuzzy_url", "q=한글", "q=한글"},
		{"fuzzy_ip", "203.0.113.", "203.0.113."},
		{"fuzzy_ip", ".5.9", ".5.9"},
		{"fuzzy_ip", "2001:DB8:", "2001:DB8:"},
		{"exact_ip", "2001:db8::1", "2001:db8::1"},
		{"cidr", "10.0.0.5/16", "10.0.0.5/16"},
	} {
		if saved, err := check(c.kind, c.pattern); err != nil || saved != c.saved {
			t.Errorf("%s %q: %q %v", c.kind, c.pattern, saved, err)
		}
	}
}
