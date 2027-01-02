package server

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/targetgate"
)

// 자산 가로채기 규칙 검증기(validateAssetInterceptRuleReq)가 돌려주는 사용자 노출
// 오류다. 호출처는 전역 규칙 CRUD 핸들러(assetInterceptCreateRule·
// assetInterceptUpdateRule)와 작업 수준 검증기(validateTaskInterceptRuleReq)뿐이고,
// 모두 writeErr 로 HTTP 400 을 돌려주는 사용자 전용 경로다(에이전트 도구를 거치지
// 않는다). 유형은 화면에 나오는 이름으로 적는다. 화면에서는 생기지 않는 마지막 오류만
// 와이어 식별자(kind)를 그대로 쓴다.
const (
	errAssetInterceptPatternEmpty      = "대조 내용을 입력하세요"
	errAssetInterceptSpaceFmt          = "빈칸이 든 값은 어떤 주소와도 맞지 않습니다: %s"
	errAssetInterceptStarFmt           = "* 는 쓸 수 없습니다. 유형을 부분 일치로 고르고, 주소에 들어 있는 글자만 적으세요(예: *.example.com 대신 example.com): %s"
	errAssetInterceptInvalidDomainFmt  = "도메인 하나만 적으세요(예: example.com). http://, 포트, 경로는 빼야 합니다: %s"
	errAssetInterceptDomainDotFmt      = "점으로 시작하는 값은 도메인(부분 일치)에만 쓸 수 있습니다: %s"
	errAssetInterceptDomainIsIPFmt     = "IP 주소는 유형을 IP(완전 일치)로 골라 적으세요: %s"
	errAssetInterceptInvalidURLFmt     = "주소 전체를 적으세요(예: https://example.com/login). 일부만 적으려면 유형을 URL(부분 일치)로 고르세요: %s"
	errAssetInterceptPartIPPortFmt     = "포트는 빼고 IP 주소만 적으세요(예: 203.0.113.5). 포트까지 가려 막으려면 유형을 URL(부분 일치)로 고르세요: %s"
	errAssetInterceptInvalidPartIPFmt  = "IP 주소의 앞부분을 적으세요(예: 203.0.113.). 대역은 유형을 CIDR 대역으로 골라 적습니다: %s"
	errAssetInterceptInvalidExactIPFmt = "IP(완전 일치)에는 IP 주소 하나를 적습니다(예: 203.0.113.10): %s"
	errAssetInterceptInvalidCIDRFmt    = "CIDR 대역은 192.168.0.0/16 형태로 적습니다: %s"
	errAssetInterceptInvalidKindFmt    = "kind 값이 올바르지 않습니다: %s"
)

// --- asset intercept rule CRUD ---
//
// Global asset blocklist: exact/fuzzy domain·ip·url + CIDR. This layer only
// persists rules. db.EvaluateAssetGate keeps blocked assets out of the asset store,
// targetgate keeps commands and requests from reaching them.

func (s *Server) assetInterceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListAssetInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rules": showRules(rules)})
}

func (s *Server) assetInterceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req assetInterceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateAssetInterceptRuleReq(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateAssetInterceptRule(req.Kind, req.Pattern, req.Note, req.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.targets.Invalidate()
	writeJSON(w, 200, showRule(rule))
}

func (s *Server) assetInterceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req assetInterceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateAssetInterceptRuleReq(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.UpdateAssetInterceptRule(id, req.Kind, req.Pattern, req.Note, req.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.targets.Invalidate()
	writeJSON(w, 200, showRule(rule))
}

func (s *Server) assetInterceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	if err := pg.DeleteAssetInterceptRule(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.targets.Invalidate()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) assetInterceptToggleRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.ToggleAssetInterceptRule(id, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.targets.Invalidate()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// --- helpers ---

// shownRule is a block rule with what the screens say about it.
type shownRule struct {
	db.AssetInterceptRule
	TextOnly bool `json:"text_only,omitempty"` // see targetgate.TextOnly
}

func showRule(r db.AssetInterceptRule) shownRule {
	return shownRule{r, r.Action != "allow" && targetgate.TextOnly(r)}
}

func showRules(rules []db.AssetInterceptRule) []shownRule {
	out := make([]shownRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, showRule(r))
	}
	return out
}

type assetInterceptRuleReq struct {
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

var (
	reWholeURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*://[^/?#\\]`)
	rePartOfIP = regexp.MustCompile(`^[0-9A-Fa-f.:]+$`)
)

// validateAssetInterceptRuleReq normalizes and validates a rule. It trims the pattern and
// refuses one that can match no address: such a rule is shown as switched on and keeps
// nothing back.
func validateAssetInterceptRuleReq(req *assetInterceptRuleReq) error {
	req.Pattern = strings.TrimSpace(req.Pattern)
	if req.Kind == "exact_domain" {
		req.Pattern = strings.TrimRight(req.Pattern, ".") // names are compared without it
	}
	if req.Pattern == "" {
		return errors.New(errAssetInterceptPatternEmpty)
	}
	refuse := func(format string) error { return fmt.Errorf(format, req.Pattern) }
	switch req.Kind {
	case "exact_ip":
		if net.ParseIP(req.Pattern) == nil {
			return refuse(errAssetInterceptInvalidExactIPFmt)
		}
		return nil
	case "cidr":
		if _, _, err := net.ParseCIDR(req.Pattern); err != nil {
			return refuse(errAssetInterceptInvalidCIDRFmt)
		}
		return nil
	case "exact_domain", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url":
	default:
		return fmt.Errorf(errAssetInterceptInvalidKindFmt, req.Kind)
	}
	if strings.ContainsFunc(req.Pattern, unicode.IsSpace) {
		return refuse(errAssetInterceptSpaceFmt)
	}
	if strings.Contains(req.Pattern, "*") {
		return refuse(errAssetInterceptStarFmt)
	}
	switch {
	case req.Kind == "exact_url" && !reWholeURL.MatchString(req.Pattern):
		return refuse(errAssetInterceptInvalidURLFmt)
	case req.Kind == "fuzzy_ip" && !rePartOfIP.MatchString(req.Pattern):
		return refuse(errAssetInterceptInvalidPartIPFmt)
	case req.Kind == "fuzzy_ip" && strings.Contains(req.Pattern, ".") && strings.Contains(req.Pattern, ":"):
		return refuse(errAssetInterceptPartIPPortFmt)
	case !strings.HasSuffix(req.Kind, "_domain"):
		return nil
	case net.ParseIP(req.Pattern) != nil:
		return refuse(errAssetInterceptDomainIsIPFmt)
	case strings.ContainsFunc(req.Pattern, notInName):
		return refuse(errAssetInterceptInvalidDomainFmt)
	case req.Kind == "exact_domain" && req.Pattern[0] == '.':
		return refuse(errAssetInterceptDomainDotFmt)
	}
	return nil
}

func notInName(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) && !strings.ContainsRune("-_.", r)
}
