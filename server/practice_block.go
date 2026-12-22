package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

// Approved blocking at the practice audit proxy, and the check that it holds.
//
// The lab's audit proxy (scripts/practice-audit-proxy.mjs) stands in front
// of the practice target. An operator approves blocking a source address
// there for a set time; ARTEX keeps the approval, with where it came from,
// and writes the blocks in force to a file the proxy re-reads. The proxy then
// answers that address 403 without forwarding. Nothing is blocked unless an
// operator approves it: the SIEM screen only offers it.
//
// Whether a block holds is checked two ways: the proxy's health says which
// blocks it enforces and since when (applied), and the connection's logs say
// whether the address's requests after that were blocked (effect).

const (
	practiceBlocklistEnv = "ARTEX_PRACTICE_BLOCKLIST" // the file the proxy reads
	practiceProxyEnv     = "ARTEX_PRACTICE_PROXY_URL" // the proxy, for its health

	practiceBlockMax       = 256 // blocks in force
	practiceBlockReasonMax = 200 // characters
	practiceBlockEffectMax = 20  // blocks a list checks the logs for
)

// practiceBlockHours are the lengths a block may last.
var practiceBlockHours = []int{1, 24, 7 * 24, 30 * 24}

// How long an approval waits for the proxy to take the block up, and how
// often it asks. The proxy re-reads the file every 2 seconds.
var (
	practiceBlockApplyWait  = 5 * time.Second
	practiceBlockApplyEvery = 250 * time.Millisecond
)

// practiceBlockTrace reads the logs; tests replace it.
var practiceBlockTrace = securitysource.OpenSearchTrace

// practiceBlocklistMu keeps two writes of the file from crossing.
var practiceBlocklistMu sync.Mutex

var errPracticeBlockOff = errors.New("실습 프록시 차단이 설정되지 않았습니다(" + practiceBlocklistEnv + ")")

func (s *Server) registerPracticeBlocks(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/purple/practice-blocks", s.listPracticeBlocks)
	mux.HandleFunc("POST /api/purple/practice-blocks", s.blockPracticeAddress)
	mux.HandleFunc("DELETE /api/purple/practice-blocks/{blockID}", s.liftPracticeBlock)
}

// practiceProxyStatus is what the proxy's health says of the blocks.
type practiceProxyStatus struct {
	Reachable bool   `json:"reachable"`
	Error     string `json:"error,omitempty"`
	// Gateway is the proxy's default gateway: requests sent to its ports
	// published on this machine come from it, so blocking it shuts this
	// machine out too.
	Gateway   string `json:"gateway,omitempty"`
	ListError string `json:"list_error,omitempty"` // the proxy could not read the latest file

	applied map[int64]time.Time // block id → since when the proxy enforces it
}

var practiceProxyClient = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}

// practiceProxyHealth asks the proxy which blocks it enforces.
func practiceProxyHealth(ctx context.Context) practiceProxyStatus {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv(practiceProxyEnv)), "/")
	if base == "" {
		return practiceProxyStatus{Error: "실습 프록시 주소(" + practiceProxyEnv + ")가 설정되지 않아 적용 여부를 확인하지 못합니다"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/__artex_health", nil)
	if err != nil {
		return practiceProxyStatus{Error: "실습 프록시 주소를 확인해 주세요"}
	}
	res, err := practiceProxyClient.Do(req)
	if err != nil {
		return practiceProxyStatus{Error: "실습 프록시에 닿지 않습니다. 실습 환경이 켜져 있는지 확인해 주세요"}
	}
	defer res.Body.Close()
	var health struct {
		Gateway   string `json:"gateway"`
		Blocklist *struct {
			Blocks []struct {
				ID    int64     `json:"id"`
				Since time.Time `json:"since"`
			} `json:"blocks"`
			Error string `json:"error"`
		} `json:"blocklist"`
	}
	if res.StatusCode != http.StatusOK {
		return practiceProxyStatus{Error: fmt.Sprintf("실습 프록시가 정상이 아닙니다(HTTP %d)", res.StatusCode)}
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&health) != nil {
		return practiceProxyStatus{Error: "실습 프록시의 상태 응답을 읽지 못했습니다"}
	}
	if health.Blocklist == nil {
		return practiceProxyStatus{Reachable: true, Gateway: health.Gateway,
			Error: "실습 프록시가 차단 목록을 읽도록 설정되지 않았습니다(BLOCKLIST_FILE). 실습 환경을 다시 띄워 주세요"}
	}
	out := practiceProxyStatus{Reachable: true, Gateway: health.Gateway, applied: map[int64]time.Time{}}
	if health.Blocklist.Error != "" {
		out.ListError = "실습 프록시가 마지막 차단 목록 파일을 읽지 못해 그 전 목록으로 막고 있습니다(" + health.Blocklist.Error + ")"
	}
	for _, b := range health.Blocklist.Blocks {
		out.applied[b.ID] = b.Since
	}
	return out
}

// writePracticeBlocklist writes the blocks in force for the proxy, replacing
// the file whole so it never reads half of one.
func writePracticeBlocklist(ctx context.Context, pg *db.DB) error {
	path := strings.TrimSpace(os.Getenv(practiceBlocklistEnv))
	if path == "" {
		return errPracticeBlockOff
	}
	practiceBlocklistMu.Lock()
	defer practiceBlocklistMu.Unlock()
	blocks, err := pg.ListPracticeBlocks(ctx)
	if err != nil {
		return err
	}
	type entry struct {
		ID    int64     `json:"id"`
		IP    string    `json:"ip"`
		Until time.Time `json:"until"`
	}
	list := struct {
		UpdatedAt time.Time `json:"updated_at"`
		Blocks    []entry   `json:"blocks"`
	}{UpdatedAt: time.Now().UTC(), Blocks: []entry{}}
	for _, b := range blocks {
		list.Blocks = append(list.Blocks, entry{ID: b.ID, IP: b.IP, Until: b.Until.UTC()})
	}
	body, err := json.Marshal(list)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	// The proxy runs as another user: it must be able to read the list.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".blocklist-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(body, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// syncPracticeBlocklist rewrites the file at start, so that it matches the
// approvals kept even if it was lost or left behind.
func (s *Server) syncPracticeBlocklist(ctx context.Context) {
	if os.Getenv(practiceBlocklistEnv) == "" || s.m == nil || s.m.pg == nil {
		return
	}
	if err := writePracticeBlocklist(ctx, s.m.pg); err != nil {
		log.Printf("[practice-block] 차단 목록 파일을 쓰지 못했습니다: %v", err)
	}
}

// practiceBlockAddress reads the address to block: one IP address, not a
// range, and none that would mean this machine or no one in particular.
func practiceBlockAddress(raw string) (string, string) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || a.Zone() != "" {
		return "", "막을 주소는 IP 주소 하나여야 합니다(대역은 안 됩니다)"
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() {
		return "", "루프백·미지정·멀티캐스트 주소는 막을 수 없습니다"
	}
	return a.String(), ""
}

// practiceBlockValues checks an approval's length and reason.
func practiceBlockValues(hours int, reason string) (string, string) {
	if !slices.Contains(practiceBlockHours, hours) {
		return "", "차단 기간은 1시간·1일·7일·30일 중에서 골라 주세요"
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > practiceBlockReasonMax || !utf8.ValidString(reason) || strings.IndexFunc(reason, unicode.IsControl) >= 0 {
		return "", fmt.Sprintf("이유는 줄바꿈 없이 %d자 이내로 적어 주세요", practiceBlockReasonMax)
	}
	return reason, ""
}

// practiceBlockEffect is what the logs show of an address's requests since
// the proxy began enforcing its block.
type practiceBlockEffect struct {
	Total   int        `json:"total"`
	Blocked int        `json:"blocked"`
	Passed  int        `json:"passed"` // not marked blocked: the block did not hold for them
	Last    *time.Time `json:"last,omitempty"`
}

type practiceBlockView struct {
	*db.PracticeBlock
	Applied     bool                 `json:"applied"` // the proxy enforces it now
	Effect      *practiceBlockEffect `json:"effect,omitempty"`
	EffectError string               `json:"effect_error,omitempty"`
}

// practiceBlockViews joins the blocks with what the proxy says, and keeps
// when the proxy first enforced each.
func practiceBlockViews(ctx context.Context, pg *db.DB, blocks []*db.PracticeBlock, proxy practiceProxyStatus) []*practiceBlockView {
	views := make([]*practiceBlockView, 0, len(blocks))
	for _, b := range blocks {
		v := &practiceBlockView{PracticeBlock: b}
		if since, ok := proxy.applied[b.ID]; ok {
			v.Applied = true
			if b.AppliedAt == nil {
				since = since.UTC()
				if err := pg.MarkPracticeBlockApplied(ctx, b.ID, since); err == nil {
					b.AppliedAt = &since
				}
			}
		}
		views = append(views, v)
	}
	return views
}

// practiceBlockEffectOf reads the address's requests since the block began,
// in the narrowest range of the trace's that covers them (at most 30 days).
func practiceBlockEffectOf(ctx context.Context, config securitysource.Config, auth securitysource.Credentials, ip string, since, now time.Time) (*practiceBlockEffect, error) {
	// The trace reads whole seconds up to now: a block taken up within this
	// second has nothing it could count yet, and the trace would refuse it.
	if !since.Before(now.UTC().Truncate(time.Second)) {
		return &practiceBlockEffect{}, nil
	}
	ranges := []struct {
		name string
		span time.Duration
	}{{"1h", time.Hour}, {"24h", 24 * time.Hour}, {"7d", 7 * 24 * time.Hour}, {"30d", 30 * 24 * time.Hour}}
	pick := ranges[len(ranges)-1]
	for _, r := range ranges {
		if now.Sub(since) < r.span {
			pick = r
			break
		}
	}
	from := since
	if now.Sub(from) >= pick.span {
		from = now.Add(-pick.span).Add(time.Second)
	}
	trace, err := practiceBlockTrace(ctx, config, auth, securitysource.TraceRequest{Range: pick.name, Now: now, From: from,
		Events: 1, TraceFilter: securitysource.TraceFilter{SourceIP: ip}})
	if err != nil {
		return nil, err
	}
	out := &practiceBlockEffect{Total: trace.Total, Last: trace.Last}
	for _, a := range trace.Actions {
		if securitysource.BlockAction(a.Key) {
			out.Blocked += a.Count
		}
	}
	out.Passed = max(0, out.Total-out.Blocked)
	return out, nil
}

// practiceBlockSource reads the connection whose logs check the blocks.
func (s *Server) practiceBlockSource(ctx context.Context, pg *db.DB, raw string) (securitysource.Config, securitysource.Credentials, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return securitysource.Config{}, securitysource.Credentials{}, errors.New("연결 ID를 확인해 주세요")
	}
	source, err := pg.GetSecuritySource(ctx, id)
	if err != nil {
		return securitysource.Config{}, securitysource.Credentials{}, errors.New("로그 연결을 찾지 못했습니다")
	}
	if !securitysource.IsOpenSearch(source.Config) || !source.Enabled || !source.CredentialSet {
		return securitysource.Config{}, securitysource.Credentials{}, errors.New("사용 중이고 인증 정보가 저장된 OpenSearch 연결의 로그로만 확인합니다")
	}
	auth, err := s.securitySourceCredentials(source)
	return source.Config, auth, err
}

// listPracticeBlocks lists the blocks in force, whether the proxy enforces
// each, and, given a connection, what its logs show since.
//
//	GET /api/purple/practice-blocks?source=1
func (s *Server) listPracticeBlocks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if os.Getenv(practiceBlocklistEnv) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "blocks": []any{}})
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	blocks, err := pg.ListPracticeBlocks(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "실습 프록시 차단 목록을 읽지 못했습니다")
		return
	}
	proxy := practiceProxyHealth(ctx)
	views := practiceBlockViews(ctx, pg, blocks, proxy)
	effectError := ""
	if raw := r.URL.Query().Get("source"); raw != "" && len(views) > 0 {
		config, auth, err := s.practiceBlockSource(ctx, pg, raw)
		if err != nil {
			effectError = err.Error()
		}
		now := time.Now()
		checked := 0
		for _, v := range views {
			switch {
			case v.AppliedAt == nil:
				continue
			case effectError != "":
				v.EffectError = effectError
				continue
			case checked >= practiceBlockEffectMax:
				v.EffectError = fmt.Sprintf("한 번에 %d곳까지만 로그로 확인합니다", practiceBlockEffectMax)
				continue
			}
			checked++
			effect, err := practiceBlockEffectOf(ctx, config, auth, v.IP, *v.AppliedAt, now)
			if err != nil {
				v.EffectError = "로그로 확인하지 못했습니다: " + err.Error()
				continue
			}
			v.Effect = effect
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "proxy": proxy, "blocks": views,
		"max": practiceBlockMax, "hours": practiceBlockHours})
}

// blockPracticeAddress approves blocking an address for a while, and waits a
// moment for the proxy to take it up.
//
//	POST /api/purple/practice-blocks {"ip": "10.0.0.7", "hours": 24, "reason": "...", "source_id": 1}
func (s *Server) blockPracticeAddress(w http.ResponseWriter, r *http.Request) {
	if os.Getenv(practiceBlocklistEnv) == "" {
		writeErr(w, http.StatusConflict, errPracticeBlockOff.Error())
		return
	}
	var req struct {
		IP       string `json:"ip"`
		Hours    int    `json:"hours"`
		Reason   string `json:"reason"`
		SourceID *int64 `json:"source_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "요청 형식을 확인해 주세요")
		return
	}
	ip, msg := practiceBlockAddress(req.IP)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	reason, msg := practiceBlockValues(req.Hours, req.Reason)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ctx := r.Context()
	blocks, err := pg.ListPracticeBlocks(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "실습 프록시 차단 목록을 읽지 못했습니다")
		return
	}
	if len(blocks) >= practiceBlockMax && !slices.ContainsFunc(blocks, func(b *db.PracticeBlock) bool { return b.IP == ip }) {
		writeErr(w, http.StatusConflict, fmt.Sprintf("차단은 %d곳까지입니다. 끝난 것을 해제한 뒤 다시 해 주세요", practiceBlockMax))
		return
	}
	addr, via := accessOrigin(r)
	from := strings.TrimSpace(via + " " + addr)
	until := time.Now().Add(time.Duration(req.Hours) * time.Hour).UTC().Truncate(time.Second)
	b, err := pg.BlockPracticeAddress(ctx, ip, req.SourceID, reason, from, until)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "차단 승인을 저장하지 못했습니다")
		return
	}
	s.recordAccess(r, "practice.block", fmt.Sprintf("%s %s까지 %s", ip, until.Format(time.RFC3339), reason), http.StatusCreated)
	if err := writePracticeBlocklist(ctx, pg); err != nil {
		log.Printf("[practice-block] 차단 목록 파일을 쓰지 못했습니다: %v", err)
		writeErr(w, http.StatusInternalServerError, "승인은 저장했지만 차단 목록 파일을 쓰지 못해 아직 막지 못했습니다: "+err.Error())
		return
	}
	// The proxy re-reads the file every few seconds: wait for it, so the
	// answer can say the block holds.
	proxy := practiceProxyHealth(ctx)
	for deadline := time.Now().Add(practiceBlockApplyWait); proxy.Reachable && time.Now().Before(deadline); {
		if _, ok := proxy.applied[b.ID]; ok {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(practiceBlockApplyEvery):
		}
		proxy = practiceProxyHealth(ctx)
	}
	views := practiceBlockViews(ctx, pg, []*db.PracticeBlock{b}, proxy)
	writeJSON(w, http.StatusCreated, map[string]any{"block": views[0], "proxy": proxy})
}

// liftPracticeBlock ends a block now.
//
//	DELETE /api/purple/practice-blocks/{blockID}
func (s *Server) liftPracticeBlock(w http.ResponseWriter, r *http.Request) {
	if os.Getenv(practiceBlocklistEnv) == "" {
		writeErr(w, http.StatusConflict, errPracticeBlockOff.Error())
		return
	}
	id, ok := pathInt(r, "blockID")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "차단 ID를 확인해 주세요")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	b, err := pg.LiftPracticeBlock(r.Context(), id)
	if errors.Is(err, db.ErrPracticeBlockNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "차단을 해제하지 못했습니다")
		return
	}
	s.recordAccess(r, "practice.unblock", b.IP, http.StatusOK)
	if err := writePracticeBlocklist(r.Context(), pg); err != nil {
		log.Printf("[practice-block] 차단 목록 파일을 쓰지 못했습니다: %v", err)
		writeErr(w, http.StatusInternalServerError, "해제는 저장했지만 차단 목록 파일을 쓰지 못해 아직 막고 있습니다: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"block": b})
}
