package server

import (
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

// 서버의 명령줄 도구.
//
// 화면을 열 수 없을 때(화면 없는 서버에 첫 접속 주소를 넣거나, 비밀번호를 잊었을 때) 서버의 셸에서 일을
// 처리할 수 있게 한다. `artex remote-access ...`, `artex auth reset-password` 가 같은 기기에서 도는
// 서버에 요청을 보낸다(cmd/artex/cli.go). 호스트에서 돌린 취약점 점검 결과를 넣는 `artex cve add`,
// 설치할 때 함께 띄운 OpenSearch 를 로그 연결로 등록하는 `artex logs connect` 도 같다.
//
// 명령줄 도구는 로그인하지 않는다. 대신 서명 키 파일로 1분짜리 token 을 만들어 보낸다. 서명 키를 읽을 수
// 있는 사람은 어차피 무엇이든 서명할 수 있으므로 새로 열리는 권한은 없다. 그래도 범위를 좁혀, 이 token 은
// 같은 기기의 루프백에서 기본 리스너로 온 요청에만, 허용 목록과 비밀번호 재설정, CVE 점검 결과를 넣는
// 것(cve_checks.go), 로그 연결의 이름을 보고 새로 만드는 것(고치거나 지우지는 못한다)에만 통하게 한다. 원격 접속 리스너로 들어온 요청에는 통하지 않는다.
const (
	cliTokenSubject = "ARTEX-CLI"
	cliTokenTTL     = time.Minute
)

// SignCLIToken 은 keyDir 의 서명 키로 명령줄용 token 을 만든다. 키 파일이 없으면 만들지 않고 실패한다.
func SignCLIToken(keyDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(keyDir, jwtKeyFilename))
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(data))
	if len(key) < 32 {
		return "", errors.New("서명 키 파일이 올바르지 않습니다")
	}
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, tokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   cliTokenSubject,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(cliTokenTTL)),
		},
	}).SignedString([]byte(key))
}

// logSourceAdd 는 로그 연결의 목록을 보거나 새로 만드는 요청인지 본다. 목록에는 비밀번호가 들어 있지 않다.
func logSourceAdd(r *http.Request) bool {
	return r.URL.Path == "/api/purple/sources" && (r.Method == http.MethodGet || r.Method == http.MethodPost)
}

// cliRequest 는 요청이 이 서버의 명령줄 도구가 보낸 것인지 본다.
func (s *Server) cliRequest(r *http.Request, tok string) bool {
	if _, remote := remoteClient(r); remote {
		return false
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !ap.Addr().Unmap().IsLoopback() {
		return false
	}
	claims, ok := parseJWT(tok, s.jwtKey)
	if !ok || claims.Subject != cliTokenSubject || claims.IssuedAt == nil || claims.ExpiresAt == nil {
		return false
	}
	// 기한을 길게 잡아 서명한 token 은 받지 않는다.
	return claims.ExpiresAt.Sub(claims.IssuedAt.Time) <= cliTokenTTL
}

// POST /api/auth/cli-reset — 서버의 명령줄에서 비밀번호를 다시 정한다. 현재 비밀번호를 묻지 않는다.
// 바꾸고 나면 그 전에 발급된 token 은 모두 못 쓰게 되고, 로그인 실패로 걸린 잠금도 풀린다.
func (s *Server) authCLIReset(w http.ResponseWriter, r *http.Request) {
	if !s.cliRequest(r, extractToken(r)) {
		writeErr(w, 401, authErrUnauthorized)
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, authErrPasswordEmpty)
		return
	}
	if msg := passwordPolicyError(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, authErrPasswordHash)
		return
	}
	if err := pg.SetSetting(authPassKey, string(hash)); err != nil {
		writeErr(w, 500, authErrSaveFailedPrefix+err.Error())
		return
	}
	s.loginLimit.reset()
	log.Printf("[auth] 서버의 명령줄에서 비밀번호를 다시 정했습니다")
	s.recordAccessFrom("", accessViaCLI, "auth.password.reset", "", 200)
	out := map[string]any{"ok": true, "sessions_revoked": true}
	if err := s.revokeTokens(); err != nil {
		log.Printf("[auth] 비밀번호는 바꿨지만 예전 token 을 끊지 못했습니다: %v", err)
		out["sessions_revoked"] = false
	}
	writeJSON(w, 200, out)
}
