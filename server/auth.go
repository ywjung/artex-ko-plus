package server

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// 인증 엔드포인트가 HTTP 응답으로 돌려주는 사용자 노출 문구다. 한국어 UI 에서 로그인·
// 비밀번호 설정이 실패하면 이 문구가 그대로 토스트로 뜨므로 한국어로 둔다. 자격 증명
// 오류 문구는 로그인 화면(web messages auth.login.errorCredential)과 표기를 맞췄다.
// token 은 기술 용어라 원문 그대로 둔다(로그·주석은 BRIEF 방침상 최하위라 손대지 않음).
const (
	authErrUnauthorized         = "인증이 필요합니다"
	authErrTokenInvalid         = "token 이 유효하지 않거나 만료되었습니다"
	authErrPasswordAlreadySet   = "비밀번호가 이미 설정되어 있습니다"
	authErrPasswordEmpty        = "비밀번호를 입력해 주세요"
	authErrNewPasswordEmpty     = "새 비밀번호를 입력해 주세요"
	authErrPasswordHash         = "비밀번호 암호화에 실패했습니다"
	authErrSaveFailedPrefix     = "저장에 실패했습니다: "
	authErrTokenGen             = "token 생성에 실패했습니다"
	authErrBadRequest           = "요청 형식이 올바르지 않습니다"
	authErrStoreUnread          = "저장된 비밀번호를 읽지 못했습니다. 데이터베이스가 켜져 있는지 확인한 뒤 다시 시도해 주세요"
	authErrPasswordNotInit      = "비밀번호가 초기화되지 않았습니다. 먼저 비밀번호를 설정해 주세요"
	authErrCurrentPasswordWrong = "현재 비밀번호가 올바르지 않습니다"
	authErrBadCredential        = "사용자 이름 또는 비밀번호가 올바르지 않습니다"
	authErrTooManyAttemptsFmt   = "로그인 실패가 이어져 잠시 막았습니다. %s 뒤에 다시 시도해 주세요"
	authErrPasswordTooShortFmt  = "비밀번호는 %d자 이상이어야 합니다"
	authErrPasswordTooLongFmt   = "비밀번호가 너무 깁니다. %d바이트 이하로 입력해 주세요"
)

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT 키를 %s 에서 %s 로 이전(탐색 가능한 워크스페이스 밖으로 이동)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 새 JWT 키를 %s 에 기록", path)
	return buf, nil
}

// signJWT issues a 7-day HS256 token for user ARTEX.
func signJWT(key []byte) (string, error) { return signJWTVersion(key, 0) }

// tokenClaims 의 Ver 은 token 을 발급할 때의 세대 번호다(auth_sessions.go). 세대를 올리면 그 전에
// 발급된 token 은 서명과 기한이 멀쩡해도 통하지 않는다.
type tokenClaims struct {
	jwt.RegisteredClaims
	Ver int64 `json:"ver,omitempty"`
}

func signJWTVersion(key []byte, ver int64) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, tokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "ARTEX",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
		Ver: ver,
	}).SignedString(key)
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
// It does not look at the token generation; use Server.validToken for requests.
func verifyJWT(tokenStr string, key []byte) bool {
	_, ok := parseJWT(tokenStr, key)
	return ok
}

func parseJWT(tokenStr string, key []byte) (*tokenClaims, bool) {
	claims := &tokenClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || !t.Valid {
		return nil, false
	}
	return claims, true
}

// extractToken reads the JWT from the Authorization: Bearer header (command-line tools)
// or from the session cookie (the screens, see session_cookie.go).
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie(sessionCookie(r)); err == nil {
		return c.Value
	}
	return ""
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, authErrUnauthorized)
			return
		}
		if !s.validToken(tok) {
			// 서버의 명령줄 도구는 허용 목록을 다루고, CVE 점검 결과와 로그 연결을 새로 넣는 것만 한다(auth_cli.go).
			if (strings.HasPrefix(p, "/api/remote-access") || cveCheckAdd(r) || logSourceAdd(r)) && s.cliRequest(r, tok) {
				h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), cliRequestKey{}, true)))
				return
			}
			writeErr(w, 401, authErrTokenInvalid)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 500, authErrStoreUnread)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 500, authErrStoreUnread)
		return
	}
	if existing != "" {
		writeErr(w, 403, authErrPasswordAlreadySet)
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
	if set, err := pg.InitSetting(authPassKey, string(hash)); err != nil {
		writeErr(w, 500, authErrSaveFailedPrefix+err.Error())
		return
	} else if !set {
		writeErr(w, 403, authErrPasswordAlreadySet)
		return
	}
	log.Printf("[auth] 관리자 비밀번호를 처음 설정했습니다 (%s)", loginClientKey(r))
	s.recordAccess(r, "auth.password.init", "", 200)
	tok, err := s.issueToken()
	if err != nil {
		writeErr(w, 500, authErrTokenGen)
		return
	}
	setSession(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
//
// 바꾸고 나면 그 전에 발급된 token 은 모두 못 쓰게 된다. 바꾼 사람이 로그아웃되지 않도록 새 token 을
// 응답에 담아 준다.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.validToken(extractToken(r)) {
		writeErr(w, 401, authErrUnauthorized)
		return
	}
	// 현재 비밀번호를 틀리는 것도 로그인 실패와 같이 센다. 훔친 token 으로 비밀번호를 대입하지 못하게 한다.
	client := loginClientKey(r)
	if wait := s.loginLimit.retryAfter(client); wait > 0 {
		writeLoginLocked(w, wait)
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, authErrBadRequest)
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, authErrNewPasswordEmpty)
		return
	}
	if msg := passwordPolicyError(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 500, authErrStoreUnread)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, authErrPasswordNotInit)
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		if wait := s.loginLimit.fail(client); wait > 0 {
			log.Printf("[auth] 현재 비밀번호 확인 실패가 이어져 %s 의 시도를 %s 동안 막습니다", client, loginWaitText(wait))
			s.alertAccess(accessAlertLocked, client, loginWaitText(wait))
			s.recordAccess(r, "auth.login.locked", loginWaitText(wait), 429)
			writeLoginLocked(w, wait)
			return
		}
		log.Printf("[auth] 비밀번호 변경 실패: 현재 비밀번호가 틀렸습니다 (%s)", client)
		s.recordAccess(r, "auth.password.fail", "", 401)
		writeErr(w, 401, authErrCurrentPasswordWrong)
		return
	}
	s.loginLimit.succeed(client)
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, authErrPasswordHash)
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeErr(w, 500, authErrSaveFailedPrefix+err.Error())
		return
	}
	log.Printf("[auth] 비밀번호를 바꿨습니다 (%s)", client)
	s.recordAccess(r, "auth.password.change", "", 200)
	out := map[string]any{"ok": true}
	// 비밀번호는 이미 바뀌었다. 예전 token 을 끊지 못했으면 그 사실을 알려 다시 시도하게 한다.
	if err := s.revokeTokens(); err != nil {
		log.Printf("[auth] 비밀번호는 바꿨지만 예전 token 을 끊지 못했습니다: %v", err)
		out["sessions_revoked"] = false
	} else {
		out["sessions_revoked"] = true
		if tok, err := s.issueToken(); err == nil {
			setSession(w, r, tok)
			out["token"] = tok
		}
	}
	writeJSON(w, 200, out)
}

// POST /api/auth/logout-all — 지금까지 발급된 token 을 모두 못 쓰게 한다. 호출한 쪽도 로그아웃된다.
func (s *Server) authLogoutAll(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	if !s.validToken(extractToken(r)) {
		writeErr(w, 401, authErrUnauthorized)
		return
	}
	if err := s.revokeTokens(); err != nil {
		writeErr(w, 500, authErrSaveFailedPrefix+err.Error())
		return
	}
	log.Printf("[auth] 모든 기기에서 로그아웃했습니다 (%s)", loginClientKey(r))
	s.recordAccess(r, "auth.logout_all", "", 200)
	clearSession(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/login — validates username/password and leaves the JWT in the session cookie.
// The token is also in the answer, for command-line tools; the screens do not read it.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, authErrBadRequest)
		return
	}
	// 같은 주소에서 실패가 이어지면 잠시 막는다(login_limit.go). 막힌 동안에는 비밀번호를 보지 않는다.
	client := loginClientKey(r)
	if wait := s.loginLimit.retryAfter(client); wait > 0 {
		writeLoginLocked(w, wait)
		return
	}
	if req.Username != "ARTEX" {
		s.loginRejected(w, r, client)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 500, authErrStoreUnread)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, authErrPasswordNotInit)
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		s.loginRejected(w, r, client)
		return
	}
	s.loginLimit.succeed(client)
	tok, err := s.issueToken()
	if err != nil {
		writeErr(w, 500, authErrTokenGen)
		return
	}
	log.Printf("[auth] 로그인 성공 (%s)", client)
	s.recordAccess(r, "auth.login.ok", "", 200)
	setSession(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}
