package server

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// 로그인은 스크립트가 읽을 수 없는 쿠키에 담는다. 화면 코드는 token 을 갖지 않으므로, 진단 대상이 보낸 글이
// 화면에 스크립트로 끼어들어도 로그인을 가져가지 못한다.
//
// 쿠키는 포트를 가리지 않는다. 실습 대상(localhost:3000)처럼 같은 호스트의 다른 포트에서 열린 페이지가 이 앱에
// 보내는 요청에도 실린다. 그래서 브라우저가 보낸 요청은 이 앱의 화면이 보낸 것만 받는다(fromOwnPage). 같은 까닭으로
// 그 대상의 서버에도 실려 가므로, 경로를 /api 로 좁히고 감사 프록시가 지운다(scripts/practice-audit-proxy.mjs).
//
// 한 컴퓨터에 앱을 둘 띄워도 서로의 로그인을 덮지 않게, 이름에 접속한 포트를 넣는다.
func sessionCookie(r *http.Request) string {
	if _, port, err := net.SplitHostPort(r.Host); err == nil && port != "" {
		return "artex_session_" + port
	}
	return "artex_session"
}

// webOriginEnv 는 화면을 이 서버가 아닌 다른 주소에서 띄울 때 그 주소다(dev.sh 의 http://localhost:5173).
// 비어 있으면 다른 주소의 화면은 받지 않는다.
const webOriginEnv = "ARTEX_WEB_ORIGIN"

const authErrOtherSite = "다른 사이트에서 보낸 요청이라 받지 않았습니다"

func setSession(w http.ResponseWriter, r *http.Request, token string) {
	writeSession(w, r, token, int(jwtTTL.Seconds()))
}

func clearSession(w http.ResponseWriter, r *http.Request) { writeSession(w, r, "", -1) }

func writeSession(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie(r), Value: token, Path: "/api", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		// TLS 는 앞단의 포워더가 풀기 때문에 연결만 보고는 알 수 없다. 브라우저는 POST 에 늘 자기 주소를 싣는다.
		Secure: strings.HasPrefix(r.Header.Get("Origin"), "https://"),
	})
}

// fromOwnPage 는 요청을 이 앱의 화면이나 주소창, 또는 브라우저가 아닌 명령줄 도구가 보냈는지 본다.
func fromOwnPage(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin != "" && origin == os.Getenv(webOriginEnv) {
		return true
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
		// 암호화하지 않은 원격 주소에서는 브라우저가 이 헤더를 싣지 않는다.
		if origin == "" {
			return true
		}
		u, err := url.Parse(origin)
		return err == nil && u.Host == r.Host
	}
	return false
}

// apiGuard 는 /api 로 들어온 모든 요청이 지나는 문이다.
func (s *Server) apiGuard(next http.Handler) http.Handler {
	next = s.requireAuth(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// 답에는 진단 대상이 보낸 내용이 들어 있을 수 있다. 주소창에 바로 열어도 이 앱의 권한으로 실행되지 않게 한다.
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
		if origin := os.Getenv(webOriginEnv); origin != "" {
			h.Add("Vary", "Origin")
			if r.Header.Get("Origin") == origin {
				h.Set("Access-Control-Allow-Origin", origin)
				h.Set("Access-Control-Allow-Credentials", "true")
				h.Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
				h.Set("Access-Control-Allow-Headers", "Content-Type")
				if r.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}
		if !fromOwnPage(r) {
			writeErr(w, http.StatusForbidden, authErrOtherSite)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// POST /api/auth/logout — 이 브라우저의 로그인 쿠키를 지운다. 스크립트가 지울 수 없는 쿠키라서 서버가 한다.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	clearSession(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}
