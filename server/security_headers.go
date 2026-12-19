package server

import "net/http"

// securityHeaders 는 모든 응답에 브라우저 보호 헤더를 붙인다. 응답 종류를 추측해 실행하지 않게 하고,
// 다른 사이트가 이 화면을 프레임에 넣지 못하게 하며, 진단 대상 등 바깥 사이트로 나가는 요청에 이
// 서버의 주소가 실리지 않게 한다.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}
