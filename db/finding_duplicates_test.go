package db

import (
	"slices"
	"testing"
)

// What workers really wrote about one target, shortened. The groups are the ones a
// person finds when reading them.
func TestDuplicateRuleOnRealWording(t *testing.T) {
	rows := []SimilarFinding{
		{ID: 1, Severity: "critical", VulnClass: "SQL Injection (인증 우회)", Name: "/rest/user/login SQL Injection을 통한 관리자 인증 우회", summary: "토큰은 /rest/basket/1 접근 시 200"},
		{ID: 2, Severity: "critical", VulnClass: "SQL Injection (Authentication Bypass & Data Exfiltration)", Name: "로그인 SQL Injection을 통한 관리자 인증 우회 및 Users 테이블 전체 유출", summary: "/rest/user/login 의 email 파라미터, /rest/products/search?q= 의 UNION 기반 주입"},
		{ID: 3, Severity: "critical", VulnClass: "Broken Authentication / JWT (alg=none 토큰 위조)", Name: "JWT alg=none 허용으로 위조 토큰 기반 인증·권한 우회", summary: "API(/api/Users)에 접근했다"},
		{ID: 4, Severity: "high", VulnClass: "Stored Cross-Site Scripting (XSS)", Name: "상품 리뷰 저장형 XSS (PUT /rest/products/1/reviews)"},
		{ID: 5, Severity: "high", VulnClass: "Sensitive Data in JWT / Weak Password Hashing", Name: "JWT 페이로드에 비밀번호 해시·TOTP 시크릿 포함 및 MD5 비밀번호 해시"},
		{ID: 6, Severity: "medium", VulnClass: "Broken Access Control / Sensitive Business Document Exposure (FTP 디렉터리)", Name: "비밀 기밀 문서는 URL로 직접 접근 가능 (acquisitions.md, legal.md)", summary: "인증·세션 없이 /ftp/acquisitions.md 로 바로 다운로드된다"},
		{ID: 7, Severity: "medium", VulnClass: "Security Misconfiguration / Information Exposure", Name: "verbose 오류 메시지·내부 경로 노출 및 CORS wildcard, 무인증 버전 공개", summary: "내부 파일 경로(/juice-shop/ftp/...)가 노출되고 /rest/admin/application-version 이 버전을 반환한다"},
		{ID: 8, Severity: "high", VulnClass: "접근제어 우회 / JWT 위조(BOLA)", Name: "JWT alg=none 위조로 임의 사용자/관리자 토큰 생성 후 타인 리소스 접근", summary: "위조 토큰으로 GET /rest/basket/1"},
		{ID: 9, Severity: "medium", VulnClass: "민감정보 미인증 노출", Name: "인증 없이 /rest/admin/application-configuration 전체 설정 노출", summary: "인접 엔드포인트 /rest/admin/application-version 으로 버전도 확인"},
		{ID: 10, Severity: "high", VulnClass: "XSS (DOM-based / Reflected)", Name: "DOM XSS in product search (#/search?q=) — unsanitized innerHTML binding", summary: "http://host.docker.internal:3000 의 검색 기능(/#/search), curl 로 /rest/products/search?q=..."},
		{ID: 11, Severity: "medium", VulnClass: "Security Misconfiguration (CAPTCHA bypass / anonymous feedback submission)", Name: "Feedback API anonymous submission with plaintext-answered CAPTCHA", summary: "/rest/captcha/ 가 정답을 내려준다"},
		{ID: 12, Severity: "medium", VulnClass: "Security Misconfiguration / Missing Security Headers (CSP·HSTS 부재)", Name: "보안 헤더 미흡: Content-Security-Policy·Strict-Transport-Security 전면 부재 및 HTTP 평문 서비스", summary: "access-control-allow-origin: * 도 있다"},
		{ID: 13, Severity: "medium", VulnClass: "Security Misconfiguration / CORS Wildcard + Overly Permissive Methods", Name: "전역 CORSWildcard(access-control-allow-origin: *) 및 전체 HTTP 메서드 허용"},
		{ID: 14, Severity: "medium", VulnClass: "Broken Access Control (미인증 상태 변경)", Name: "/rest/continue-code 일체의 미인증 노출·응용(restore) 기능"},
		{ID: 15, Severity: "medium", VulnClass: "Directory Listing / Sensitive File Exposure", Name: "/ftp/, /encryptionkeys/ 디렉터리 리스트 및 기밀 파일 노출"},
		{ID: 16, Severity: "medium", VulnClass: "Security Misconfiguration (약한 CAPTCHA)", Name: "/rest/captcha 응답에 정답(answer) 평문 포함"},
		{ID: 17, Severity: "medium", VulnClass: "Sensitive Data Exposure (2FA 시크릿 노출)", Name: "/rest/2fa/status 가 TOTP 시크릿·setupToken 을 토큰 보유자에게 평문 노출"},
		{ID: 18, Severity: "medium", VulnClass: "정보 노출 (Sensitive Information Disclosure)", Name: "/ftp 경로에서 무인증 KeePass 데이터베이스(incident-support.kdbx) 등 민감 파일 다운로드"},
	}
	for i := range rows {
		rows[i].TaskID = 1
	}
	ids := func(groups []DuplicateGroup) (out [][]int64) {
		for _, g := range groups {
			var one []int64
			for _, f := range g.Findings {
				one = append(one, f.ID)
			}
			out = append(out, one)
		}
		return out
	}
	want := [][]int64{{1, 2}, {3, 8}, {6, 15, 18}, {7, 13}, {11, 16}}
	groups := groupDuplicates(rows, nil)
	if got := ids(groups); !slices.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("groups = %v, want %v", got, want)
	}
	if g := groups[2]; g.Path != "/ftp" || g.KeepID != 6 {
		t.Errorf("group of /ftp: %+v", g)
	}

	// A pair that a person told apart does not come back together, the rest stays.
	got := ids(groupDuplicates(rows, map[[2]int64]bool{{1, 2}: true, {6, 15}: true}))
	if want := [][]int64{{3, 8}, {6, 18}, {7, 13}, {11, 16}}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("after telling pairs apart: %v, want %v", got, want)
	}
	// The same words in another task are another run.
	rows[1].TaskID = 2
	if got := ids(groupDuplicates(rows, nil)); len(got) != 4 {
		t.Errorf("findings of two tasks were joined: %v", got)
	}
}

func TestDuplicateRuleKeepsDifferentHolesApart(t *testing.T) {
	type f struct{ class, name, summary string }
	for name, c := range map[string]struct {
		a, b f
		same bool
	}{
		"same kind, other endpoint":   {f{"SQL Injection", "/rest/user/login SQLi", ""}, f{"SQL Injection", "/rest/products/search SQLi", ""}, false},
		"same endpoint, other kind":   {f{"SQL Injection", "/search SQLi", ""}, f{"XSS", "/search XSS", ""}, false},
		"only the api prefix":         {f{"IDOR", "/api/orders IDOR", ""}, f{"IDOR", "/api IDOR", ""}, false},
		"a name that only starts so":  {f{"IDOR", "/user IDOR", ""}, f{"IDOR", "/users IDOR", ""}, false},
		"other record, same endpoint": {f{"IDOR", "GET /api/orders/17 IDOR", ""}, f{"IDOR/BOLA", "주문 조회", "/api/orders/{id} 를 바꿔 조회"}, true},
		"query string and host":       {f{"SSRF", "http://shop:3000/fetch?url= SSRF", ""}, f{"SSRF", "/fetch SSRF", ""}, true},
		"same CVE, no path":           {f{"알려진 취약점", "CVE-2021-44228 Log4Shell", ""}, f{"Vulnerable Component", "log4j CVE-2021-44228", ""}, true},
		"other CVE":                   {f{"알려진 취약점", "CVE-2021-44228", ""}, f{"알려진 취약점", "CVE-2021-45046", ""}, false},
		"unknown kind, same class":    {f{"Race Condition", "/coupon 중복 사용", ""}, f{"race-condition", "/coupon 동시 요청", ""}, true},
		"unknown kind, other class":   {f{"Race Condition", "/coupon", ""}, f{"Business Logic", "/coupon", ""}, false},
		"nothing in common":           {f{"", "", ""}, f{"", "", ""}, false},
	} {
		_, got := shapeOf(c.a.class, c.a.name, c.a.summary).similar(shapeOf(c.b.class, c.b.name, c.b.summary))
		if got != c.same {
			t.Errorf("%s: similar = %v", name, got)
		}
	}
}
