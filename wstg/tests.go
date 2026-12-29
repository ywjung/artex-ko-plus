package wstg

import "strings"

// Test is one thing to try on a web application: a test of the guide, or a few that the
// same requests answer.
type Test struct {
	Code string // the guide's number without its WSTG- prefix, as BUSL-05
	Name string
	How  string // what to try, for the agent that is given it
	also string // the numbers of the guide's other tests it stands for
}

// Tests are the tests of version 4.2, in its order. Left out are those that requests to
// the target cannot answer or should not try: search engines (INFO-01), Flash (CONF-08,
// CLNT-08), file permissions on the host (CONF-09), names and storage that belong to
// other companies (CONF-10, CONF-11), and memory corruption (INPV-13). INPV-14 is a
// combination of others.
var Tests = []Test{
	{"INFO-02", "서버와 프레임워크", "응답 헤더, 쿠키 이름, 오류 화면, 스크립트 이름에서 제품과 버전을 읽고, 그 버전에 알려진 취약점이 있는지 본다", "INFO-08 INFO-09 INFO-10"},
	{"INFO-03", "메타 파일", "robots.txt, sitemap.xml, .well-known 아래 파일이 숨기려던 경로를 알려 주는지 본다", ""},
	{"INFO-05", "화면 코드에 남은 정보", "HTML 주석, JavaScript 파일과 소스맵에 키, 계정, 내부 주소가 적혀 있는지 찾는다", ""},
	{"INFO-06", "진입점과 경로", "화면과 스크립트, API 문서에서 경로와 매개변수를 모아 목록을 만든다. 여기서 찾은 경로는 사실로 남겨 다른 의도가 쓰게 한다", "INFO-04 INFO-07"},
	{"CONF-02", "플랫폼 설정", "기본 설치 파일, 상태·디버그 화면, 로그와 설정 파일이 밖에서 열리는지, 보안 헤더가 빠졌는지 본다", "CONF-01"},
	{"CONF-03", "파일 확장자 처리", "막아 둔 확장자의 파일을 인코딩하거나 다른 확장자를 덧붙여 받을 수 있는지 본다", ""},
	{"CONF-04", "백업과 안 쓰는 파일", "백업 파일, 압축 파일, 버전 관리 폴더, 디렉터리 목록이 열리는지 본다", ""},
	{"CONF-05", "관리 화면", "관리자 화면과 관리용 API 가 로그인 없이, 또는 일반 계정으로 열리는지 본다", ""},
	{"CONF-06", "HTTP 메서드", "같은 경로에 PUT, PATCH, DELETE 를 로그인 없이와 일반 계정으로 보내 권한 확인이 메서드마다 같은지 본다", "INPV-03"},
	{"CONF-07", "전송 구간 암호화", "로그인 정보가 암호화되지 않은 채 오가는지, HTTPS 강제(HSTS)와 TLS 설정이 안전한지 본다", "CRYP-01 CRYP-03 ATHN-01"},
	{"IDNT-01", "역할", "역할마다 할 수 있는 일을 나눠 적고, 계정을 만들거나 역할을 바꾸는 일을 누가 할 수 있는지 본다", "IDNT-03"},
	{"IDNT-02", "가입 절차", "빈 값, 이미 있는 이름, 화면이 보내지 않는 필드(역할 등)를 넣은 가입 요청을 서버가 받는지 본다", "IDNT-05"},
	{"IDNT-04", "계정 알아내기", "있는 계정과 없는 계정에 대한 로그인·가입·재설정의 응답이 다른지 본다", ""},
	{"ATHN-02", "기본 계정", "제품의 기본 계정과 흔한 비밀번호, 앞에서 찾은 계정으로 로그인되는지 본다", ""},
	{"ATHN-03", "로그인 시도 제한", "틀린 비밀번호를 스무 번쯤 이어서 보내 막히거나 느려지는지, CAPTCHA 를 건너뛸 수 있는지 본다", ""},
	{"ATHN-04", "인증 우회", "로그인이 필요한 주소를 바로 요청하고, 로그인 요청의 값을 바꿔 인증을 건너뛸 수 있는지 본다", ""},
	{"ATHN-05", "로그인 유지와 캐시", "브라우저에 비밀번호나 오래가는 토큰을 저장하는지, 로그인한 화면이 캐시에 남는지 본다", "ATHN-06"},
	{"ATHN-07", "비밀번호 규칙", "짧거나 흔한 비밀번호로 가입하거나 바꿀 수 있는지 본다", ""},
	{"ATHN-08", "보안 질문", "보안 질문의 답을 추측하거나 공개된 정보로 알 수 있는지, 시도 횟수 제한이 있는지 본다", ""},
	{"ATHN-09", "비밀번호 변경과 재설정", "지금 비밀번호를 묻지 않고 바뀌는지, 다른 사람의 계정을 지정할 수 있는지, 재설정 토큰을 다시 쓸 수 있는지 본다", ""},
	{"ATHN-10", "다른 통로의 인증", "옛 API, 모바일용 주소, 외부 계정 로그인, 2단계 인증이 본래 로그인보다 약한지 본다", ""},
	{"ATHZ-01", "경로 조작", "파일 이름을 받는 값에 ../ 와 그 인코딩, 절대 경로를 넣어 다른 파일이 읽히는지 본다", ""},
	{"ATHZ-02", "권한 확인 우회", "로그인이 필요한 API 를 로그인 없이, 관리자 API 를 일반 계정으로 하나씩 요청해 본다. 목록을 돌려주는 API 도 본다", ""},
	{"ATHZ-03", "권한 상승", "요청이나 토큰에 든 역할, 등급, 사용자 번호를 바꿔 더 높은 권한을 얻는지 본다", ""},
	{"ATHZ-04", "다른 사용자의 자원", "번호로 가리키는 자원마다 남의 번호로 읽기, 고치기, 지우기를 해 보고, 작성자를 남으로 바꿔 등록해 본다", ""},
	{"SESS-01", "세션 토큰 구조", "토큰에 든 값, 서명 검증, 예측 가능성을 본다", ""},
	{"SESS-02", "쿠키 속성", "세션 쿠키에 HttpOnly, Secure, SameSite 가 있는지 본다", ""},
	{"SESS-03", "세션 고정", "로그인 전의 세션 값이 로그인 뒤에도 그대로인지, 한 기능의 세션 값이 다른 기능에 쓰이는지 본다", "SESS-08"},
	{"SESS-04", "드러난 세션 값", "세션 값이 주소, 오류 화면, 다른 사이트로 가는 요청에 실리는지 본다", ""},
	{"SESS-05", "요청 위조(CSRF)", "상태를 바꾸는 요청이 다른 출처에서 와도 처리되는지 본다", ""},
	{"SESS-06", "로그아웃과 만료", "로그아웃하거나 비밀번호를 바꾼 뒤에도 옛 토큰이 통하는지, 토큰이 언제 끝나는지 본다", "SESS-07 SESS-09"},
	{"INPV-01", "반사형 XSS", "요청에 넣은 값이 응답 화면에 처리되지 않은 채 나오는지 본다", ""},
	{"INPV-02", "저장형 XSS", "저장되는 입력마다 태그를 넣고, 다시 읽을 때 그대로 나오는지 본다", ""},
	{"INPV-04", "매개변수 중복", "같은 이름의 매개변수나 필드를 두 번 보내 검사와 처리가 다른 값을 쓰는지 본다", "INPV-16"},
	{"INPV-05", "SQL 주입", "검색, 정렬, 번호, 로그인 값에 따옴표와 조건식을 넣어 응답이 달라지는지 본다", ""},
	{"INPV-05.6", "NoSQL·ORM 주입", "문자열이나 번호 자리에 객체({\"$ne\":...})를 넣어 조건이 바뀌는지 본다", "INPV-05.7"},
	{"INPV-06", "LDAP·XPath·메일 주입", "디렉터리 검색, XML 조회, 메일 발송에 쓰이는 값에 그 문법의 특수 문자를 넣어 본다", "INPV-09 INPV-10"},
	{"INPV-07", "XML 처리", "XML 을 받는 곳에 외부 개체를 넣어 파일이 읽히거나 요청이 나가는지 본다", "INPV-08"},
	{"INPV-11", "코드 실행", "값이 코드나 식으로 실행되거나 파일 포함에 쓰이는지 해가 없는 계산식으로 본다", ""},
	{"INPV-12", "명령 주입", "운영체제 명령에 들어갈 만한 값에 구분자와 지연 명령을 붙여 본다", ""},
	{"INPV-15", "응답 분할", "응답 헤더에 들어가는 값에 줄바꿈을 넣어 헤더가 늘어나는지 본다. 다른 이용자의 요청에 영향을 주는 시험은 하지 않는다", ""},
	{"INPV-17", "Host 헤더", "Host 와 X-Forwarded-Host 를 바꿔 링크, 메일, 이동 주소에 그 값이 쓰이는지 본다", ""},
	{"INPV-18", "템플릿 주입", "화면에 나오는 값에 {{7*7}} 같은 식을 넣어 계산되는지 본다", ""},
	{"INPV-19", "서버가 보내는 요청(SSRF)", "주소를 받는 기능에 내부 주소를 넣어 서버가 대신 요청하는지 본다", ""},
	{"ERRH-01", "오류 처리", "잘못된 형식, 없는 번호, 너무 긴 값을 보내 스택 추적이나 내부 경로가 나오는지 본다", "ERRH-02"},
	{"CRYP-04", "약한 암호화", "비밀번호 해시, 할인 코드, 토큰처럼 만들어진 값이 풀리거나 직접 만들어지는지 본다", "CRYP-02"},
	{"BUSL-01", "값 검증", "화면이 막는 값(음수, 0, 범위를 넘는 값, 서로 맞지 않는 값)을 API 로 바로 보내 서버도 막는지 본다", ""},
	{"BUSL-02", "요청 위조", "화면에 없는 매개변수를 더하거나 예측되는 값을 바꿔 숨은 기능이 열리는지 본다", ""},
	{"BUSL-03", "값의 무결성", "금액, 할인, 작성자, 시각처럼 서버가 정해야 할 값을 요청에 넣으면 그대로 쓰이는지 본다", ""},
	{"BUSL-04", "처리 시점", "같은 요청을 동시에 여러 번 보내 한 번만 되어야 할 일이 여러 번 되는지 본다", ""},
	{"BUSL-05", "횟수 제한", "한 번만 써야 하는 기능(할인, 추천, 투표 등)을 다시 쓸 수 있는지, 끝난 것을 쓸 수 있는지 본다", ""},
	{"BUSL-06", "절차 건너뛰기", "결제나 승인 같은 앞 단계를 빼고 다음 단계의 요청을 바로 보내 본다", ""},
	{"BUSL-07", "오남용 방어", "비정상 요청을 이어서 보내도 아무 제한이 없는지 본다", ""},
	{"BUSL-08", "파일 업로드", "허용하지 않은 형식과 크기의 파일을 API 로 바로 보내 서버도 막는지 본다. 해로운 내용은 올리지 않는다", "BUSL-09"},
	{"CLNT-01", "DOM 기반 XSS", "주소의 # 뒤나 쿼리 값을 스크립트가 화면에 그대로 넣는지 브라우저로 본다", "CLNT-02"},
	{"CLNT-03", "HTML·CSS 주입", "입력한 태그나 스타일, 불러올 주소가 화면을 바꾸는지 본다", "CLNT-05 CLNT-06"},
	{"CLNT-04", "다른 사이트로 이동", "이동할 주소를 받는 곳에 다른 사이트를 넣고, 허용 목록을 건너뛸 수 있는지 본다", ""},
	{"CLNT-07", "다른 출처 허용(CORS)", "Origin 을 바꿔 보내 응답이 아무 출처나, 인증 정보와 함께 허용하는지 본다", ""},
	{"CLNT-09", "클릭재킹", "다른 사이트의 틀 안에 화면이 열리는지 X-Frame-Options 와 CSP 로 본다", ""},
	{"CLNT-10", "웹소켓과 메시지", "웹소켓이 출처와 로그인을 확인하는지, 창 사이 메시지가 보낸 곳을 확인하는지 본다", "CLNT-11"},
	{"CLNT-12", "브라우저 저장소", "localStorage 와 sessionStorage 에 토큰이나 개인정보가 있는지 본다", ""},
	{"CLNT-13", "스크립트로 읽히는 응답", "로그인한 사용자의 정보를 다른 사이트가 <script> 로 읽을 수 있는지(JSONP 등) 본다", ""},
	{"APIT-01", "API 문서와 GraphQL", "API 문서와 GraphQL 스키마가 공개돼 있는지, 문서에만 있는 기능이 열려 있는지 본다", ""},
}

var byNumber = func() map[string]int {
	out := map[string]int{}
	for i, test := range Tests {
		out[test.Code] = i
		for _, other := range strings.Fields(test.also) {
			out[other] = i
		}
	}
	return out
}()

// FindTest reads the number of a test the way models write it: BUSL-05, WSTG-BUSL-05,
// or with its name behind. The number of a test that another stands for gives the other.
func FindTest(s string) (Test, bool) {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "WSTG-")
	if fields := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ':' || r == '=' || r == ',' }); len(fields) > 0 {
		s = fields[0]
	}
	if i, ok := byNumber[s]; ok {
		return Tests[i], true
	}
	// A part of a test the list does not split, as INPV-05.1.
	whole, _, split := strings.Cut(s, ".")
	if i, ok := byNumber[whole]; ok && split {
		return Tests[i], true
	}
	return Test{}, false
}
