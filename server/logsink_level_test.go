package server

import "testing"

// 시스템 → 로그 화면의 색상(info/warn/error)은 levelOf 가 정한다. 로그 문구를 한국어로
// 바꾼 뒤에도 실패·재시도 같은 줄이 info 로 떨어지지 않아야 한다.
func TestLogLevelOfKoreanAndLegacyMessages(t *testing.T) {
	cases := map[string]string{
		"[notify] 채널 읽기 실패: timeout":                                "error",
		"[traffic] 기록 프록시 오류: boom":                                 "error",
		"[guard] 요청을 거부했습니다":                                        "error",
		"[engine] 대상에 도달할 수 없습니다":                                   "error",
		"[notify] 分派事件失败: x":                                        "error",
		"[llm] 할당량 부족으로 재시도 (2/3)":                                  "warn",
		"[traffic] 전문 인덱스가 비활성화되어 본문 검색을 건너뜁니다":                     "warn",
		"[hunting] 경고: 소스 응답 지연":                                    "warn",
		"[config] skill 디렉터리: /app/skills":                          "info",
		"[engine] 작업 #3 시작":                                         "info",
		"[hunting] trend reports collected: 26, source warnings: 0": "info",
		"[scan] 완료, 실패 0건, 경고: 0":                                   "info",
		"[scan] 완료, 실패 0건, 경고: 2":                                   "warn",
		"[scan] 완료, 실패 10건":                                         "error",
		"[engine] error: 0x80004005":                                "error",
	}
	for msg, want := range cases {
		if got := levelOf(msg); got != want {
			t.Errorf("levelOf(%q) = %q, want %q", msg, got, want)
		}
	}
}
