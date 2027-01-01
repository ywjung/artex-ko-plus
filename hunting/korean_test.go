package hunting

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/investigation"
)

// replies gives a fix that answers each sentence with its replies in turn, and
// with nothing after the last one.
func replies(asked *[]string, by map[string][]string) func(string, []string) string {
	return func(sentence string, words []string) string {
		*asked = append(*asked, sentence+" | "+strings.Join(words, ","))
		if len(by[sentence]) == 0 {
			return ""
		}
		next := by[sentence][0]
		by[sentence] = by[sentence][1:]
		return next
	}
}

func TestInKoreanCoversWhatAModelWrote(t *testing.T) {
	event := investigation.Event{Ref: "web-1:1", Path: "/upload", Raw: `{"path":"/upload"}`}
	in := Result{
		Research: Research{Term: "php2shell", Summary: "资料 요약", Sources: []ResearchSource{{ID: "s1", Title: "漏洞分析", Excerpt: "应用 취약점"}}},
		Design: Design{Title: "上传 헌팅", Summary: "上传 요청을 봅니다", Stages: []Stage{{ID: "web", AttackDescription: "가정: 上传 요청", DetectionQuestion: "上传 요청이 있는가?",
			RequiredFields: []string{"path", "应用"}, SuccessCriteria: "上传 경로", BenignAlternatives: []string{"정상 上传"}, SourceIDs: []string{"s1"}, PathContains: []string{"/后台"}}}},
		Investigation: InvestigationResult{Summary: "上传 확인", Gaps: []string{"上传 본문 로그"}, NextSteps: []string{"上传 폴더 확인"},
			Observations: []Observation{{StageID: "web", Kind: "observed", Summary: "上传 1건", EvidenceRefs: []string{"web-1:1"}, Alternatives: []string{"정상 上传"}, NextSteps: []string{"上传 폴더 확인"}}},
			Collections:  []investigation.Collection{{Events: []investigation.Event{event}}}},
		Verification: Verification{Summary: "上传 판정", Warnings: []string{"上传 본문 로그"}, Stages: []StageAssessment{{StageID: "web", Summary: "上传 1건", EvidenceRefs: []string{"web-1:1"}, MissingFields: []string{"应用"}, Reasons: []string{"上传 까닭"}, Alternatives: []string{"정상 上传"}, NextSteps: []string{"上传 폴더 확인"}}}},
	}
	raw, _ := json.Marshal(in)
	var want Result
	_ = json.Unmarshal(raw, &want)
	swap := func(texts ...*string) {
		for _, text := range texts {
			*text = strings.ReplaceAll(*text, "上传", "업로드")
		}
	}
	stage, seen, verdict := &want.Design.Stages[0], &want.Investigation.Observations[0], &want.Verification.Stages[0]
	swap(&want.Design.Title, &want.Design.Summary, &stage.AttackDescription, &stage.DetectionQuestion, &stage.SuccessCriteria, &stage.BenignAlternatives[0],
		&want.Investigation.Summary, &want.Investigation.Gaps[0], &want.Investigation.NextSteps[0], &seen.Summary, &seen.Alternatives[0], &seen.NextSteps[0],
		&want.Verification.Summary, &want.Verification.Warnings[0], &verdict.Summary, &verdict.Reasons[0], &verdict.Alternatives[0], &verdict.NextSteps[0])

	asked := []string{}
	fixed, left := InKorean(&in, func(sentence string, _ []string) string {
		asked = append(asked, sentence)
		return strings.ReplaceAll(sentence, "上传", "업로드")
	})
	got, _ := json.Marshal(in)
	if wanted, _ := json.Marshal(want); string(got) != string(wanted) {
		t.Errorf("got  %s\nwant %s", got, wanted)
	}
	slices.Sort(asked)
	if unique := slices.Compact(slices.Clone(asked)); len(unique) != len(asked) || fixed != len(asked) || left != 0 {
		t.Errorf("%d fixed, %d left, asked for %q", fixed, left, asked)
	}
}

func TestInKoreanTakesOnlyTheWordsItAskedFor(t *testing.T) {
	cases := map[string]struct {
		text    string
		answers []string
		want    string // the text itself if empty
	}{
		"Chinese":                  {"응답 크기로 성공与否를 알 수 없다.", []string{"응답 크기로 성공 여부를 알 수 없다."}, "응답 크기로 성공 여부를 알 수 없다."},
		"Japanese":                 {"문자열이 있을 수あり.", []string{"문자열이 있을 수 있음."}, "문자열이 있을 수 있음."},
		"Hindi":                    {"그런 조사는 नहीं 보인다", []string{"그런 조사는 보이지 않는다"}, "그런 조사는 보이지 않는다"},
		"Russian":                  {"내부 или 클라우드", []string{"내부 또는 클라우드"}, "내부 또는 클라우드"},
		"kana with a long mark":    {"정상 サーバー 요청", []string{"정상 서버 요청"}, "정상 서버 요청"},
		"a Chinese comma":          {"접근 로그，认证 로그", []string{"접근 로그, 인증 로그"}, "접근 로그, 인증 로그"},
		"other words stay":         {"web 로그에서 probing 흔적 조회范围 확보", []string{"웹 로그에서 탐색 흔적 조회 범위 확보"}, "web 로그에서 probing 흔적 조회 범위 확보"},
		"after an arrow":           {"점검 计划 확인", []string{"점검 计划 확인 → 점검 계획 확인"}, "점검 계획 확인"},
		"after an explanation":     {"점검 计划 확인", []string{"计划은 중국어입니다.\n\n점검 계획 확인"}, "점검 계획 확인"},
		"at the second try":        {"점검 计划 확인", []string{"점검 计划 확인", "점검 계획 확인"}, "점검 계획 확인"},
		"no answer":                {"점검 计划 확인", nil, ""},
		"another number":           {"요청 26건发生 (200)", []string{"요청 62건 발생 (200)"}, ""},
		"a number after it":        {"총发生26건 확인", []string{"총 발생 62건 확인"}, ""},
		"another foreign word":     {"점검 计划 확인", []string{"점검 계획安排 확인"}, ""},
		"much more than asked":     {"점검 计划 확인", []string{"점검 계획을 담당자와 함께 하나하나 살펴본 다음에 꼼꼼히 확인"}, ""},
		"another path":             {"/diag/ping应用 로그", []string{"/diag/pong 애플리케이션 로그", "/diag 애플리케이션 로그", "애플리케이션 로그"}, ""},
		"the word left out":        {"내부 或 클라우드", []string{"내부 클라우드"}, ""},
		"what stood before it":     {"다수 요청하면可疑 반복", []string{"다수 의심스러운 반복"}, ""},
		"a space moved":            {"수집 범위 밖 임을結論에 남김", []string{"수집 범위 밖임을 결론에 남김"}, "수집 범위 밖임을 결론에 남김"},
		"no longer a denial":       {"200 응답与非 200 응답", []string{"200 응답과 정상 200 응답"}, ""},
		"still a denial":           {"쓰는지也不知道.", []string{"쓰는지도 모른다."}, "쓰는지도 모른다."},
		"other endings":            {"조회 范围 기록은 이번에 처음으로 보았다", []string{"조회 범위 기록을 이번엔 처음에 보았습니다"}, ""},
		"an ending is no denial":   {"내부망 不可用 상태다", []string{"내부망은 이용 가능 상태다"}, ""},
		"a Korean denial lost":     {"침해 흔적은 发现되지 않았다.", []string{"침해 흔적은 발견되었습니다."}, ""},
		"only looks like a denial": {"서비스不可用 상태다.", []string{"서비스 이용 가능 상태다."}, ""},
		"only looks like one, too": {"일부未确认 항목이 남는다.", []string{"일부 확인된 항목이 남는다."}, ""},
		"was there before":         {"무단未确认 접근이 있었다", []string{"무단 확인된 접근이 있었다"}, ""},
		"a denial in one letter":   {"일부未确认 항목이 남는다.", []string{"일부 미확인 항목이 남는다."}, "일부 미확인 항목이 남는다."},
		"a denial at the end":      {"서비스不可用 상태다.", []string{"서비스 이용불가 상태다."}, "서비스 이용불가 상태다."},
		"a new denial":             {"공격이 成功했다.", []string{"공격이 성공하지 않았다."}, ""},
		"no denial in Chinese":     {"양쪽이 不同한 값이다", []string{"양쪽이 서로 다른 값이다"}, "양쪽이 서로 다른 값이다"},
		"an apology":               {"请求 확인.", []string{"죄송합니다."}, ""},
		"a remark after it":        {"请求 확인.", []string{"요청 확인.\n위와 같이 고쳤습니다."}, "요청 확인."},
		"the next word left out":   {"인증 실패한 应用 요청 확인", []string{"인증 실패한 애플리케이션 확인"}, ""},
		"a path with Korean":       {"应用 /게시판/글쓰기 요청", []string{"애플리케이션 /게시판/ 요청"}, ""},
		"a new sentence":           {"조회 范围 밖의 기록은 이번 조사에서 보지 못했다", []string{"조회한 범위를 벗어난 기록들을 이번에는 전혀 확인하지 않았음"}, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			asked := []string{}
			in := Result{Investigation: InvestigationResult{Summary: c.text}}
			fixed, left := InKorean(&in, replies(&asked, map[string][]string{c.text: c.answers}))
			want, wantLeft := c.want, 0
			if want == "" {
				want, wantLeft = c.text, 1
			}
			if got := in.Investigation.Summary; got != want || left != wantLeft || fixed != 1-wantLeft || len(asked) > 4 {
				t.Errorf("got %q (%d fixed, %d left), want %q; asked %q", got, fixed, left, want, asked)
			}
		})
	}
}

// A model copies a long sentence instead of correcting it now and then. Then it
// is asked for each of the places alone, with the words next to them, and every
// place counts for itself.
func TestInKoreanAsksForThePlacesThatStayed(t *testing.T) {
	text := "감사 로그에서 动作 필드를 먼저 확인하고 그 다음에 应用 로그의 시각을 접근 로그와 나란히 놓고未确认 항목을 적는다"
	halfway := strings.Replace(text, "应用", "애플리케이션", 1)
	asked := []string{}
	in := Result{Investigation: InvestigationResult{Summary: text}}
	fixed, left := InKorean(&in, replies(&asked, map[string][]string{
		text:    {halfway},
		halfway: {halfway},
		"로그와 나란히 놓고未确认 항목을 적는다": {"로그와 나란히 놓고 확인하지 않은 항목을 적는다"},
		"감사 로그에서 动作 필드를 먼저":     {"감사 로그에서 动作 필드를 먼저", "动作"},
	}))
	want := strings.NewReplacer("놓고未确认", "놓고 확인하지 않은").Replace(halfway)
	if in.Investigation.Summary != want || fixed != 0 || left != 1 || len(asked) != 5 {
		t.Errorf("got %q (%d fixed, %d left); asked %q", in.Investigation.Summary, fixed, left, asked)
	}
}

// An answer may put another place right than the one asked for. The places that
// are left still get their turn.
func TestInKoreanAsksForEveryPlaceThatStayed(t *testing.T) {
	asked := []string{}
	in := Result{Investigation: InvestigationResult{Summary: "가 甲标 丙标 乙标 다 라 마"}}
	InKorean(&in, replies(&asked, map[string][]string{
		"甲标 丙标 乙标 다 라":  {"첫째 표시 丙标 乙标 다 라"},
		"첫째 표시 丙标 乙标 다": {"첫째 표시 셋째 표시 乙标 다"},
	}))
	if got, want := in.Investigation.Summary, "가 첫째 표시 셋째 표시 乙标 다 라 마"; got != want {
		t.Errorf("got %q, want %q; asked %q", got, want, asked)
	}
}

func TestInKoreanAsksForNothingElse(t *testing.T) {
	asked := []string{}
	in := Result{Investigation: InvestigationResult{Summary: "요청 3건을 읽었다. 경로는 /a.b?c=1 이다.\n  - 나머지는 未读이다.  크기는 10 μs·αβ 단위다!", NextSteps: []string{"café 요청을 본다"}}}
	fixed, left := InKorean(&in, replies(&asked, map[string][]string{"- 나머지는 未读이다.": {"- 나머지는 읽지 않았다."}}))
	if want := "요청 3건을 읽었다. 경로는 /a.b?c=1 이다.\n  - 나머지는 읽지 않았다.  크기는 10 μs·αβ 단위다!"; in.Investigation.Summary != want || fixed != 1 || left != 0 {
		t.Errorf("got %q (%d fixed, %d left)", in.Investigation.Summary, fixed, left)
	}
	if want := []string{"- 나머지는 未读이다. | 未读"}; !reflect.DeepEqual(asked, want) {
		t.Errorf("asked %q", asked)
	}
}

// What the logs or the person's own words say stays as it is written there.
func TestInKoreanKeepsQuotes(t *testing.T) {
	logs := []investigation.Collection{{Events: []investigation.Event{
		{Raw: `{"query":"q=测试"}`}, {Raw: `GET /s?q=%E7%AE%A1%E7%90%86 HTTP/1.1`}, {Raw: `GET /s?q=%e5%af%86%e7%a0%81 HTTP/1.1`}, {Raw: `{"ua":"\u30dc\u30c3\u30c8"}`}, {Raw: `{"_raw":"{\"user\":\"\\u5F20\"}"}`},
		{Raw: `"GET /\xE5\x90\x8E\xE5\x8F\xB0 HTTP/1.1" 404`}, {Raw: `GET /%25E7%2599%25BB%25E5%25BD%2595 HTTP/1.1`}, {Raw: `GET /%u6587%u4EF6.asp`},
	}}}
	for _, text := range []string{"검색어 测试 요청", "검색어 管理 요청", "검색어 密码 요청", "ボット 요청", "계정 张의 요청", "경로 /后台 요청", "경로 /登录 요청", "경로 /文件.asp 요청", "조건(경로에 /上传 포함)", "질문의 攻撃 요청"} {
		asked := []string{}
		in := Result{Design: Design{Stages: []Stage{{PathContains: []string{"/上传"}}}}, Investigation: InvestigationResult{Summary: text, Collections: logs}}
		if fixed, left := InKorean(&in, replies(&asked, nil), "攻撃 요청이 있는가?"); in.Investigation.Summary != text || fixed+left != 0 || len(asked) != 0 {
			t.Errorf("%q became %q, asked %q", text, in.Investigation.Summary, asked)
		}
	}
	text := "검색어 测试를包含한 요청"
	asked := []string{}
	in := Result{Investigation: InvestigationResult{Summary: text, Collections: logs}}
	InKorean(&in, replies(&asked, map[string][]string{text: {"검색어 시험을 포함한 요청", "검색어 测试를 포함한 요청"}}))
	if got := in.Investigation.Summary; got != "검색어 测试를 포함한 요청" || len(asked) != 2 || !strings.HasSuffix(asked[0], "| 包含") {
		t.Errorf("got %q, asked %q", got, asked)
	}
}
