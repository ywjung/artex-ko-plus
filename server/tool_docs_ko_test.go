package server

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestLocalizeSchemaDescriptionsKeepsUserValues(t *testing.T) {
	var db, code any
	if err := json.Unmarshal([]byte(`{"type":"object","properties":{
		"host":{"type":"string","description":"按主机过滤","default":"10.0.0.1"},
		"page":{"type":"integer","description":"사용자가 고친 설명"},
		"description":{"type":"string","description":"任务描述(简短标题)"},
		"refs":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string","description":"流量 ID"}}}},
		"legacy_only":{"type":"string","description":"只在旧库里"}}}`), &db); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"type":"object","properties":{
		"host":{"type":"string","description":"호스트로 필터링합니다"},
		"page":{"type":"integer","description":"페이지 번호"},
		"description":{"type":"string","description":"작업 설명(짧은 제목)"},
		"refs":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string","description":"트래픽 ID"}}}}}}`), &code); err != nil {
		t.Fatal(err)
	}
	got, changed := localizeSchemaDescriptions(db, code)
	if !changed {
		t.Fatal("expected a change")
	}
	var want any
	_ = json.Unmarshal([]byte(`{"type":"object","properties":{
		"host":{"type":"string","description":"호스트로 필터링합니다","default":"10.0.0.1"},
		"page":{"type":"integer","description":"사용자가 고친 설명"},
		"description":{"type":"string","description":"작업 설명(짧은 제목)"},
		"refs":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string","description":"트래픽 ID"}}}},
		"legacy_only":{"type":"string","description":"只在旧库里"}}}`), &want)
	if !reflect.DeepEqual(got, want) {
		g, _ := json.Marshal(got)
		t.Fatalf("got %s", g)
	}
	if _, changed := localizeSchemaDescriptions(want, code); changed {
		t.Fatal("second pass must be a no-op except for paths missing in code")
	}
}

// 시스템 → 도구 페이지와 LLM 이 받는 내장 도구 설명·파라미터 설명의 코드 기본값에 한자가
// 남지 않아야 한다(사용자 결정: 도구 설명 자체를 한국어로).
func TestBuiltinToolDocsAreKorean(t *testing.T) {
	docs := (&Server{}).builtinToolDocs()
	if len(docs) < 40 {
		t.Fatalf("only %d builtin tools collected", len(docs))
	}
	for key, doc := range docs {
		if hanText.MatchString(doc.desc) {
			t.Errorf("%s description still has Han characters: %.80q", key, doc.desc)
		}
		raw, _ := json.Marshal(doc.schema)
		var walk func(path string, node any)
		walk = func(path string, node any) {
			switch v := node.(type) {
			case map[string]any:
				for k, c := range v {
					if s, ok := c.(string); ok && k == "description" && hanText.MatchString(s) {
						t.Errorf("%s schema %s.description has Han characters: %.60q", key, path, s)
					}
					walk(path+"."+k, c)
				}
			case []any:
				for _, c := range v {
					walk(path+"[]", c)
				}
			}
		}
		var schema any
		_ = json.Unmarshal(raw, &schema)
		walk("", schema)
	}
}
