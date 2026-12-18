package server

import (
	"encoding/json"
	"log"
	"regexp"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
)

// 내장 도구 설명 한국어화 마이그레이션.
//
// 시스템 → 도구 페이지와 LLM 은 tools 테이블의 description·schema 를 쓴다(assembly.go 의
// DecorateTool). 그런데 내장 도구 행은 SeedTool 로 처음 한 번만 들어가므로, 코드의 도구 설명을
// 한국어로 바꿔도 이미 설치된 DB 에는 중국어 설명이 그대로 남는다. 여기서는 설정 플래그로 한 번만,
// "아직 중국어가 남아 있는 문구"만 코드 기본값(한국어)으로 바꾼다.
//   - description: 행의 설명에 한자가 있으면 코드 기본 설명으로 교체.
//   - schema: 같은 경로의 "description" 문자열 중 한자가 있는 것만 코드 기본값으로 교체하고,
//     파라미터 기본값(default)·구조·에이전트 바인딩·활성 여부는 그대로 둔다.
// 사용자가 한국어로 고친 문구는 한자가 없으므로 건드리지 않는다.

// v2: v1 은 이름이 description 인 파라미터(spawn_task·create_skill 등)의 설명을 건너뛰었다.
const koToolDocsSetting = "ko_tool_docs_v2"

var hanText = regexp.MustCompile(`[\x{3400}-\x{9fff}\x{f900}-\x{faff}]`)

type builtinToolDoc struct {
	desc   string
	schema any
}

func toolSchemaValue(schema any) any {
	raw, err := json.Marshal(schema)
	if err != nil {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	return v
}

// builtinToolDocs 는 시스템 도구 key → 코드 기본 설명·스키마다. pgResetTool·각 seed 와 같은 출처를 쓴다.
func (s *Server) builtinToolDocs() map[string]builtinToolDoc {
	docs := map[string]builtinToolDoc{}
	add := func(tools []actool.CoreTool) {
		for _, t := range tools {
			if _, ok := docs[t.Name()]; !ok {
				docs[t.Name()] = builtinToolDoc{t.Description(), toolSchemaValue(t.InputSchema())}
			}
		}
	}
	for _, sd := range agent.BuiltinToolSeeds() {
		docs[sd.Key] = builtinToolDoc{sd.Desc, toolSchemaValue(sd.Schema)}
	}
	add(traffic.SeedToolMetas())
	add(s.orchestrationTools())
	add(s.platformTools())
	add(s.findingRetestTools())
	return docs
}

// localizeSchemaDescriptions 는 dbNode 안의 한자가 있는 "description" 문자열을 codeNode 의 같은
// 경로 값으로 바꾼다(코드 값에 한자가 없을 때만). 그 밖의 값은 그대로 둔다.
func localizeSchemaDescriptions(dbNode, codeNode any) (any, bool) {
	switch db := dbNode.(type) {
	case map[string]any:
		code, _ := codeNode.(map[string]any)
		changed := false
		for k, v := range db {
			// "description" 키는 문자열일 때만 설명 문구다. 파라미터 이름이 description 인
			// 경우(properties.description = {type, description})는 객체이므로 아래로 내려간다.
			if old, isStr := v.(string); isStr && k == "description" {
				repl, ok := code[k].(string)
				if ok && hanText.MatchString(old) && !hanText.MatchString(repl) {
					db[k] = repl
					changed = true
				}
				continue
			}
			if nv, c := localizeSchemaDescriptions(v, code[k]); c {
				db[k] = nv
				changed = true
			}
		}
		return db, changed
	case []any:
		code, _ := codeNode.([]any)
		changed := false
		for i, v := range db {
			var cv any
			if i < len(code) {
				cv = code[i]
			}
			if nv, c := localizeSchemaDescriptions(v, cv); c {
				db[i] = nv
				changed = true
			}
		}
		return db, changed
	}
	return dbNode, false
}

// localizeToolDocsKo 는 기존 DB 의 내장 도구 중국어 설명을 한국어 코드 기본값으로 갱신한다(1회).
func (s *Server) localizeToolDocsKo() {
	pg := s.m.pg
	if v, _, _ := pg.GetSetting(koToolDocsSetting); v == "true" {
		return
	}
	rows, err := pg.ListTools()
	if err != nil {
		log.Printf("[tools] 도구 설명 한국어화: 도구 목록 읽기 실패: %v", err)
		return
	}
	docs := s.builtinToolDocs()
	updated := 0
	for _, row := range rows {
		if row == nil || !row.System {
			continue
		}
		doc, ok := docs[row.Key]
		if !ok {
			continue
		}
		desc := row.Description
		descChanged := hanText.MatchString(desc) && doc.desc != "" && !hanText.MatchString(doc.desc)
		if descChanged {
			desc = doc.desc
		}
		schema := row.Schema
		schemaChanged := false
		if hanText.Match(row.Schema) {
			var cur any
			if err := json.Unmarshal(row.Schema, &cur); err == nil {
				if next, c := localizeSchemaDescriptions(cur, doc.schema); c {
					if raw, err := json.Marshal(next); err == nil {
						schema, schemaChanged = raw, true
					}
				}
			}
		}
		if !descChanged && !schemaChanged {
			continue
		}
		if _, err := pg.Exec(`UPDATE tools SET description=$2, schema=$3, updated_at=now() WHERE key=$1 AND system`, row.Key, desc, schema); err != nil {
			log.Printf("[tools] 도구 설명 한국어화 실패 %s: %v", row.Key, err)
			return // 플래그를 남기지 않아 다음 기동 때 다시 시도한다.
		}
		updated++
	}
	_ = pg.SetSetting(koToolDocsSetting, "true")
	log.Printf("[tools] 내장 도구 설명을 한국어 기본값으로 갱신(1회성): %d개", updated)
}
