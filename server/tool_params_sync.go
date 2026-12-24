package server

import (
	"encoding/json"
	"log"
	"slices"
)

// 모델이 받는 도구 정의는 코드가 아니라 tools 테이블의 행이고(assembly.go 의 DecorateTool), 그
// 행은 SeedTool 로 처음 한 번만 들어간다. 그래서 코드에 파라미터를 더해도 이미 설치된 DB 에서는
// 모델이 그 파라미터를 보지 못한다. report_finding 의 confidence 가 그렇게 빠져, 필수로 바꾼
// 뒤에도 취약점 30건이 모두 재현 여부 없이 기록됐다.
//
// 도구 화면은 설명과 기본값만 고치게 하므로 구조는 코드가 정한다. 기동할 때마다 빠진 파라미터와
// 필수 표시를 더하고, 사용자가 고칠 수 있는 설명·기본값·바인딩·활성 여부는 그대로 둔다.

// replacedToolTexts 는 코드가 더는 쓰지 않는 기본 문구다. 행에 이 문구가 그대로 있으면 사용자가
// 고치지 않은 것이므로 지금의 기본값으로 바꾼다. 키는 도구, 그다음은 파라미터("" 는 도구 설명).
var replacedToolTexts = map[string]map[string]string{
	"report_finding": {
		"":         "확인된 취약점을 기록합니다. evidence 로 명령 출력, 로그 등 검증 가능한 증거를 제공하세요. 작업 컨텍스트에서는 현재 intent_id 를 전달하세요. 반환되는 finding_id 는 독립된 취약점 기록 ID 이고, finding_node_id 는 탐색 노드 ID 입니다(첫 줄에 해당 노드 번호가 유지됩니다).",
		"severity": "critical|high|medium|low",
	},
}

// addMissingParams 는 code 에 있고 row 에 없는 파라미터와 필수 표시를 row 에 더한다. 배열과 객체
// 파라미터의 안쪽도 본다.
func addMissingParams(row, code map[string]any) bool {
	changed := false
	if codeProps, _ := code["properties"].(map[string]any); len(codeProps) > 0 {
		rowProps := objectProperty(row, "properties")
		for name, param := range codeProps {
			codeParam, _ := param.(map[string]any)
			rowParam, exists := rowProps[name].(map[string]any)
			if !exists {
				rowProps[name] = param
				changed = true
			} else if addMissingParams(rowParam, codeParam) {
				changed = true
			}
		}
	}
	if codeItems, _ := code["items"].(map[string]any); len(codeItems) > 0 {
		if rowItems, ok := row["items"].(map[string]any); ok && addMissingParams(rowItems, codeItems) {
			changed = true
		}
	}
	codeRequired, _ := code["required"].([]any)
	rowRequired, _ := row["required"].([]any)
	for _, name := range codeRequired {
		if !slices.Contains(rowRequired, name) {
			rowRequired = append(rowRequired, name)
			changed = true
		}
	}
	if len(rowRequired) > 0 {
		row["required"] = rowRequired
	}
	return changed
}

// syncBuiltinToolParams 는 내장 도구 행의 파라미터를 코드와 맞춘다.
func (s *Server) syncBuiltinToolParams() {
	rows, err := s.m.pg.ListTools()
	if err != nil {
		log.Printf("[tools] 도구 파라미터 맞추기: 도구 목록 읽기 실패: %v", err)
		return
	}
	docs := s.builtinToolDocs()
	for _, row := range rows {
		doc, ok := docs[row.Key]
		code, isObject := doc.schema.(map[string]any)
		if !ok || !isObject || !row.System {
			continue
		}
		var schema map[string]any
		if err := json.Unmarshal(row.Schema, &schema); err != nil || schema == nil {
			log.Printf("[tools] %s 의 저장된 스키마를 읽지 못해 건너뜀: %v", row.Key, err)
			continue
		}
		changed := addMissingParams(schema, code)
		desc := row.Description
		for param, old := range replacedToolTexts[row.Key] {
			if param == "" {
				if desc == old && doc.desc != old {
					desc, changed = doc.desc, true
				}
				continue
			}
			rowParam := objectProperty(objectProperty(schema, "properties"), param)
			now, _ := objectProperty(objectProperty(code, "properties"), param)["description"].(string)
			if rowParam["description"] == old && now != "" && now != old {
				rowParam["description"], changed = now, true
			}
		}
		if !changed {
			continue
		}
		raw, err := json.Marshal(schema)
		if err != nil {
			log.Printf("[tools] %s 파라미터 맞추기 실패: %v", row.Key, err)
			continue
		}
		// 읽은 뒤 화면에서 고친 행은 건드리지 않는다. 다음 기동 때 다시 맞춘다.
		if _, err := s.m.pg.Exec(`UPDATE tools SET description=$2, schema=$3, updated_at=now() WHERE key=$1 AND system AND schema=$4::jsonb AND description=$5`,
			row.Key, desc, string(raw), string(row.Schema), row.Description); err != nil {
			log.Printf("[tools] %s 파라미터 맞추기 실패: %v", row.Key, err)
			continue
		}
		log.Printf("[tools] %s 의 파라미터를 코드와 맞춤", row.Key)
	}
}
