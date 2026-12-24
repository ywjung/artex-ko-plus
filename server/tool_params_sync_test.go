package server

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestAddMissingParams(t *testing.T) {
	parse := func(s string) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	code := `{"type":"object","properties":{
		"name":{"type":"string","description":"이름"},
		"cwe":{"type":"string","description":"번호"},
		"refs":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string"}},"required":["id"]}}},
		"required":["name","cwe"]}`
	row := parse(`{"type":"object","properties":{
		"name":{"type":"string","description":"사용자가 고친 설명","default":"기본값"},
		"old":{"type":"string"},
		"refs":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string","description":"고친 설명"}}}}},
		"required":["old","name"]}`)
	if !addMissingParams(row, parse(code)) {
		t.Fatal("no change reported")
	}
	want := parse(`{"type":"object","properties":{
		"name":{"type":"string","description":"사용자가 고친 설명","default":"기본값"},
		"old":{"type":"string"},
		"cwe":{"type":"string","description":"번호"},
		"refs":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string","description":"고친 설명"},"note":{"type":"string"}},"required":["id"]}}},
		"required":["old","name","cwe"]}`)
	if !reflect.DeepEqual(row, want) {
		got, _ := json.Marshal(row)
		t.Fatalf("got %s", got)
	}
	if addMissingParams(row, parse(code)) {
		t.Fatal("a second pass must change nothing")
	}
}

// 이미 설치된 DB 의 report_finding 행에는 confidence 와 cwe 가 없다. 기동하면 모델이 그 둘을
// 필수로 보게 되고, 사용자가 고친 것은 남아야 한다.
func TestSyncBuiltinToolParamsUpgradesReportFinding(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	original, err := pg.GetTool("report_finding")
	if err != nil || original == nil {
		t.Fatal("missing tool", err)
	}
	restore := func() {
		agents, _ := json.Marshal(original.Agents)
		if err := pg.UpdateTool(original.Key, original.Description, original.Schema, agents, original.Enabled); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(restore)
	var code map[string]any
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == "report_finding" {
			code, _ = toolSchemaValue(seed.Schema).(map[string]any)
		}
	}
	describe := func(schema map[string]any, param string) any {
		return objectProperty(objectProperty(schema, "properties"), param)["description"]
	}
	old := replacedToolTexts["report_finding"]

	for _, tc := range []struct {
		name, desc, severity string
		replaced             bool
	}{
		{"고치지 않은 행", old[""], old["severity"], true},
		{"사용자가 고친 행", "사용자 도구 설명", "사용자 심각도 기준", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored, _ := json.Marshal(map[string]any{
				"type": "object",
				"properties": map[string]any{
					"vulnclass": map[string]any{"type": "string", "description": "취약점 분류"},
					"severity":  map[string]any{"type": "string", "description": tc.severity},
					"summary":   map[string]any{"type": "string", "description": "발견 요약"},
				},
				"required": []string{"vulnclass", "severity", "summary"},
			})
			if err := pg.UpdateTool("report_finding", tc.desc, stored, json.RawMessage(`["worker"]`), false); err != nil {
				t.Fatal(err)
			}
			s.syncBuiltinToolParams()

			row, err := pg.GetTool("report_finding")
			if err != nil {
				t.Fatal(err)
			}
			var schema map[string]any
			if err := json.Unmarshal(row.Schema, &schema); err != nil {
				t.Fatal(err)
			}
			for _, param := range []string{"confidence", "cwe"} {
				if got := describe(schema, param); got == nil || got != describe(code, param) {
					t.Errorf("%s description = %v", param, got)
				}
				required, _ := json.Marshal(schema["required"])
				if !contains(toStrings(schema["required"]), param) {
					t.Errorf("%s is not required: %s", param, required)
				}
			}
			if row.Enabled || !reflect.DeepEqual(row.Agents, []string{"worker"}) {
				t.Errorf("binding or enabled flag changed: %v %v", row.Agents, row.Enabled)
			}
			gotReplaced := row.Description != tc.desc && describe(schema, "severity") == describe(code, "severity")
			if gotReplaced != tc.replaced {
				t.Errorf("texts replaced = %v, want %v (%q)", gotReplaced, tc.replaced, row.Description)
			}
			if !tc.replaced && (row.Description != tc.desc || describe(schema, "severity") != tc.severity) {
				t.Errorf("customised texts were overwritten: %q, %v", row.Description, describe(schema, "severity"))
			}
		})
	}
}

// 새로 설치한 DB 는 코드에서 바로 seed 되므로 맞출 것이 없어야 한다. 이미 설치된 DB 도 한 번
// 맞춘 뒤에는 같다.
func TestStoredToolParamsMatchCode(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	s.syncBuiltinToolParams()
	rows, err := s.m.pg.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	docs := s.builtinToolDocs()
	for _, row := range rows {
		code, ok := docs[row.Key].schema.(map[string]any)
		if !ok || !row.System {
			continue
		}
		var schema map[string]any
		if err := json.Unmarshal(row.Schema, &schema); err != nil {
			t.Fatal(row.Key, err)
		}
		if addMissingParams(schema, code) {
			t.Errorf("%s: the stored parameters lag behind the code", row.Key)
		}
	}
}

func toStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}
