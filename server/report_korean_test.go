package server

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// koreanReportModel writes one report as the report agent, and answers the
// request to correct a line of it.
type koreanReportModel struct {
	node   int64
	report string
	wrote  bool
	asked  []string
}

func (m *koreanReportModel) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (m *koreanReportModel) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	block, stop := llm.TextBlock("보고서를 저장했습니다."), "end_turn"
	switch last := req.Messages[len(req.Messages)-1]; {
	case len(req.Tools) == 0:
		m.asked = append(m.asked, last.Text())
		block = llm.TextBlock(strings.NewReplacer("해시算法", "해시 알고리즘").Replace(last.Text()))
	case !m.wrote:
		m.wrote = true
		input, _ := json.Marshal(map[string]any{"finding_id": m.node, "report": m.report})
		block, stop = llm.ContentBlock{Type: llm.BlockToolUse, ID: "write", Name: "update_finding_report", Input: input}, "tool_use"
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{block}}, stop, llm.Usage{}, nil
}

func TestReportAgentReportIsPutIntoKorean(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	model := &koreanReportModel{node: f.NodeID, report: "## 개요\n취약한 해시算法을 쓴다.\n本案은 남는다.\n\n```\n# 算法\n```\n"}
	chat := agent.NewChatAgent(model, "test", t.TempDir(), nil, 100000)
	chat.SetNonStreaming(func() bool { return true })
	var result string
	if _, err := chat.Chat(context.Background(), "reporter", "conv-1", "보고서를 쓰세요", 5, time.Minute, false, func(a db.Activity) {
		if a.Kind == "tool_result" {
			result += a.Detail + a.Summary
		}
	}); err != nil {
		t.Fatal(err)
	}
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if want := "## 개요\n취약한 해시 알고리즘을 쓴다.\n本案은 남는다.\n\n```\n# 算法\n```\n"; strings.TrimSpace(finding.Report) != strings.TrimSpace(want) {
		t.Fatalf("saved %q (asked %q)", finding.Report, model.asked)
	}
	if !strings.Contains(result, "줄 1개를 한국어로 고침, 1개 남음") {
		t.Errorf("the tool said %q", result)
	}
}
