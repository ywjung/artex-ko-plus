package server

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// reporterPromptZh is the default the upgrade looks for, made from the new one.
func reporterPromptZh(t *testing.T) string {
	t.Helper()
	old := strings.NewReplacer(
		"必须有；小标题逐字照抄下列韩语，不译成中文，也不在后面加注中文或英文）", "必须有）",
		"`## 개요`", "`## 概述`", "`## 영향과 위험`", "`## 影响与危害`", "`## 영향 범위`", "`## 受影响范围`", "`## 재현 단계`", "`## 复现步骤`",
		"`## 증거`", "`## 证据`", "`## 근본 원인 분석`", "`## 根因分析`", "`## 수정 권고`", "`## 修复建议`",
		"**심각도**（심각/높음/중간/낮음）判断", "**严重等级**判断",
		`写"재현 단계가 곧 PoC입니다."`, `说明"复现步骤即为 PoC"`,
		"미검증(추가 확인 필요)", "未验证/需进一步确认",
		"- **报告全文用韩语（한국어）**：标题、小标题、正文、列表、表格和代码块里你自己写的注释都用韩语，不夹带中文词句；命令、payload、请求/响应、日志等原文照旧逐字保留。保存前通读一遍，把残留的中文改成韩语。\n- 做完", "- 全程**中文**。做完",
		"用一两句韩语说明", "用一两句话说明",
	).Replace(agent.ReporterDefaultPrompt)
	if sum := fmt.Sprintf("%x", sha256.Sum256([]byte(old))); sum != reporterPromptZhSum {
		t.Fatalf("the older default has the sum %s", sum)
	}
	return old
}

// An upgraded database still holds the default prompt with Chinese section
// names. It gets the Korean one as a new version, once; a prompt the user
// edited, or went back to, is kept.
func TestLocalizeReporterPrompt(t *testing.T) {
	old := reporterPromptZh(t)
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is required for isolated PostgreSQL integration tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	s := &Server{m: &Manager{pg: pg}}
	a, err := pg.GetAgentByKey("reporter")
	if err == nil && a == nil {
		a, err = pg.CreateAgent("reporter", reporterAgentName, reporterAgentDescription)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.SavePrompt(a.ID, agent.ReporterDefaultPrompt, "", "test") })
	run := func(stored string, again bool) string {
		t.Helper()
		if _, err := pg.SavePrompt(a.ID, stored, "", "test"); err != nil {
			t.Fatal(err)
		}
		if again {
			if err := pg.SetSetting(reporterPromptKoFlag, ""); err != nil {
				t.Fatal(err)
			}
		}
		s.localizeReporterPrompt()
		cur, err := pg.CurrentPrompt(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if v, _, _ := pg.GetSetting(reporterPromptKoFlag); v != "true" {
			t.Fatal("the upgrade must run only once")
		}
		return cur
	}
	if got := run(old+"\n사용자가 덧붙인 지시", true); got != old+"\n사용자가 덧붙인 지시" {
		t.Fatal("an edited prompt was changed")
	}
	if got := run(old, true); got != agent.ReporterDefaultPrompt {
		t.Fatal("the older default was not replaced")
	}
	versions, err := pg.ListPromptVersions(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) < 2 || versions[0].Template != agent.ReporterDefaultPrompt || versions[1].Template != old {
		t.Fatal("the older prompt must stay in the history")
	}
	if got := run(old, false); got != old {
		t.Fatal("a prompt the user went back to was changed")
	}
}
