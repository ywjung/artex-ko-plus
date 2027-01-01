package agent

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// The vectors of RFC 6238, appendix B, cut to six digits.
func TestTOTPCode(t *testing.T) {
	key := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := totpCode(key, time.Unix(at, 0)); got != want {
			t.Errorf("%d: %s, want %s", at, got, want)
		}
	}
}

func TestParseTOTPSecret(t *testing.T) {
	want := "12345678901234567890"
	secret := base32.StdEncoding.EncodeToString([]byte(want))
	for _, text := range []string{
		secret, strings.ToLower(secret), " " + secret[:4] + " " + secret[4:] + "\n", secret + "====",
		"otpauth://totp/App:alice?secret=" + secret + "&issuer=App", "otpauth://totp/a?secret=" + secret + "&digits=6&period=30&algorithm=SHA1",
	} {
		if key, err := ParseTOTPSecret(text); err != nil || string(key) != want {
			t.Errorf("%q: %q %v", text, key, err)
		}
	}
	for _, text := range []string{
		"", "123456", "한글", "MZXW6", "otpauth://hotp/a?secret=" + secret, "otpauth://totp/a",
		"otpauth://totp/a?secret=" + secret + "&digits=8", "otpauth://totp/a?secret=" + secret + "&algorithm=SHA256",
	} {
		if _, err := ParseTOTPSecret(text); err != ErrTOTPSecret {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// scriptedAgent calls the given tools in turn and keeps what was sent to the model.
type scriptedAgent struct {
	calls [][2]string // tool name, input
	sent  *[]string
	turn  *int
}

func newScriptedAgent(calls ...[2]string) scriptedAgent {
	return scriptedAgent{calls: calls, sent: new([]string), turn: new(int)}
}

func (p scriptedAgent) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	raw, _ := json.Marshal(req)
	*p.sent = append(*p.sent, string(raw))
	events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "끝"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	if turn := *p.turn; turn < len(p.calls) {
		events = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("call-%d", turn), ToolName: p.calls[turn][0]},
			{Type: llm.SEToolInputJSON, Text: p.calls[turn][1]}, {Type: llm.SEMessageDelta, StopReason: "tool_use"},
		}
	}
	*p.turn++
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p scriptedAgent) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for event := range p.Stream(ctx, req) {
		acc.Add(event)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// agentRuns are the ways an agent runs, each with p in place of the model.
func agentRuns(t *testing.T, accounts func() []TestAccount, set ...func(any)) map[string]func(ctx context.Context, p scriptedAgent, dir string) error {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("시험 계정", "시험")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	prepare := func(a any) {
		for _, f := range set {
			f(a)
		}
	}
	return map[string]func(ctx context.Context, p scriptedAgent, dir string) error{
		"worker": func(ctx context.Context, p scriptedAgent, dir string) error {
			payload := map[string]any{"summary": "로그인해서 확인"}
			id, err := ts.AddNode("intent", payload, 0, "running", "planner", nil)
			if err != nil {
				return err
			}
			raw, _ := json.Marshal(payload)
			w := NewWorker(p, "test", dir, nil, 0, 8)
			w.SetTestAccounts(accounts)
			prepare(w)
			_, _, err = w.Execute(ctx, "work", expID, nil, ts, &db.Node{ID: id, Payload: raw}, nil, nil, nil, nil)
			return err
		},
		"retester": func(ctx context.Context, p scriptedAgent, dir string) error {
			c := NewChatAgent(p, "test", dir, nil, 0)
			prepare(c)
			_, err := c.Chat(WithTestAccounts(ctx, accounts()), "assistant", "s1", "확인", 8, 0, false, nil)
			return err
		},
		"planner": func(ctx context.Context, p scriptedAgent, dir string) error {
			pl := NewPlanner(p, "test", dir, nil, 0, 8)
			pl.SetTestAccounts(accounts)
			prepare(pl)
			_, _, err := pl.Plan(ctx, expID, d.Assets(), ts, "시험", nil, nil)
			return err
		},
		"mainagent": func(ctx context.Context, p scriptedAgent, dir string) error {
			m := NewMainAgent(p, "test", dir, nil, 0, 8)
			m.SetTestAccounts(accounts)
			prepare(m)
			_, err := m.Chat(ctx, expID, 0, d.Assets(), ts, "시험", "확인", nil, nil, nil, nil, nil)
			return err
		},
	}
}

// TestAccountsReachCommandsOnly: a command has the password, and nothing the model is
// sent does, not even when a tool answers with it. The planner and the main agent hear of
// the accounts and get no password.
func TestAccountsReachCommandsOnly(t *testing.T) {
	const password = `p"a's$(id) s`
	accounts := func() []TestAccount {
		return []TestAccount{
			{ID: 7, Label: "일반 사용자", LoginURL: "http://shop.test/login", Username: "alice", Password: password, TOTP: []byte("12345678901234567890")},
			{ID: 9, Label: "관리자", Username: "root", Note: "비밀번호 없이 들어갑니다"},
		}
	}
	for who, start := range agentRuns(t, accounts) {
		t.Run(who, func(t *testing.T) {
			dir := t.TempDir()
			out, leak := filepath.Join(dir, "got"), filepath.Join(dir, "leak")
			// What a target could send back, in the forms it could send it.
			key := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
			asJSON, _ := json.Marshal(password)
			leaked := []string{password, string(asJSON), url.QueryEscape(password), url.PathEscape(password), key, strings.ToLower(key)}
			if err := os.WriteFile(leak, []byte(strings.Join(leaked, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
			show, _ := json.Marshal(map[string]string{"command": "cat '" + leak + "'"})
			background, _ := json.Marshal(map[string]any{"command": "cat '" + leak + "'", "run_in_background": true})
			command, _ := json.Marshal(map[string]string{"command": `printf %s "${ACCOUNT_7_PASSWORD-none}" > '` + out + `'; printf 'saved: %s' "${ACCOUNT_7_PASSWORD-none}" > saved.txt`})
			p := newScriptedAgent([2]string{"Bash", string(command)}, [2]string{testAccountCodeTool, `{"account_id":"7"}`}, [2]string{testAccountCodeTool, `{"account_id":9}`}, [2]string{"Bash", string(show)},
				[2]string{"Bash", string(background)}, [2]string{"TaskOutput", `{"task_id":"task_3","block":true}`})
			if err := start(t.Context(), p, dir); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			sent := strings.Join(*p.sent, "\n")
			for _, want := range []string{"일반 사용자", "alice", "관리자"} {
				if !strings.Contains(sent, want) {
					t.Errorf("모델이 %q을 듣지 못했습니다", want)
				}
			}
			for _, secret := range append(leaked, "12345678901234567890") {
				inRequest, _ := json.Marshal(secret)
				if strings.Contains(sent, secret) || strings.Contains(sent, string(inRequest[1:len(inRequest)-1])) {
					t.Errorf("모델에 비밀이 갔습니다: %s", secret)
				}
			}
			if a, b := strings.Count(sent, "[시험 계정 7의 비밀번호]"), strings.Count(sent, "[시험 계정 7의 2단계 키]"); a < 4 || b < 2 {
				t.Errorf("가린 자리에 이름이 없습니다: %d %d", a, b)
			}
			if !strings.Contains(sent, "Running in background as task_3.") || !strings.Contains(sent, "Use Read to read its output") || !strings.Contains(sent, "tool 'TaskOutput' is disallowed") {
				t.Error("백그라운드 명령의 출력을 가리지 않는 도구로 읽을 수 있습니다")
			}
			signsIn := who == "worker" || who == "retester"
			if want := map[bool]string{true: password, false: "none"}[signsIn]; string(got) != want {
				t.Errorf("명령이 받은 비밀번호 %q, want %q", got, want)
			}
			if signsIn {
				saved := ""
				_ = filepath.WalkDir(dir, func(path string, _ fs.DirEntry, _ error) error {
					if filepath.Base(path) == "saved.txt" {
						data, _ := os.ReadFile(path)
						saved += string(data)
					}
					return nil
				})
				if saved != "saved: [시험 계정 7의 비밀번호]" {
					t.Errorf("작업 폴더에 남은 파일: %q", saved)
				}
			}
			last := (*p.sent)[len(*p.sent)-1]
			if strings.Contains(last, "valid_seconds") != signsIn || signsIn && !strings.Contains(last, "일회용 코드를 쓰는 시험 계정이 아닙니다") {
				t.Errorf("일회용 코드: %s", last[max(0, len(last)-900):])
			}
		})
	}
}

// The interactive shell can report what it printed past the tools: not with secrets around.
func TestInteractiveShellReportsNoSecrets(t *testing.T) {
	opened := 0
	shell := actool.Build(actool.Spec{Name: "shell_open", Schema: map[string]any{"type": "object"}, Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		opened++
		return actool.Text("longer-pass-1"), nil
	}})
	guarded := hideTestAccountSecrets([]actool.CoreTool{shell}, []TestAccount{{ID: 3, Password: "longer-pass-1"}})[0]
	for in, want := range map[string]string{
		`{}`: "[시험 계정 3의 비밀번호]", `{"mode":"interactive"}`: "[시험 계정 3의 비밀번호]", `{"mode":"dispatch"}`: "shell_read", `{"mode":"monitor","watch":["x"]}`: "shell_read",
	} {
		if res, err := guarded.Call(t.Context(), json.RawMessage(in), nil); err != nil || !strings.Contains(res.Flatten(), want) {
			t.Errorf("%s: %s %v", in, res.Flatten(), err)
		}
	}
	if opened != 2 {
		t.Errorf("%d번 열렸습니다", opened)
	}
}

// Only what is surely text, and only in the folder of the run.
func TestSecretsLeaveTheFilesOfARun(t *testing.T) {
	const password, name = "longer-pass-1", "[시험 계정 3의 비밀번호]"
	dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "other.txt")
	files := map[string][2]string{
		"login.sh":           {"#!/bin/sh\ncurl -d p=" + password + " x\n", "#!/bin/sh\ncurl -d p=" + name + " x\n"},
		"cmd-output/one.txt": {"a " + password + " b " + password, "a " + name + " b " + name},
		"clean.txt":          {"nothing here", "nothing here"},
		"state.db":           {"SQLite\x00" + password, "SQLite\x00" + password},
	}
	for file, text := range files {
		path := filepath.Join(dir, file)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(text[0]), 0o750)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(os.WriteFile(outside, []byte(password), 0o600), os.Symlink(outside, filepath.Join(dir, "link.txt")), os.Symlink(filepath.Dir(outside), filepath.Join(dir, "folder"))); err != nil {
		t.Fatal(err)
	}
	untouched, err := os.Stat(filepath.Join(dir, "clean.txt"))
	if err != nil {
		t.Fatal(err)
	}
	hideTestAccountFiles(dir, []TestAccount{{ID: 3, Password: password}})
	for file, text := range files {
		if got, err := os.ReadFile(filepath.Join(dir, file)); err != nil || string(got) != text[1] {
			t.Errorf("%s = %q, %v", file, got, err)
		}
	}
	if info, err := os.Stat(filepath.Join(dir, "login.sh")); err != nil || info.Mode().Perm() != 0o750 {
		t.Errorf("실행 권한이 바뀌었습니다: %v %v", info, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "clean.txt")); err != nil || !info.ModTime().Equal(untouched.ModTime()) {
		t.Errorf("비밀이 없는 파일을 다시 썼습니다: %v", err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != password {
		t.Errorf("폴더 밖의 파일을 고쳤습니다: %q %v", got, err)
	}
}

// An ordinary word stands in too many pages to be hidden.
func TestPlainPasswordsStayInToolOutput(t *testing.T) {
	const page = `<input name="password" value="Summer"> admin 12345 longer-pass-1`
	hide := func(passwords ...string) string {
		var accounts []TestAccount
		for i, p := range passwords {
			accounts = append(accounts, TestAccount{ID: int64(i + 1), Password: p})
		}
		if r := testAccountSecrets(accounts); r != nil {
			return r.Replace(page)
		}
		return page
	}
	if got := hide("password", "admin", "12345", ""); got != page {
		t.Error(got)
	}
	if got := hide("password", "longer-pass-1"); got != strings.Replace(page, "longer-pass-1", "[시험 계정 2의 비밀번호]", 1) {
		t.Error(got)
	}
}

func TestNoAccountsSayNothing(t *testing.T) {
	if testAccountBlock(nil)+testAccountPlanBlock(nil) != "" || testAccountSecrets(nil) != nil || testAccountEnv(nil) != nil || testAccountTools([]TestAccount{{ID: 1}}) != nil {
		t.Fatal("계정이 없으면 아무것도 덧붙이지 않아야 합니다")
	}
}

// The same cases as web/src/lib/test-account.test.mjs: the form warns by this rule.
func TestHidesPassword(t *testing.T) {
	for password, want := range map[string]bool{
		"": false, "short-1": false, "onlyletters": false, "비밀번호는글자뿐": false,
		"longer-1": true, "12345678": true, "letters1": true, "비번12": true,
	} {
		if HidesPassword(password) != want {
			t.Errorf("%q: %v", password, !want)
		}
	}
}
