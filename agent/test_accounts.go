package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/agentuser"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// Accounts of the target that the user gave a task to sign in with. The model is told
// who they are and never their secrets: a password reaches the commands it runs as an
// environment variable, and a one-time code is worked out here when it asks for one.

// TestAccount is one of them.
type TestAccount struct {
	ID       int64
	Label    string
	LoginURL string
	Username string
	Note     string
	Password string
	TOTP     []byte // the key its one-time codes come from; empty: it has none
}

// passwordVar is short and plain: models copy it into their commands by hand.
func (a TestAccount) passwordVar() string {
	return "ACCOUNT_" + strconv.FormatInt(a.ID, 10) + "_PASSWORD"
}

func testAccountEnv(accounts []TestAccount) []string {
	var env []string
	for _, a := range accounts {
		if a.Password != "" {
			env = append(env, a.passwordVar()+"="+a.Password)
		}
	}
	return env
}

// HidesPassword tells whether a password can be kept out of the tools' answers. A short or
// plain word cannot: it would be replaced wherever a page happens to use it. The account
// form says so with the same rule (web/src/lib/test-account.ts).
func HidesPassword(password string) bool {
	return len(password) >= 8 && strings.ContainsFunc(password, func(r rune) bool { return !unicode.IsLetter(r) })
}

// testAccountSecrets finds what the accounts keep secret, as it is and as JSON, forms and
// addresses write it, and puts a name in its place.
func testAccountSecrets(accounts []TestAccount) *strings.Replacer {
	var pairs []string
	for _, a := range accounts {
		if len(a.TOTP) > 0 {
			key := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(a.TOTP)
			name := fmt.Sprintf("[시험 계정 %d의 2단계 키]", a.ID)
			pairs = append(pairs, key, name, strings.ToLower(key), name)
		}
		if !HidesPassword(a.Password) {
			continue
		}
		var asJSON strings.Builder
		enc := json.NewEncoder(&asJSON)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(a.Password)
		name := fmt.Sprintf("[시험 계정 %d의 비밀번호]", a.ID)
		inJSON := asJSON.String()
		for _, form := range []string{a.Password, inJSON[1 : len(inJSON)-2], url.QueryEscape(a.Password), url.PathEscape(a.Password)} {
			pairs = append(pairs, form, name)
		}
	}
	if pairs == nil {
		return nil
	}
	return strings.NewReplacer(pairs...)
}

// hideTestAccountSecrets keeps the secrets out of what the tools answer, and with it out
// of the model's context and the records: a command can print them, and so can a target.
func hideTestAccountSecrets(tools []actool.CoreTool, accounts []TestAccount) []actool.CoreTool {
	secrets := testAccountSecrets(accounts)
	if secrets == nil {
		return tools
	}
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		out[i] = secretHidingTool{t, secrets}
	}
	return out
}

// withheldTools are tools that the SDK adds itself and that would get past the app.
// Monitor runs a command under a name that neither the block list nor the approval rules
// know, and without the environment that leads it to the recording proxy; Bash does the
// same in the background. With test accounts it is TaskOutput too, whose answers nothing
// here can change: the output of such a command, which Read shows as well.
func withheldTools(accounts []TestAccount) []string {
	if testAccountSecrets(accounts) == nil {
		return []string{"Monitor"}
	}
	return []string{"Monitor", "TaskOutput"}
}

// What Bash says about a command in the background.
var useTaskOutput = regexp.MustCompile(`Use TaskOutput\{task_id:"[^"]*"\}(?: or Read)? to read`)

type secretHidingTool struct {
	actool.CoreTool
	secrets *strings.Replacer
}

func (t secretHidingTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.Name() == "shell_open" {
		var args struct {
			Mode string `json:"mode"`
		}
		if _ = json.Unmarshal(in, &args); args.Mode == "dispatch" || args.Mode == "monitor" {
			// These report what the program printed past this tool.
			return actool.Errorf("시험 계정이 있는 작업에서는 mode 를 interactive 나 hands-free 로 여세요. 출력은 shell_read 로 읽습니다"), nil
		}
	}
	res, err := t.CoreTool.Call(ctx, in, tc)
	for i := range res.Content {
		res.Content[i].Text = t.secrets.Replace(res.Content[i].Text)
		if t.Name() == "Bash" {
			res.Content[i].Text = useTaskOutput.ReplaceAllString(res.Content[i].Text, "Use Read to read")
		}
	}
	if err != nil {
		if shown := t.secrets.Replace(err.Error()); shown != err.Error() {
			err = errors.New(shown)
		}
	}
	return res, err
}

// hideTestAccountFiles does the same to the text files a finished run leaves in its folder:
// they are shown, archived and backed up. A script or a request body may hold a password
// that the agent wrote out in spite of its instructions.
func hideTestAccountFiles(dir string, accounts []TestAccount) {
	secrets := testAccountSecrets(accounts)
	if secrets == nil {
		return
	}
	var errs []error
	// With the rights of the agent, whose files they are: a link leads it nowhere new.
	agentuser.As(func() {
		root, err := os.OpenRoot(dir)
		if err != nil {
			errs = append(errs, err)
			return
		}
		defer root.Close()
		_ = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.Type().IsRegular() {
				err = hideInFile(root, path, secrets)
			}
			if err != nil {
				errs = append(errs, err)
			}
			return nil // the others are still worth it
		})
	})
	if len(errs) > 0 {
		log.Printf("[test-accounts] %s: %d개 파일에서 비밀 값을 확인하지 못했습니다: %v", dir, len(errs), errs[0])
	}
}

const maxHiddenFile = 64 << 20

func hideInFile(root *os.Root, path string, secrets *strings.Replacer) error {
	info, err := root.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() > maxHiddenFile {
		return fmt.Errorf("%s: %d바이트라 너무 큽니다", path, info.Size())
	}
	data, err := root.ReadFile(path)
	if err != nil {
		return err
	}
	// Another length would break a database or an archive.
	if bytes.IndexByte(data, 0) >= 0 {
		return nil
	}
	shown := secrets.Replace(string(data))
	if shown == string(data) {
		return nil
	}
	return root.WriteFile(path, []byte(shown), info.Mode().Perm())
}

const testAccountCodeTool = "test_account_code"

// testAccountList names the accounts, for every agent that plans or uses them.
func testAccountList(accounts []TestAccount) string {
	var b strings.Builder
	for _, a := range accounts {
		fmt.Fprintf(&b, "\n- 계정 %d 「%s」 아이디: %s", a.ID, a.Label, a.Username)
		if a.LoginURL != "" {
			b.WriteString(" / 로그인 주소: " + a.LoginURL)
		}
		if a.Note != "" {
			b.WriteString(" / 메모: " + a.Note)
		}
	}
	return b.String()
}

const testAccountPlan = "로그인한 뒤에만 보이는 기능도 시험 범위입니다(허가 범위와 제약은 그대로 지킵니다). 계정이 둘 이상이면 한 계정의 자료와 기능을 다른 계정으로 읽거나 바꿀 수 있는지 확인하세요."

// testAccountPlanBlock is for the agents that decide what to test and sign in nowhere.
func testAccountPlanBlock(accounts []TestAccount) string {
	if len(accounts) == 0 {
		return ""
	}
	return "\n\n【시험 계정】 사용자가 이 작업에 준 계정이며, 실행자(worker)가 비밀번호를 받아 로그인할 수 있습니다. " + testAccountPlan + testAccountList(accounts)
}

// testAccountBlock is for the agents that sign in.
func testAccountBlock(accounts []TestAccount) string {
	if len(accounts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【시험 계정】 사용자가 이 작업에 준 계정입니다. 로그인이 필요하면 이 계정만 쓰세요. " + testAccountPlan)
	b.WriteString(testAccountList(accounts))
	b.WriteString("\n로그인하는 방법:")
	example := ""
	for _, a := range accounts {
		fmt.Fprintf(&b, "\n- 계정 %d: ", a.ID)
		if a.Password != "" {
			example = cmp.Or(example, a.passwordVar())
			b.WriteString("비밀번호는 셸 환경 변수 $" + a.passwordVar())
		} else {
			b.WriteString("비밀번호 없음")
		}
		if len(a.TOTP) > 0 {
			fmt.Fprintf(&b, ", 일회용 코드는 %s(account_id=%d)", testAccountCodeTool, a.ID)
		}
	}
	if example != "" {
		// ${name:?} stops at a mistyped name, which would otherwise be sent as an empty password.
		fmt.Fprintf(&b, "\n비밀번호는 Bash 명령 안에서 위 변수 이름으로만 쓰세요. 이름을 틀리면 바로 알 수 있게 ${이름:?} 꼴로 씁니다. 항목 이름은 대상에 맞추세요."+
			"\n  폼 로그인: curl --data-urlencode \"password=${%[1]s:?}\" …"+
			"\n  JSON 로그인: jq -nc --arg p \"${%[1]s:?}\" '{email:\"아이디\",password:$p}' | curl -H 'Content-Type: application/json' --data @- …", example)
	}
	b.WriteString("\n브라우저가 필요하면 Bash에서 NODE_PATH=$(npm root -g) node 로 playwright 스크립트를 실행하고 process.env 에서 읽으세요. 브라우저 도구에 비밀번호를 직접 적지 마세요. 값이나 값이 든 요청 본문을 화면에 출력하거나 파일에 저장하지 말고(도구 출력에서는 [시험 계정 …의 비밀번호]처럼 가려집니다. 대상의 응답에서 그렇게 보이면 대상이 비밀 값을 되돌려 준 것이니 그 사실을 기록하세요. 파일에 적은 값도 실행이 끝나면 그렇게 바뀌어 다시 쓸 수 없습니다), record_fact·report_finding·재검증 증거에는 계정 이름만 적으세요. 이 계정의 비밀번호, 이메일, 2단계 인증을 바꾸거나 계정을 지우지 마세요. 로그인이 안 되면 다른 비밀번호를 추측하지 말고 무엇이 막혔는지 기록하세요.")
	return b.String()
}

type testAccountsKey struct{}

// WithTestAccounts hands the accounts to a chat agent's run (ChatAgent.Chat).
func WithTestAccounts(ctx context.Context, accounts []TestAccount) context.Context {
	return context.WithValue(ctx, testAccountsKey{}, accounts)
}

func testAccountsFrom(ctx context.Context) []TestAccount {
	accounts, _ := ctx.Value(testAccountsKey{}).([]TestAccount)
	return accounts
}

// testAccountTools is the tool that gives a one-time code, when an account has them.
func testAccountTools(accounts []TestAccount) []actool.CoreTool {
	if !slices.ContainsFunc(accounts, func(a TestAccount) bool { return len(a.TOTP) > 0 }) {
		return nil
	}
	return []actool.CoreTool{actool.Build(actool.Spec{
		Name:        testAccountCodeTool,
		Description: "시험 계정의 2단계 인증 일회용 코드(6자리)를 돌려줍니다. 코드는 valid_seconds 초 동안만 맞으므로 로그인 직전에 부르세요. 한 번 쓴 코드를 대상이 거절하면 그 시간이 지난 뒤 다시 부르세요.",
		Schema: map[string]any{"type": "object", "additionalProperties": false, "required": []string{"account_id"},
			"properties": map[string]any{"account_id": map[string]any{"type": "integer", "description": "시험 계정 번호"}}},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				AccountID json.RawMessage `json:"account_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("account_id 에 시험 계정 번호를 적으세요"), nil
			}
			id := pid(args.AccountID)
			for _, a := range accounts {
				if a.ID != id || len(a.TOTP) == 0 {
					continue
				}
				now := time.Now()
				left := totpPeriod - now.Unix()%totpPeriod
				// Too little time to use it: the next one.
				if left < 5 {
					select {
					case <-ctx.Done():
						return actool.Errorf("중지되었습니다"), nil
					case <-time.After(time.Duration(left) * time.Second):
					}
					now, left = now.Add(time.Duration(left)*time.Second), totpPeriod
				}
				return jsonResult(map[string]any{"code": totpCode(a.TOTP, now), "valid_seconds": left})
			}
			return actool.Errorf("일회용 코드를 쓰는 시험 계정이 아닙니다"), nil
		},
	})}
}

const totpPeriod = 30

// totpCode is the six-digit code of RFC 6238 with SHA-1 and 30 seconds, what
// authenticator apps use.
func totpCode(key []byte, at time.Time) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix()/totpPeriod))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	at4 := sum[len(sum)-1] & 0xf
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at4:])&0x7fffffff)%1_000_000)
}

// ErrTOTPSecret says what may be given for one-time codes.
var ErrTOTPSecret = errors.New("2단계 인증 키는 인증 앱에 등록할 때 나오는 문자 키나 otpauth://totp/ 주소여야 합니다. 6자리·30초·SHA-1 방식만 됩니다")

// ParseTOTPSecret reads the key an authenticator app is set up with: its letters, with or
// without spaces, or the address its QR code holds.
func ParseTOTPSecret(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(strings.ToLower(text), "otpauth:") {
		u, err := url.Parse(text)
		if err != nil || !strings.EqualFold(u.Host, "totp") {
			return nil, ErrTOTPSecret
		}
		q := u.Query()
		for name, only := range map[string]string{"algorithm": "SHA1", "digits": "6", "period": "30"} {
			if got := q.Get(name); got != "" && !strings.EqualFold(got, only) {
				return nil, ErrTOTPSecret
			}
		}
		text = q.Get("secret")
	}
	text = strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimRight(text, "=")))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	if err != nil || len(key) < 8 {
		return nil, ErrTOTPSecret
	}
	return key, nil
}
