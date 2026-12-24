package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/cvecheck"
	"github.com/Autumn-27/artex/server"
)

// 서버의 명령줄 도구.
//
//	artex remote-access list
//	artex remote-access add <주소 또는 대역> [-note 메모] [-hours 시간]
//	artex remote-access remove <주소 또는 대역>
//	artex auth reset-password        새 비밀번호를 표준 입력으로 받는다
//	artex cve add -task <작업 번호> -target <대상> [-version 버전] [-note 고친 내용] [-db-updated 시각]
//	                                 취약점 점검 결과(Trivy JSON)를 표준 입력으로 받는다
//	artex logs connect               로그 연결 하나를 JSON 으로 표준 입력에서 받아 등록한다
//
// 같은 기기에서 떠 있는 서버에 요청을 보낸다. 화면을 열 수 없을 때 쓰는 것이라 로그인하지 않고, 서명 키
// 파일로 만든 1분짜리 token 을 쓴다(server/auth_cli.go). 컨테이너로 띄웠다면 컨테이너 안에서 실행한다.
// scripts/remote-access-allow.sh, scripts/local-reset-password.sh, scripts/cve-check.sh, scripts/opensearch-start.sh 가 그렇게 부른다.

const cliDefaultURL = "http://127.0.0.1:8787"

func isCLICommand(name string) bool {
	return name == "remote-access" || name == "auth" || name == "cve" || name == "logs"
}

type cliEntry struct {
	CIDR      string     `json:"cidr"`
	Note      string     `json:"note"`
	Expires   *time.Time `json:"expires,omitempty"`
	ExpiresIn int64      `json:"expires_in,omitempty"`
	Internal  bool       `json:"internal,omitempty"`
}

const cliMaxReport = 40 << 20

// cliCVECheck 는 넣은 점검과 그 앞 점검의 비교다(server/cve_checks.go).
type cliCVECheck struct {
	Target   string         `json:"target"`
	Number   int            `json:"number"`
	Previous *int           `json:"previous_total"`
	Round    cvecheck.Round `json:"round"`
}

func (c cliCVECheck) summary() string {
	var b strings.Builder
	round := c.Round
	fmt.Fprintf(&b, "%s %d회차", c.Target, c.Number)
	if round.Version != "" {
		fmt.Fprintf(&b, " (%s)", round.Version)
	}
	fmt.Fprintf(&b, ": 알려진 취약점 %d건", round.Total)
	if c.Previous != nil {
		fmt.Fprintf(&b, ", 지난 점검 %d건", *c.Previous)
	}
	fmt.Fprintf(&b, " · 패키지 %d개 확인\n", round.Packages)
	names := map[string]string{"critical": "심각", "high": "높음", "medium": "중간", "low": "낮음", "unknown": "미평가"}
	levels := []string{}
	for _, level := range cvecheck.Severities {
		if n := round.Severity[level]; n > 0 {
			levels = append(levels, fmt.Sprintf("%s %d", names[level], n))
		}
	}
	if len(levels) > 0 {
		fmt.Fprintf(&b, "  %s\n", strings.Join(levels, " · "))
	}
	if c.Previous != nil {
		fixed, change := 0, 0
		for _, g := range round.Gone {
			if g.Reason == cvecheck.GoneFixed {
				fixed++
			}
		}
		for _, n := range round.New {
			if n.Reason == cvecheck.NewChange {
				change++
			}
		}
		fmt.Fprintf(&b, "  고쳐서 없어짐 %d · 고치면서 새로 들어옴 %d\n", fixed, change)
		if withdrawn, advisory := len(round.Gone)-fixed, len(round.New)-change; withdrawn+advisory > 0 {
			fmt.Fprintf(&b, "  프로그램은 그대로인데 권고가 바뀜: 빠짐 %d · 새로 나옴 %d\n", withdrawn, advisory)
		}
	}
	return b.String()
}

type cliClient struct {
	base  string
	token string
	http  *http.Client
}

func newCLIClient() (*cliClient, error) {
	token, err := server.SignCLIToken(config.KeyDir())
	if err != nil {
		return nil, fmt.Errorf("서명 키를 읽지 못했습니다: %w", err)
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("ARTEX_CLI_URL")), "/")
	if base == "" {
		base = cliDefaultURL
	}
	return &cliClient{base: base, token: token, http: &http.Client{Timeout: time.Minute}}, nil
}

// do 는 요청을 보내고 응답을 out 에 푼다. 서버가 돌려준 오류 글을 그대로 오류로 만든다.
func (c *cliClient) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("서버에 닿지 못했습니다(%s). 서버가 떠 있는지 확인하세요: %w", c.base, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		var fail struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &fail) == nil && fail.Error != "" {
			return errors.New(fail.Error)
		}
		return fmt.Errorf("서버가 %d 를 돌려줬습니다", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// connectLogs 는 로그 연결을 등록한다. 같은 주소나 이름의 연결이 이미 있으면 사용자가 손본 것일 수 있으므로
// 건드리지 않는다.
func (c *cliClient) connectLogs(raw []byte) (string, error) {
	type source struct {
		Name   string `json:"name"`
		Config struct {
			BaseURL string `json:"base_url"`
		} `json:"config"`
	}
	var want source
	if json.Unmarshal(raw, &want) != nil || want.Name == "" || want.Config.BaseURL == "" {
		return "", errors.New("표준 입력이 로그 연결 JSON 이 아닙니다")
	}
	var have struct {
		Sources []source `json:"sources"`
	}
	if err := c.do(http.MethodGet, "/api/purple/sources", nil, &have); err != nil {
		return "", err
	}
	for _, s := range have.Sources {
		if s.Name == want.Name || strings.TrimRight(s.Config.BaseURL, "/") == strings.TrimRight(want.Config.BaseURL, "/") {
			return fmt.Sprintf("로그 연결 「%s」 이(가) 이미 있어 그대로 두었습니다.", s.Name), nil
		}
	}
	if err := c.do(http.MethodPost, "/api/purple/sources", json.RawMessage(raw), nil); err != nil {
		return "", err
	}
	return fmt.Sprintf("로그 연결 「%s」 을(를) 등록했습니다.", want.Name), nil
}

func (c *cliClient) entries() ([]cliEntry, error) {
	var state struct {
		Entries []cliEntry `json:"entries"`
	}
	err := c.do(http.MethodGet, "/api/remote-access", nil, &state)
	return state.Entries, err
}

func (c *cliClient) save(entries []cliEntry) error {
	for i := range entries {
		entries[i].Internal = false
	}
	return c.do(http.MethodPut, "/api/remote-access", map[string]any{"entries": entries}, nil)
}

// cliPrefix 는 입력을 서버가 저장하는 표기로 바꾼다. 형식 검사는 서버가 하므로 여기서는 비교에만 쓴다.
func cliPrefix(raw string) string {
	raw = strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(raw); err == nil {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()).String()
	}
	return raw
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(stderr, "오류:", err)
		return 1
	}
	usage := func() int {
		fmt.Fprintln(stderr, `사용법:
  artex remote-access list
  artex remote-access add <주소 또는 대역> [-note 메모] [-hours 시간]
  artex remote-access remove <주소 또는 대역>
  artex auth reset-password        새 비밀번호를 표준 입력으로 받습니다
  artex cve add -task <작업 번호> -target <대상> [-version 버전] [-note 고친 내용] [-db-updated 시각]
                                   취약점 점검 결과(Trivy JSON)를 표준 입력으로 받습니다
  artex logs connect               로그 연결(JSON)을 표준 입력으로 받습니다. 같은 주소의 연결이 있으면 그대로 둡니다`)
		return 2
	}
	if len(args) < 2 {
		return usage()
	}
	client, err := newCLIClient()
	if err != nil {
		return fail(err)
	}
	switch args[0] + " " + args[1] {
	case "remote-access list":
		entries, err := client.entries()
		if err != nil {
			return fail(err)
		}
		if len(entries) == 0 {
			fmt.Fprintln(stdout, "허용 목록이 비어 있습니다.")
			return 0
		}
		for _, e := range entries {
			line := e.CIDR
			if e.Note != "" {
				line += "\t" + e.Note
			}
			if e.Expires != nil {
				line += "\t" + e.Expires.Local().Format("2006-01-02 15:04 MST") + " 까지"
			}
			if e.Internal {
				line += "\t[Docker 내부 주소: 모든 기기 통과]"
			}
			fmt.Fprintln(stdout, line)
		}
		return 0
	case "remote-access add":
		// 주소를 먼저 쓰고 옵션을 뒤에 써도 되게 한다.
		rest := args[2:]
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return usage()
		}
		target := rest[0]
		fs := flag.NewFlagSet("remote-access add", flag.ContinueOnError)
		fs.SetOutput(stderr)
		note := fs.String("note", "", "메모")
		hours := fs.Float64("hours", 0, "이 시간이 지나면 목록에서 지웁니다(0 이면 계속 허용)")
		if err := fs.Parse(rest[1:]); err != nil || fs.NArg() > 0 || *hours < 0 {
			return usage()
		}
		entries, err := client.entries()
		if err != nil {
			return fail(err)
		}
		want := cliPrefix(target)
		kept := entries[:0]
		for _, e := range entries {
			if e.CIDR != want {
				kept = append(kept, e)
			}
		}
		kept = append(kept, cliEntry{CIDR: target, Note: *note, ExpiresIn: int64(*hours * 3600)})
		if err := client.save(kept); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "허용했습니다: %s\n", want)
		if after, err := client.entries(); err == nil {
			for _, e := range after {
				if e.CIDR == want && e.Internal {
					fmt.Fprintln(stdout, "주의: 이 범위에 Docker 내부 주소가 들어 있습니다. 접속 포트에 닿는 모든 기기가 통과할 수 있습니다.")
				}
			}
		}
		return 0
	case "remote-access remove":
		if len(args) != 3 {
			return usage()
		}
		entries, err := client.entries()
		if err != nil {
			return fail(err)
		}
		want := cliPrefix(args[2])
		kept := entries[:0]
		for _, e := range entries {
			if e.CIDR != want {
				kept = append(kept, e)
			}
		}
		if len(kept) == len(entries) {
			return fail(fmt.Errorf("목록에 없는 주소입니다: %s", want))
		}
		if err := client.save(kept); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "지웠습니다: %s\n", want)
		return 0
	case "auth reset-password":
		raw, err := io.ReadAll(io.LimitReader(stdin, 4096))
		if err != nil {
			return fail(err)
		}
		password := strings.TrimRight(string(raw), "\r\n")
		if password == "" {
			return fail(errors.New("새 비밀번호를 표준 입력으로 넣어 주세요"))
		}
		var out struct {
			Revoked bool `json:"sessions_revoked"`
		}
		if err := client.do(http.MethodPost, "/api/auth/cli-reset", map[string]string{"password": password}, &out); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "비밀번호를 다시 정했습니다. 사용자 이름 ARTEX 와 새 비밀번호로 로그인하세요.")
		if out.Revoked {
			fmt.Fprintln(stdout, "모든 기기의 로그인을 끊었습니다.")
		} else {
			fmt.Fprintln(stdout, "주의: 예전 로그인을 끊지 못했습니다. 화면의 「모든 기기에서 로그아웃」을 눌러 주세요.")
		}
		return 0
	case "cve add":
		fs := flag.NewFlagSet("cve add", flag.ContinueOnError)
		fs.SetOutput(stderr)
		task := fs.Int64("task", 0, "작업 번호")
		target := fs.String("target", "", "점검한 프로그램의 이름")
		version := fs.String("version", "", "점검한 버전")
		note := fs.String("note", "", "지난 점검 뒤에 고친 내용")
		dbUpdated := fs.String("db-updated", "", "취약점 DB 를 갱신한 시각(RFC 3339)")
		if err := fs.Parse(args[2:]); err != nil || fs.NArg() > 0 || *task <= 0 || strings.TrimSpace(*target) == "" {
			return usage()
		}
		report, err := io.ReadAll(io.LimitReader(stdin, cliMaxReport+1))
		if err != nil {
			return fail(err)
		}
		if len(report) > cliMaxReport || !json.Valid(report) {
			return fail(errors.New("표준 입력이 JSON 점검 결과가 아니거나 너무 큽니다"))
		}
		in := map[string]any{"target": *target, "version": *version, "note": *note, "report": json.RawMessage(report)}
		if at, err := time.Parse(time.RFC3339Nano, *dbUpdated); err == nil {
			in["db_updated_at"] = at
		}
		var out cliCVECheck
		if err := client.do(http.MethodPost, fmt.Sprintf("/api/tasks/%d/cve-checks", *task), in, &out); err != nil {
			return fail(err)
		}
		fmt.Fprint(stdout, out.summary())
		return 0
	case "logs connect":
		if len(args) != 2 {
			return usage()
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, 64<<10))
		if err != nil {
			return fail(err)
		}
		message, err := client.connectLogs(raw)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, message)
		return 0
	}
	return usage()
}
