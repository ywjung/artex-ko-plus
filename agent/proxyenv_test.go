package agent

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestProxyEnvEmptyIsNil(t *testing.T) {
	if env := proxyEnv("", ""); env != nil {
		t.Fatalf("proxyEnv(\"\", \"\") = %v, want nil (direct)", env)
	}
}

func TestProxyEnvSetsAllProxyForSocks5(t *testing.T) {
	// Capture-off egress path: a socks5 proxy, no MITM CA. ALL_PROXY must be set
	// (curl reads socks5 only from there), and no CA vars should appear.
	env := proxyEnv("socks5://10.0.0.1:1080", "")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "all_proxy="} {
		if !has(want) {
			t.Errorf("proxyEnv missing %s: %v", want, env)
		}
	}
	if has("SSL_CERT_FILE=") || has("CURL_CA_BUNDLE=") {
		t.Errorf("proxyEnv without CA must not inject CA vars: %v", env)
	}
}

func TestProxyEnvInjectsCAWhenRecording(t *testing.T) {
	env := proxyEnv("http://127.0.0.1:8788", "/data/ca.pem")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"SSL_CERT_FILE=", "CURL_CA_BUNDLE=", "REQUESTS_CA_BUNDLE=", "NODE_EXTRA_CA_CERTS="} {
		if !has(want) {
			t.Errorf("proxyEnv with CA missing %s: %v", want, env)
		}
	}
}

// TestFetchesDoNotGoAroundTheProxy: a target that is not reached through the proxy is not
// asked directly. It would see the address that the proxy may be there to hide, and neither
// the rules nor the records would know of it.
func TestFetchesDoNotGoAroundTheProxy(t *testing.T) {
	var direct atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		direct.Add(1)
		fmt.Fprint(w, "from target")
	}))
	defer target.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer broken.Close()
	page := [2]string{"WebFetch", `{"url":"` + target.URL + `/"}`}
	for _, proxy := range []string{broken.URL, ""} {
		set := func(a any) { a.(interface{ SetProxy(addr, caCert string) }).SetProxy(proxy, "") }
		for who, start := range agentRuns(t, func() []TestAccount { return nil }, set) {
			direct.Store(0)
			p := newScriptedAgent(page)
			if err := start(t.Context(), p, t.TempDir()); err != nil {
				t.Fatal(who, err)
			}
			told := (*p.sent)[len(*p.sent)-1]
			if proxy == "" {
				if direct.Load() != 1 || !strings.Contains(told, "from target") {
					t.Errorf("%s, no proxy: %d requests: %s", who, direct.Load(), told)
				}
			} else if direct.Load() != 0 || !strings.Contains(told, "프록시를 거친 요청이 실패") {
				t.Errorf("%s: %d requests went around the proxy: %s", who, direct.Load(), told[max(0, len(told)-400):])
			}
		}
	}
}

// TestFetchesShowTheTask: what the app fetches for a task goes its own way through the
// recording proxy, which knows the task by it. Its password reaches neither the model nor a
// program of the agent.
func TestFetchesShowTheTask(t *testing.T) {
	const secret = "known-to-the-app-alone"
	asked := make(chan string, 10)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r.URL.Host + " " + r.Header.Get("Proxy-Authorization")
		fmt.Fprint(w, "from target")
	}))
	defer proxy.Close()
	set := func(a any) {
		a.(interface{ SetProxy(addr, caCert string) }).SetProxy(proxy.URL, "")
		if a, ok := a.(interface{ SetFetchProxy(addr string) }); ok {
			a.SetFetchProxy(strings.Replace(proxy.URL, "http://", "http://7:"+secret+"@", 1))
		}
	}
	for who, start := range agentRuns(t, func() []TestAccount { return nil }, set) {
		t.Run(who, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "env")
			command, _ := json.Marshal(map[string]string{"command": "env > '" + out + "'"})
			p := newScriptedAgent([2]string{"WebFetch", `{"url":"http://target.test/"}`}, [2]string{"Bash", string(command)})
			if err := start(t.Context(), p, dir); err != nil {
				t.Fatal(err)
			}
			want := "target.test Basic " + base64.StdEncoding.EncodeToString([]byte("7:"+secret))
			if who == "retester" {
				want = "target.test " // a conversation is no task
			}
			select {
			case got := <-asked:
				if got != want {
					t.Errorf("the proxy was asked for %q, want %q", got, want)
				}
			default:
				t.Error("WebFetch did not ask the proxy")
			}
			env, err := os.ReadFile(out)
			if err != nil || !strings.Contains(string(env), "HTTP_PROXY="+proxy.URL+"\n") {
				t.Errorf("a program has no proxy (%v)", err)
			}
			if sent := strings.Join(*p.sent, "\n"); strings.Contains(string(env), secret) || strings.Contains(sent, secret) || !strings.Contains(sent, "from target") {
				t.Error("the password got out, or the answer did not come back")
			}
		})
	}
}
