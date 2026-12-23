package config

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A command started after HideSecrets sees no credentials, while the app still does.
func TestHiddenSecretsDoNotReachChildProcesses(t *testing.T) {
	const dsn = "postgres://artex:hidden-password@db/artex"
	t.Setenv("ARTEX_PG_DSN", dsn)
	t.Setenv("OPENAI_API_KEY", "hidden-key")
	t.Setenv("ARTEX_LLM_MODEL", "visible-model")
	t.Cleanup(func() { hidden = map[string]string{} })
	HideSecrets()

	out, err := exec.Command("env").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "hidden-") || !strings.Contains(string(out), "visible-model") {
		t.Errorf("environment of a child process:\n%s", out)
	}
	if got, _, err := PostgresDSN(); err != nil || got != dsn {
		t.Errorf("the app lost its database setting: %q (%v)", got, err)
	}
	if Secret("OPENAI_API_KEY") != "hidden-key" {
		t.Error("the app lost its model key")
	}
	// A value set later wins, so a restart with a new setting is not masked.
	os.Setenv("OPENAI_API_KEY", "newer")
	if Secret("OPENAI_API_KEY") != "newer" {
		t.Error("a variable set later must win")
	}
}
