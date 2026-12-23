package config

import (
	"os"
	"sync"
)

// secretEnv names the environment variables that hold credentials. A child process
// inherits the environment of the app, and agents decide what most of them run.
var secretEnv = []string{
	"ARTEX_PG_DSN",
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"BEDROCK_API_KEY",
	"AWS_BEARER_TOKEN_BEDROCK",
	"ORCAROUTER_API_KEY",
	"ARTEX_OLLAMA_REMOTE_TOKEN",
	"ARTEX_LLM_PROXY", // may carry a user name and password
}

var (
	hiddenMu sync.RWMutex
	hidden   = map[string]string{}
)

// HideSecrets moves the credentials out of the environment, so that no command
// started later inherits them. Secret still returns them.
func HideSecrets() {
	hiddenMu.Lock()
	defer hiddenMu.Unlock()
	for _, name := range secretEnv {
		if v, ok := os.LookupEnv(name); ok {
			hidden[name] = v
			_ = os.Unsetenv(name)
		}
	}
}

// Secret is os.Getenv for a variable that HideSecrets may have moved.
func Secret(name string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	hiddenMu.RLock()
	defer hiddenMu.RUnlock()
	return hidden[name]
}
