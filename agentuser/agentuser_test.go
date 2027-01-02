package agentuser

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFilesOfOneUserBecomeReadable(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "jwt.key")
	skills := filepath.Join(t.TempDir(), "skills")
	scripts := filepath.Join(skills, "web-recon", "scripts")
	if err := os.MkdirAll(scripts, 0o700); err != nil {
		t.Fatal(err)
	}
	guide, run := filepath.Join(skills, "web-recon", "SKILL.md"), filepath.Join(scripts, "run.sh")
	for path, mode := range map[string]os.FileMode{secret: 0o600, guide: 0o600, run: 0o700} {
		if err := os.WriteFile(path, nil, mode); err != nil {
			t.Fatal(err)
		}
	}
	// Whoever can write a skill must not get at a file of the app this way.
	if err := os.Symlink(secret, filepath.Join(scripts, "a-link")); err != nil {
		t.Fatal(err)
	}
	if err := letRead(skills); err != nil {
		t.Error(err)
	}
	for path, want := range map[string]os.FileMode{
		skills: 0o755, filepath.Dir(scripts): 0o755, scripts: 0o755, guide: 0o644, run: 0o755, secret: 0o600,
	} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", path, info.Mode().Perm(), err, want)
		}
	}
}
