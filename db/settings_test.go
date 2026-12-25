package db

import "testing"

// InitSetting never replaces a value, also when somebody else was faster.
func TestInitSettingKeepsAValue(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	const key = "test.init_setting"
	clean := func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key) }
	clean()
	defer clean()
	for i, step := range []struct {
		set  string
		done bool
		want string
	}{{"", true, ""}, {"first", true, "first"}, {"second", false, "first"}, {"", false, "first"}} {
		done, err := d.InitSetting(key, step.set)
		got, _, _ := d.GetSetting(key)
		if err != nil || done != step.done || got != step.want {
			t.Errorf("step %d: %v %q %v", i, done, got, err)
		}
	}
}
