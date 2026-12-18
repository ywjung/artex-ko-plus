package db

import (
	"regexp"
	"testing"
)

var hanChars = regexp.MustCompile(`[\x{3400}-\x{9fff}\x{f900}-\x{faff}]`)

// 이전 버전이 시드해 둔 중국어 기본값이 남은 DB 를 흉내 낸 뒤, 마이그레이션이 손대지 않은 행만
// 한국어로 바꾸고 사용자가 수정한 값은 그대로 두는지 확인한다.
func TestLocalizeLegacyDefaultsKo(t *testing.T) {
	d := defensiveDB(t)
	if len(koLegacyInterceptRules) == 0 || len(koLegacyAssetRuleNotes) == 0 {
		t.Fatal("migration tables are empty")
	}
	for _, r := range koLegacyInterceptRules {
		if hanChars.MatchString(r.newName + r.newMessage) {
			t.Fatalf("new value still contains Han characters: %q / %q", r.newName, r.newMessage)
		}
	}

	legacy := koLegacyInterceptRules[0]
	var untouched, edited int64
	if err := d.QueryRow(`INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message)
VALUES ($1, false, 1, 'tool_input', 'string', 'ko-migration-untouched', 'deny', $2) RETURNING id`,
		legacy.oldName, legacy.oldMessage).Scan(&untouched); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message)
VALUES ($1, false, 1, 'tool_input', 'string', 'ko-migration-edited', 'deny', '사용자가 고친 메시지') RETURNING id`,
		legacy.oldName).Scan(&edited); err != nil {
		t.Fatal(err)
	}
	var asset int64
	note := koLegacyAssetRuleNotes[0]
	if err := d.QueryRow(`INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (false, 'exact_domain', 'ko-migration.example', $1, true) RETURNING id`, note[0]).Scan(&asset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.Exec(`DELETE FROM intercept_rules WHERE id IN ($1, $2)`, untouched, edited)
		d.Exec(`DELETE FROM asset_intercept_rules WHERE id=$1`, asset)
	})

	if err := d.SetSetting(koLegacyDefaultsSetting, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.localizeLegacyDefaultsKo(); err != nil {
		t.Fatal(err)
	}

	var name, message string
	if err := d.QueryRow(`SELECT name, message FROM intercept_rules WHERE id=$1`, untouched).Scan(&name, &message); err != nil {
		t.Fatal(err)
	}
	if name != legacy.newName || message != legacy.newMessage {
		t.Fatalf("untouched rule = %q / %q, want %q / %q", name, message, legacy.newName, legacy.newMessage)
	}
	if err := d.QueryRow(`SELECT name, message FROM intercept_rules WHERE id=$1`, edited).Scan(&name, &message); err != nil {
		t.Fatal(err)
	}
	if name != legacy.newName || message != "사용자가 고친 메시지" {
		t.Fatalf("edited rule = %q / %q; the user's message must be kept", name, message)
	}
	var gotNote string
	if err := d.QueryRow(`SELECT note FROM asset_intercept_rules WHERE id=$1`, asset).Scan(&gotNote); err != nil {
		t.Fatal(err)
	}
	if gotNote != note[1] {
		t.Fatalf("asset note = %q, want %q", gotNote, note[1])
	}
	if v, _, _ := d.GetSetting(koLegacyDefaultsSetting); v != "done" {
		t.Fatalf("setting %s = %q, want done", koLegacyDefaultsSetting, v)
	}
}
