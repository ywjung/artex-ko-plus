package db

import (
	"database/sql"
	"errors"
)

// Settings is a tiny key-value store for global app config the UI toggles at
// runtime (e.g. traffic_capture). Missing keys fall back to caller defaults.

// GetSetting returns the stored value and ok=false when the key is unset.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	err = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		d.unreadSettings.Add(1)
		return "", false, err
	}
	return value, true, nil
}

// ErrSettingsUnread is what SettingsRead answers when a setting could not be read.
var ErrSettingsUnread = errors.New("저장된 설정을 읽지 못했습니다")

// SettingsRead runs read and fails when a setting could not be read meanwhile. GetBool and
// the like then answer with their default, which suits a running agent but not a form: it
// would show the defaults as what is stored, and saving it would store them.
func (d *DB) SettingsRead(read func()) error {
	before := d.unreadSettings.Load()
	read()
	if d.unreadSettings.Load() != before {
		return ErrSettingsUnread
	}
	return nil
}

// SetSetting upserts a setting value.
func (d *DB) SetSetting(key, value string) error {
	_, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// InitSetting stores the value of a setting that has none yet, and reports whether it
// did. It decides and writes in one step: what was read before may be out of date.
func (d *DB) InitSetting(key, value string) (bool, error) {
	res, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()
WHERE settings.value = '' AND EXCLUDED.value <> ''`, key, value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (d *DB) GetBool(key string, def bool) bool {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (d *DB) SetBool(key string, val bool) error {
	if val {
		return d.SetSetting(key, "true")
	}
	return d.SetSetting(key, "false")
}
