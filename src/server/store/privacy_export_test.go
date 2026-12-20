package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestPrivacyExportIncludesOwnedRowsAndExcludesAuthenticationMaterial(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "privacy-export", "privacy-export@example.test")
	registerTestPrivacyOwner(t, "privacy_export_assets", "user_id", true)
	statements := []struct {
		query string
		args  []any
	}{
		{query: `CREATE TABLE privacy_export_assets (
			id INTEGER PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id),
			name TEXT NOT NULL,
			upload_path TEXT NOT NULL,
			access_token_hash TEXT NOT NULL
		)`},
		{query: `CREATE TABLE privacy_export_asset_labels (
			id INTEGER PRIMARY KEY,
			asset_id INTEGER NOT NULL REFERENCES privacy_export_assets(id),
			label TEXT NOT NULL
		)`},
		{query: `INSERT INTO user_avatars (user_id, mime_type, original_png, size_256, size_128, size_64, size_32, updated_at)
			VALUES (?, 'image/png', X'89504E47', X'323536', X'313238', X'3634', X'3332', '2026-12-04T00:00:00Z')`, args: []any{account.ID}},
		{query: `INSERT INTO privacy_export_assets (id, user_id, name, upload_path, access_token_hash) VALUES (7, ?, 'avatar', 'avatars/7.png', 'private-hash')`, args: []any{account.ID}},
		{query: `INSERT INTO privacy_export_asset_labels (id, asset_id, label) VALUES (9, 7, 'profile')`},
	}
	for _, statement := range statements {
		if _, err := s.DB().ExecContext(ctx, statement.query, statement.args...); err != nil {
			t.Fatalf("execute setup statement %q: %v", statement.query, err)
		}
	}

	data, err := s.PrivacyExport(ctx, account.ID)
	if err != nil {
		t.Fatalf("PrivacyExport: %v", err)
	}
	var exported struct {
		Format      int                         `json:"format"`
		Profile     map[string]any              `json:"profile"`
		Preferences map[string]any              `json:"preferences"`
		Resources   map[string][]map[string]any `json:"resources"`
	}
	if err := json.Unmarshal(data, &exported); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if exported.Format != 1 || exported.Profile["email"] != account.Email {
		t.Fatalf("export profile = %+v, format %d", exported.Profile, exported.Format)
	}
	if _, ok := exported.Profile["password_hash"]; ok {
		t.Fatal("export contains password hash")
	}
	if exported.Preferences["email_security"] != true {
		t.Fatalf("export preferences omit documented defaults: %+v", exported.Preferences)
	}
	notifications, ok := exported.Preferences["notifications"].(map[string]any)
	if !ok || notifications["webui"] == nil {
		t.Fatalf("export preferences omit notification choices: %+v", exported.Preferences["notifications"])
	}
	assets := exported.Resources["privacy_export_assets"]
	if len(assets) != 1 || assets[0]["name"] != "avatar" || assets[0]["upload_path"] != "avatars/7.png" {
		t.Fatalf("export assets = %+v", assets)
	}
	if _, ok := assets[0]["access_token_hash"]; ok {
		t.Fatal("export contains an access-token hash")
	}
	avatars := exported.Resources["user_avatars"]
	if len(avatars) != 1 || avatars[0]["mime_type"] != "image/png" || avatars[0]["original_png"] != "iVBORw==" {
		t.Fatalf("export avatar bytes = %+v", avatars)
	}
	labels := exported.Resources["privacy_export_asset_labels"]
	if len(labels) != 1 || labels[0]["label"] != "profile" {
		t.Fatalf("export nested owned rows = %+v", labels)
	}
	for _, forbidden := range []string{"password_hash", "private-hash", "user_sessions", "api_tokens"} {
		if strings.Contains(string(data), forbidden) {
			t.Errorf("export contains forbidden value %q", forbidden)
		}
	}
}
