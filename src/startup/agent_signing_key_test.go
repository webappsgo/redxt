package startup

import (
	"context"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

func TestEnsureAgentSigningKeyGeneratesWhenMissing(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	for _, test := range []struct {
		name        string
		status      string
		wantCreated bool
	}{
		{name: "first key", wantCreated: true},
		{name: "pending agent", status: "pending", wantCreated: true},
		{name: "enrolled agent after explicit key removal", status: "online", wantCreated: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.status != "" {
				id := "agent-" + strings.ReplaceAll(test.name, " ", "-")
				if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
					`INSERT INTO agents (id, name, scope, token_id, status) VALUES (?, ?, 'admin', ?, ?)`,
					id, id, len(test.name), test.status); err != nil {
					t.Fatalf("insert agent: %v", err)
				}
			}
			cfg := config.DefaultConfig()
			called := false
			created, err := ensureAgentSigningKey(ctx, db, cfg, func() (string, error) {
				called = true
				return "generated-key", nil
			})
			if err != nil || created != test.wantCreated || !called || cfg.Server.Agents.SigningKey != "generated-key" {
				t.Fatalf("ensureAgentSigningKey = created %t, key %q, called %t, error %v", created, cfg.Server.Agents.SigningKey, called, err)
			}
		})
	}
}
