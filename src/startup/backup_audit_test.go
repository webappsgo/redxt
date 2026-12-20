package startup

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
)

func TestBackupAuditRecorderPersistsTransportSource(t *testing.T) {
	ctx := context.Background()
	dbDir := t.TempDir()
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, dbDir)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	logDir := t.TempDir()
	logConfig := config.DefaultConfig().Server.Logs
	logConfig.Audit.Enabled = true
	logger, err := logging.New(logConfig, logDir, logging.Options{})
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}
	defer func() { _ = logger.Close() }()

	recorder := &dbAuditRecorder{db: db, dbDir: dbDir, log: logger}
	if err := recorder.RecordAudit("backup.deleted", "info", "admin", map[string]any{"filename": "archive.tar.gz"}, "mcp"); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	var raw string
	if err := db.QueryRow(`SELECT details FROM audit_log WHERE event = ?`, "backup.deleted").Scan(&raw); err != nil {
		t.Fatalf("read audit details: %v", err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("decode audit details: %v", err)
	}
	var source string
	if err := json.Unmarshal(payload["source"], &source); err != nil || source != "mcp" {
		t.Fatalf("audit source = %q, error %v; want mcp", source, err)
	}
	logBytes, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	var entry map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(logBytes))), &entry); err != nil {
		t.Fatalf("decode audit.log entry: %v", err)
	}
	if err := json.Unmarshal(entry["source"], &source); err != nil || source != "mcp" {
		t.Fatalf("audit.log source = %q, error %v; want top-level mcp", source, err)
	}
}

func TestBackupAuditMirrorFailureFollowsCanonicalEvent(t *testing.T) {
	logDir := t.TempDir()
	logConfig := config.DefaultConfig().Server.Logs
	logConfig.Audit.Enabled = true
	logger, err := logging.New(logConfig, logDir, logging.Options{})
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}
	defer func() { _ = logger.Close() }()

	recorder := &dbAuditRecorder{log: logger}
	if err := recorder.RecordAudit("backup.deleted", "info", "admin", map[string]any{"filename": "archive.tar.gz"}, "mcp"); err == nil {
		t.Fatal("RecordAudit succeeded without an audit database")
	}
	logBytes, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit.log lines = %d, want canonical event and mirror failure", len(lines))
	}
	var first, second map[string]json.RawMessage
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("decode canonical event: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("decode mirror failure: %v", err)
	}
	var firstEvent, secondEvent string
	if err := json.Unmarshal(first["event"], &firstEvent); err != nil || firstEvent != "backup.deleted" {
		t.Fatalf("first audit event = %q, error %v; want backup.deleted", firstEvent, err)
	}
	if err := json.Unmarshal(second["event"], &secondEvent); err != nil || secondEvent != "audit.mirror_failed" {
		t.Fatalf("second audit event = %q, error %v; want audit.mirror_failed", secondEvent, err)
	}
	var source string
	if err := json.Unmarshal(second["source"], &source); err != nil || source != "mcp" {
		t.Fatalf("mirror failure source = %q, error %v; want mcp", source, err)
	}
}
