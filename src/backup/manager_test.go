package backup

import (
	"errors"
	"io"
	"testing"
	"time"
)

type backupAuditEntry struct {
	event  string
	level  string
	actor  string
	source string
	data   map[string]any
}

type backupAuditCapture struct {
	entries []backupAuditEntry
}

func (capture *backupAuditCapture) RecordAudit(event, level, actor string, data map[string]any, source string) error {
	capture.entries = append(capture.entries, backupAuditEntry{event: event, level: level, actor: actor, source: source, data: data})
	return nil
}

func TestListTestAndDeleteProtectIncrementalBase(t *testing.T) {
	paths := newTestPaths(t)
	now := time.Date(2025, time.January, 2, 2, 0, 0, 0, time.UTC)
	service := &Service{Project: "redxt", Paths: paths, Now: func() time.Time { return now }, DiskUsage: testDiskUsage}
	first, err := service.RunDaily(RunOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("first daily run: %v", err)
	}
	now = now.Add(24 * time.Hour)
	second, err := service.RunDaily(RunOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("second daily run: %v", err)
	}
	if second.DailyIncremental == nil {
		t.Fatal("second daily run did not create an incremental")
	}

	listed, err := service.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(listed) != 3 {
		t.Fatalf("List returned %d archives, want 3: %+v", len(listed), listed)
	}
	positions := make(map[string]int, len(listed))
	for index, file := range listed {
		positions[file.Filename] = index
	}
	if _, ok := positions[first.Full.Filename]; !ok {
		t.Fatalf("List omitted incremental base: %+v", listed)
	}
	if _, ok := positions[second.Full.Filename]; !ok {
		t.Fatalf("List omitted newest full: %+v", listed)
	}
	if _, ok := positions[second.DailyIncremental.Filename]; !ok {
		t.Fatalf("List omitted daily incremental: %+v", listed)
	}
	file, info, err := service.Open(first.Full.Filename)
	if err != nil {
		t.Fatalf("Open backup: %v", err)
	}
	data, readErr := io.ReadAll(file)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) == 0 || info.Filename != first.Full.Filename {
		t.Fatalf("Open backup returned file %q, %d bytes, read error %v, close error %v", info.Filename, len(data), readErr, closeErr)
	}
	if file, _, err := service.Open("../server.yml"); !errors.Is(err, ErrBackupNotFound) {
		if file != nil {
			_ = file.Close()
		}
		t.Fatalf("Open traversal filename error = %v, want ErrBackupNotFound", err)
	}
	if positions[second.Full.Filename] >= positions[first.Full.Filename] {
		t.Fatalf("List did not order dated fulls newest first: %+v", listed)
	}
	if _, err := service.Test(second.DailyIncremental.Filename, ""); err != nil {
		t.Fatalf("Test incremental: %v", err)
	}
	defaultTests, err := service.TestDefault("")
	if err != nil {
		t.Fatalf("TestDefault: %v", err)
	}
	if len(defaultTests) != 2 || defaultTests[0].Filename != second.Full.Filename || defaultTests[1].Filename != second.DailyIncremental.Filename {
		t.Fatalf("TestDefault results = %+v, want newest full and daily incremental", defaultTests)
	}
	for _, result := range defaultTests {
		if result.Err != nil {
			t.Errorf("TestDefault(%s): %v", result.Filename, result.Err)
		}
	}
	audit := &backupAuditCapture{}
	service.Audit = audit
	dependents, err := service.DeleteWithDetailsSource(first.Full.Filename, "tester", "mcp")
	if !errors.Is(err, ErrBackupBaseInUse) || len(dependents) != 1 || dependents[0] != second.DailyIncremental.Filename {
		t.Fatalf("DeleteWithDetails dependents/error = %v/%v, want %q and ErrBackupBaseInUse", dependents, err, second.DailyIncremental.Filename)
	}
	if len(audit.entries) != 1 || audit.entries[0].event != EventDeleteRejected || audit.entries[0].actor != "tester" ||
		audit.entries[0].data["filename"] != first.Full.Filename || audit.entries[0].source != "mcp" {
		t.Fatalf("rejected delete audit = %+v", audit.entries)
	}
	if audit.entries[0].data["actor"] != "tester" || audit.entries[0].data["reason"] == "" {
		t.Fatalf("rejected delete audit actor/reason = %+v", audit.entries[0].data)
	}
	auditedDependents, ok := audit.entries[0].data["dependent_incrementals"].([]string)
	if !ok || len(auditedDependents) != 1 || auditedDependents[0] != second.DailyIncremental.Filename {
		t.Fatalf("rejected delete audit dependents = %#v", audit.entries[0].data["dependent_incrementals"])
	}
	if err := service.Delete("../server.yml", "tester"); !errors.Is(err, ErrBackupNotFound) {
		t.Fatalf("Delete traversal filename error = %v, want ErrBackupNotFound", err)
	}
	if err := service.Delete(second.DailyIncremental.Filename, "tester"); err != nil {
		t.Fatalf("Delete incremental: %v", err)
	}
	if len(audit.entries) != 2 || audit.entries[1].event != EventDeleted || audit.entries[1].data["deleted_by"] != "tester" {
		t.Fatalf("successful delete audit = %+v", audit.entries)
	}
	if err := service.Delete(first.Full.Filename, "tester"); err != nil {
		t.Fatalf("Delete former base after incremental removal: %v", err)
	}
}

func TestRestoreNamedVerifiesListedArchiveAndRejectsTraversal(t *testing.T) {
	paths := newTestPaths(t)
	service := newTestBackupService(paths)
	created, err := service.CreateManual(CreateOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	if _, err := service.RestoreNamed("../server.yml", "", "", "tester", "", RestoreAuthContext{IsRoot: true}); !errors.Is(err, ErrBackupNotFound) {
		t.Fatalf("RestoreNamed traversal error = %v, want ErrBackupNotFound", err)
	}
	result, err := service.RestoreNamed(created.Filename, "", "", "tester", "", RestoreAuthContext{IsRoot: true})
	if err != nil {
		t.Fatalf("RestoreNamed valid archive: %v", err)
	}
	if result.Manifest.Type != "full" || result.NewServer {
		t.Fatalf("RestoreNamed result = %+v, want full same-server restore", result)
	}
}
