package backup

import (
	"strings"
	"testing"
)

func TestExtractArchiveEnforcesRestoreLimits(t *testing.T) {
	archive, err := buildArchive([]fileEntry{{Name: "payload.bin", Data: []byte(strings.Repeat("x", 4096))}}, []byte(`{}`))
	if err != nil {
		t.Fatalf("build archive: %v", err)
	}
	tests := []struct {
		name   string
		change func(*RestoreLimits)
	}{
		{name: "archive size", change: func(l *RestoreLimits) { l.MaxArchiveSize = int64(len(archive) - 1) }},
		{name: "expanded size", change: func(l *RestoreLimits) { l.MaxExpandedSize = 100 }},
		{name: "file count includes manifest", change: func(l *RestoreLimits) { l.MaxFiles = 1 }},
		{name: "path length", change: func(l *RestoreLimits) { l.MaxPathLength = 4 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			limits := DefaultRestoreLimits()
			test.change(&limits)
			if _, _, err := extractArchiveWithLimits(archive, t.TempDir(), limits); err == nil {
				t.Fatal("extractArchiveWithLimits succeeded beyond the configured limit")
			}
		})
	}
}

func TestSafeJoinRejectsTraversalAndPortableAbsolutePaths(t *testing.T) {
	for _, name := range []string{"", "../outside", "nested/../outside", "/absolute", `C:\outside`, "nested//file"} {
		if _, err := safeJoin(t.TempDir(), name); err == nil {
			t.Errorf("safeJoin accepted unsafe archive path %q", name)
		}
	}
	if _, err := safeJoin(t.TempDir(), "release..txt"); err != nil {
		t.Fatalf("safeJoin rejected a harmless filename: %v", err)
	}
}

func TestExtractArchiveEnforcesPathLengthInBytes(t *testing.T) {
	archive, err := buildArchive([]fileEntry{{Name: "éé", Data: []byte("x")}}, []byte(`{}`))
	if err != nil {
		t.Fatalf("build archive: %v", err)
	}
	limits := DefaultRestoreLimits()
	limits.MaxPathLength = 3
	if _, _, err := extractArchiveWithLimits(archive, t.TempDir(), limits); err == nil {
		t.Fatal("extractArchiveWithLimits accepted a path longer than the byte limit")
	}
}
