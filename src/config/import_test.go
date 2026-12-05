package config

import "testing"

func TestImportDefaultsAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	defaults := cfg.Server.Import
	if defaults.MaxArchiveSize.Bytes() != 1<<30 || defaults.MaxExpandedSize.Bytes() != 4<<30 || defaults.MaxFiles != 10000 || defaults.MaxFileSize.Bytes() != 512<<20 || defaults.MaxRatio != 100 {
		t.Fatalf("import defaults = %+v", defaults)
	}
	cfg.Server.Import = Import{MaxArchiveSize: -1, MaxExpandedSize: 0, MaxFiles: 0, MaxFileSize: -1, MaxRatio: 0}
	if !cfg.Validate() {
		t.Fatal("Validate() did not report invalid import settings")
	}
	if cfg.Server.Import != defaults {
		t.Fatalf("invalid import settings = %+v, want %+v", cfg.Server.Import, defaults)
	}
}
