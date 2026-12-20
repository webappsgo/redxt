package config

import "testing"

func TestPXEUploadLimitDefaultsAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if got, want := cfg.Server.PXE.MaxUploadBytes.Bytes(), int64(8<<30); got != want {
		t.Fatalf("default PXE upload cap = %d, want %d", got, want)
	}
	cfg.Server.PXE.MaxUploadBytes = 0
	if !cfg.Validate() {
		t.Fatal("Validate did not report an invalid PXE upload cap")
	}
	if got, want := cfg.Server.PXE.MaxUploadBytes.Bytes(), int64(8<<30); got != want {
		t.Fatalf("invalid PXE upload cap fallback = %d, want %d", got, want)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("invalid PXE upload cap did not produce a warning")
	}
}
