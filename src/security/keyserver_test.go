package security

import (
	"path/filepath"
	"testing"
	"time"
)

func TestKeyserverBackoff(t *testing.T) {
	for attempt, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, 64 * time.Minute} {
		if got := keyserverBackoff(attempt + 1); got != want {
			t.Errorf("backoff attempt %d = %s, want %s", attempt+1, got, want)
		}
	}
	if got := keyserverBackoff(20); got != 6*time.Hour {
		t.Fatalf("maximum backoff = %s, want 6h", got)
	}
}

func TestKeyserverStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "security", "keyservers.state")
	want := keyserverState{"FINGERPRINT": {"keys.openpgp.org": {Attempts: 3, NextAttempt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}}}
	if err := writeKeyserverState(path, want); err != nil {
		t.Fatalf("writeKeyserverState: %v", err)
	}
	got, err := readKeyserverState(path)
	if err != nil {
		t.Fatalf("readKeyserverState: %v", err)
	}
	if got["FINGERPRINT"]["keys.openpgp.org"].Attempts != 3 || !got["FINGERPRINT"]["keys.openpgp.org"].NextAttempt.Equal(want["FINGERPRINT"]["keys.openpgp.org"].NextAttempt) {
		t.Fatalf("state round trip = %+v, want %+v", got, want)
	}
}

func TestPublishedKeyserverStateSkipsRestoreRepublish(t *testing.T) {
	configDir := t.TempDir()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	state := keyserverState{"FINGERPRINT": {"keys.openpgp.org": {PublishedAt: now}}}
	if err := writeKeyserverState(filepath.Join(configDir, "security", "keyservers.state"), state); err != nil {
		t.Fatalf("writeKeyserverState: %v", err)
	}
	if err := PublishSecurityKey(t.Context(), configDir, "FINGERPRINT", "restored public key", []string{"keys.openpgp.org"}, now.Add(time.Hour)); err != nil {
		t.Fatalf("PublishSecurityKey retried a keyserver already recorded as published: %v", err)
	}
}
