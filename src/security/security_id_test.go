package security

import (
	"testing"
	"time"
)

func TestSecurityIDAcceptsCurrentAndPreviousWindow(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	start := time.Unix(172800*100, 0).UTC()
	currentID, currentWindow := SecurityID(secret, start.Add(time.Hour))
	if currentWindow != 100 {
		t.Fatalf("window = %d, want 100", currentWindow)
	}
	if window, ok := VerifySecurityID(secret, currentID, start.Add(2*time.Hour)); !ok || window != currentWindow {
		t.Fatalf("current identifier validation = (%d, %v), want (%d, true)", window, ok, currentWindow)
	}
	previousID, previousWindow := SecurityID(secret, start.Add(-time.Second))
	if window, ok := VerifySecurityID(secret, previousID, start.Add(time.Hour)); !ok || window != previousWindow {
		t.Fatalf("previous identifier validation = (%d, %v), want (%d, true)", window, ok, previousWindow)
	}
	if _, ok := VerifySecurityID(secret, "0000000000000000", start.Add(time.Hour)); ok {
		t.Fatal("invalid identifier was accepted")
	}
}
