package security

import (
	"encoding/base64"
	"testing"
)

func TestGenerateOneShotTokenUses32URLSafeRandomBytes(t *testing.T) {
	first, err := GenerateOneShotToken()
	if err != nil {
		t.Fatalf("GenerateOneShotToken: %v", err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(first)
	if err != nil {
		t.Fatalf("decode one-shot token: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded token length = %d, want 32", len(decoded))
	}
	second, err := GenerateOneShotToken()
	if err != nil {
		t.Fatalf("generate second one-shot token: %v", err)
	}
	if first == second {
		t.Fatal("consecutive one-shot tokens are identical")
	}
}
