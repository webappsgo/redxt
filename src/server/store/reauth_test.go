package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestReauthChallengeAndProofAreCredentialBoundAndSingleUse(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "reauth-binding", "reauth-binding@example.test")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	challenge := WebAuthnChallenge{
		IDHash: "challenge-hash", UserID: account.ID, Binding: "session:one",
		Challenge: "public-challenge", RPID: "example.test", Origin: "https://example.test",
		SessionData: "serialized-session", CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := s.SaveReauthChallenge(ctx, challenge); err != nil {
		t.Fatalf("SaveReauthChallenge: %v", err)
	}
	if _, err := s.ConsumeReauthChallenge(ctx, account.ID, "session:two", challenge.IDHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("challenge consumed under another binding: %v", err)
	}
	consumed, err := s.ConsumeReauthChallenge(ctx, account.ID, challenge.Binding, challenge.IDHash, now)
	if err != nil || consumed.SessionData != challenge.SessionData || consumed.Origin != challenge.Origin {
		t.Fatalf("ConsumeReauthChallenge = %+v, %v", consumed, err)
	}
	if _, err := s.ConsumeReauthChallenge(ctx, account.ID, challenge.Binding, challenge.IDHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("challenge replay = %v, want ErrNotFound", err)
	}

	expires, err := s.CreateReauthProof(ctx, account.ID, challenge.Binding, now)
	if err != nil || !expires.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("CreateReauthProof expiry = %s, error = %v", expires, err)
	}
	if consumed, err := s.ConsumeReauthProof(ctx, account.ID, "session:two", now); err != nil || consumed {
		t.Fatalf("proof under another binding = %t, %v", consumed, err)
	}
	if consumed, err := s.ConsumeReauthProof(ctx, account.ID, challenge.Binding, now); err != nil || !consumed {
		t.Fatalf("ConsumeReauthProof = %t, %v", consumed, err)
	}
	if consumed, err := s.ConsumeReauthProof(ctx, account.ID, challenge.Binding, now); err != nil || consumed {
		t.Fatalf("proof replay = %t, %v", consumed, err)
	}
}
