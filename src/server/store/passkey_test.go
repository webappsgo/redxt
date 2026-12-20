package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPasskeyChallengeIsSingleUseAndReplaced(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "passkey-challenge", "passkey-challenge@example.test")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	first := PasskeyChallenge{
		UserID: account.ID, ChallengeIDHash: "first-hash", ChallengeIDEncrypted: "first-encrypted-id",
		OptionsJSON: `{"publicKey":{"challenge":"first-public-challenge"}}`, Challenge: "first-challenge",
		Origin: "https://example.test", RPID: "example.test", Name: "Work key",
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if _, err := s.SavePasskeyChallenge(ctx, first); err != nil {
		t.Fatalf("save first challenge: %v", err)
	}
	second := first
	second.ChallengeIDHash = "second-hash"
	second.ChallengeIDEncrypted = "second-encrypted-id"
	second.OptionsJSON = `{"publicKey":{"challenge":"second-public-challenge"}}`
	second.Challenge = "second-challenge"
	second.Origin = "https://other.example.test"
	second.RPID = "other.example.test"
	if _, err := s.SavePasskeyChallenge(ctx, second); err != nil {
		t.Fatalf("replace challenge: %v", err)
	}
	if _, err := s.ConsumePasskeyChallenge(ctx, account.ID, "first-hash", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replaced challenge error = %v, want ErrNotFound", err)
	}
	got, err := s.ConsumePasskeyChallenge(ctx, account.ID, "second-hash", now)
	if err != nil || got.Challenge != second.Challenge || got.Origin != second.Origin || got.RPID != second.RPID {
		t.Fatalf("consume challenge = %#v, %v", got, err)
	}
	if _, err := s.ConsumePasskeyChallenge(ctx, account.ID, "second-hash", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed challenge error = %v, want ErrNotFound", err)
	}
	if _, err := s.SavePasskeyChallenge(ctx, first); err != nil {
		t.Fatalf("save challenge for expiry test: %v", err)
	}
	if _, err := s.ConsumePasskeyChallenge(ctx, account.ID, "first-hash", first.ExpiresAt); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired challenge error = %v, want ErrNotFound", err)
	}
}

func TestPasskeyLoginChallengeIsSingleUseAndPartialSessionBound(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "passkey-login-challenge", "passkey-login-challenge@example.test")
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	first := PasskeyLoginChallenge{
		ChallengeIDHash: "first-challenge-hash", PartialTokenHash: "partial-hash",
		UserID: account.ID, SessionData: "first-session", Origin: "https://example.test",
		RPID: "example.test", CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := s.SavePasskeyLoginChallenge(ctx, first); err != nil {
		t.Fatalf("save first challenge: %v", err)
	}
	second := first
	second.ChallengeIDHash = "second-challenge-hash"
	second.SessionData = "second-session"
	if err := s.SavePasskeyLoginChallenge(ctx, second); err != nil {
		t.Fatalf("replace challenge: %v", err)
	}
	if _, err := s.ConsumePasskeyLoginChallenge(ctx, "other-partial-hash", second.ChallengeIDHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("challenge under another partial session = %v, want ErrNotFound", err)
	}
	if _, err := s.ConsumePasskeyLoginChallenge(ctx, first.PartialTokenHash, first.ChallengeIDHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replaced challenge = %v, want ErrNotFound", err)
	}
	got, err := s.ConsumePasskeyLoginChallenge(ctx, second.PartialTokenHash, second.ChallengeIDHash, now)
	if err != nil || got.UserID != account.ID || got.SessionData != second.SessionData || got.Origin != second.Origin || got.RPID != second.RPID {
		t.Fatalf("consume challenge = %#v, %v", got, err)
	}
	if _, err := s.ConsumePasskeyLoginChallenge(ctx, second.PartialTokenHash, second.ChallengeIDHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed challenge = %v, want ErrNotFound", err)
	}
}
