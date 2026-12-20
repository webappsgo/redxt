package service

import (
	"context"
	"testing"
)

func TestAuthenticateTokenReadOnlyDoesNotUpdateLastUsed(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "readonly-token-owner")
	org := newOrg(t, svc, owner.ID, "readonly-token-org")
	issued, err := svc.IssueToken(ctx, owner.ID, IssueTokenInput{Name: "readonly", OrgID: org.ID})
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if _, err := svc.AuthenticateTokenReadOnly(ctx, issued.Secret); err != nil {
		t.Fatalf("AuthenticateTokenReadOnly: %v", err)
	}
	stored, err := svc.store.TokenByID(ctx, issued.Token.ID)
	if err != nil {
		t.Fatalf("TokenByID after read-only authentication: %v", err)
	}
	if !stored.LastUsedAt.IsZero() {
		t.Fatalf("read-only authentication set last_used_at to %s", stored.LastUsedAt)
	}
	if _, err := svc.AuthenticateToken(ctx, issued.Secret); err != nil {
		t.Fatalf("AuthenticateToken: %v", err)
	}
	stored, err = svc.store.TokenByID(ctx, issued.Token.ID)
	if err != nil {
		t.Fatalf("TokenByID after ordinary authentication: %v", err)
	}
	if stored.LastUsedAt.IsZero() || !stored.LastUsedAt.After(issued.Token.CreatedAt.Add(-1)) {
		t.Fatalf("ordinary authentication did not record token use: %+v", stored)
	}
}
