package database

import (
	"context"
	"strings"
	"testing"
)

func TestEnsureClusterIdentityIsStable(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	if _, err := EnsureClusterIdentity(ctx, db, "Redxt Production"); err == nil || !strings.Contains(err.Error(), "shared config requires a remote PostgreSQL database") {
		t.Fatalf("EnsureClusterIdentity() error = %v, want remote-database requirement", err)
	}
	if _, err := ReadClusterIdentity(ctx, db); err == nil || !strings.Contains(err.Error(), "shared config requires a remote PostgreSQL database") {
		t.Fatalf("ReadClusterIdentity() error = %v, want remote-database requirement", err)
	}
}
