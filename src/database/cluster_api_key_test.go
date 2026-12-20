package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestValidateClusterAPIKey(t *testing.T) {
	tests := []struct {
		name string
		key  string
		want bool
	}{
		{name: "minimum", key: string(make([]byte, 64)), want: false},
		{name: "valid", key: repeatedKey('a', 64), want: true},
		{name: "maximum", key: repeatedKey('~', 512), want: true},
		{name: "too short", key: repeatedKey('a', 63)},
		{name: "too long", key: repeatedKey('a', 513)},
		{name: "space", key: repeatedKey('a', 63) + " "},
		{name: "control", key: repeatedKey('a', 63) + "\x7f"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateClusterAPIKey(tt.key)
			if (err == nil) != tt.want {
				t.Fatalf("ValidateClusterAPIKey() error = %v, want valid %v", err, tt.want)
			}
		})
	}
}

func TestClusterAPIKeyStorageLifecycle(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	key := repeatedKey('k', 64)
	if exists, err := HasClusterAPIKey(ctx, db); err != nil || exists {
		t.Fatalf("HasClusterAPIKey() before initialization = %v, %v; want false", exists, err)
	}

	if ok, err := VerifyClusterAPIKey(ctx, db, key); err != nil || ok {
		t.Fatalf("uninitialized key verified: %v, %v", ok, err)
	}
	initialized, err := InitializeClusterAPIKey(ctx, db, key)
	if err != nil || !initialized {
		t.Fatalf("InitializeClusterAPIKey() = %v, %v; want true", initialized, err)
	}
	initialized, err = InitializeClusterAPIKey(ctx, db, repeatedKey('x', 64))
	if err != nil || initialized {
		t.Fatalf("second InitializeClusterAPIKey() = %v, %v; want false", initialized, err)
	}
	if ok, err := VerifyClusterAPIKey(ctx, db, key); err != nil || !ok {
		t.Fatalf("stored key did not verify: %v, %v", ok, err)
	}
	if exists, err := HasClusterAPIKey(ctx, db); err != nil || !exists {
		t.Fatalf("HasClusterAPIKey() with stored key = %v, %v; want true", exists, err)
	}
	if ok, err := VerifyClusterAPIKey(ctx, db, repeatedKey('x', 64)); err != nil || ok {
		t.Fatalf("different key verified: %v, %v", ok, err)
	}

	var stored string
	if err := db.QueryRow(`SELECT value FROM srv_cluster_state WHERE key = ? AND node_id = ''`, clusterAPIKeyHashStateKey).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(key))
	if stored != hex.EncodeToString(digest[:]) || stored == key {
		t.Fatal("cluster key was not stored as its SHA-256 digest")
	}

	newKey := repeatedKey('n', 64)
	if err := ReplaceClusterAPIKey(ctx, db, newKey); err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyClusterAPIKey(ctx, db, newKey); err != nil || !ok {
		t.Fatalf("replacement key did not verify: %v, %v", ok, err)
	}
	if err := RemoveClusterAPIKey(ctx, db); err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyClusterAPIKey(ctx, db, newKey); err != nil || ok {
		t.Fatalf("removed key verified: %v, %v", ok, err)
	}
	if exists, err := HasClusterAPIKey(ctx, db); err != nil || exists {
		t.Fatalf("HasClusterAPIKey() after removal = %v, %v; want false", exists, err)
	}
	if initialized, err := InitializeClusterAPIKey(ctx, db, key); err != nil || initialized {
		t.Fatalf("environment initialization after removal = %v, %v; want no reinitialization", initialized, err)
	}
	if ok, err := VerifyClusterAPIKey(ctx, db, key); err != nil || ok {
		t.Fatalf("removed key was recreated from environment: %v, %v", ok, err)
	}
}

func TestClusterAPIKeyRejectsInvalidValues(t *testing.T) {
	db := openServerDB(t)
	if _, err := InitializeClusterAPIKey(context.Background(), db, "short"); !errors.Is(err, ErrInvalidClusterAPIKey) {
		t.Fatalf("InitializeClusterAPIKey error = %v, want ErrInvalidClusterAPIKey", err)
	}
	if err := ReplaceClusterAPIKey(context.Background(), db, "short"); !errors.Is(err, ErrInvalidClusterAPIKey) {
		t.Fatalf("ReplaceClusterAPIKey error = %v, want ErrInvalidClusterAPIKey", err)
	}
}

func repeatedKey(ch byte, n int) string {
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = ch
	}
	return string(buf)
}
