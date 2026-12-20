package database

import (
	"context"
	"testing"
)

func TestTrustedProxySchemePersistsAndValidates(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if scheme, err := ReadTrustedProxyScheme(ctx, db); err != nil || scheme != "" {
		t.Fatalf("initial ReadTrustedProxyScheme() = (%q, %v), want empty", scheme, err)
	}
	if err := WriteTrustedProxyScheme(ctx, db, " HTTPS "); err != nil {
		t.Fatalf("WriteTrustedProxyScheme: %v", err)
	}
	if scheme, err := ReadTrustedProxyScheme(ctx, db); err != nil || scheme != "https" {
		t.Fatalf("ReadTrustedProxyScheme() = (%q, %v), want https", scheme, err)
	}
	if err := WriteTrustedProxyScheme(ctx, db, "http"); err != nil {
		t.Fatalf("replace trusted proxy scheme: %v", err)
	}
	if scheme, err := ReadTrustedProxyScheme(ctx, db); err != nil || scheme != "http" {
		t.Fatalf("ReadTrustedProxyScheme() after replace = (%q, %v), want http", scheme, err)
	}
	if err := WriteTrustedProxyScheme(ctx, db, "ftp"); err == nil {
		t.Fatal("WriteTrustedProxyScheme accepted an invalid scheme")
	}
}
