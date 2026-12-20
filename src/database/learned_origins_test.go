package database

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestLearnedOriginPersistenceAndCleanup(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if err := WriteLearnedOrigin(ctx, db, "Edge.Example.com:443", "https", now); err != nil {
		t.Fatalf("WriteLearnedOrigin: %v", err)
	}
	if err := WriteLearnedOrigin(ctx, db, "api.example.com:8443", "https", now.Add(30*time.Second)); err != nil {
		t.Fatalf("WriteLearnedOrigin second host: %v", err)
	}
	hosts, err := ReadLearnedOrigins(ctx, db, now)
	if err != nil {
		t.Fatalf("ReadLearnedOrigins: %v", err)
	}
	if fmt.Sprint(hosts) != "[api.example.com:8443 edge.example.com]" {
		t.Fatalf("ReadLearnedOrigins = %v", hosts)
	}
	origins, err := ReadLearnedOriginEntries(ctx, db, now)
	if err != nil || fmt.Sprint(origins) != "[{api.example.com:8443 https} {edge.example.com https}]" {
		t.Fatalf("ReadLearnedOriginEntries = %v, %v", origins, err)
	}
	scheme, err := ReadTrustedProxyScheme(ctx, db)
	if err != nil || scheme != "https" {
		t.Fatalf("ReadTrustedProxyScheme = %q, %v", scheme, err)
	}
	version, err := LearnedOriginsVersion(ctx, db)
	if err != nil || version != int(now.Add(30*time.Second).Unix()) {
		t.Fatalf("LearnedOriginsVersion = %d, %v", version, err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM learned_origins WHERE host = 'edge.example.com' AND scheme = 'https' AND source = 'trusted_proxy'`).Scan(&count); err != nil {
		t.Fatalf("read stored origin: %v", err)
	}
	if count != 1 {
		t.Fatalf("stored origin count = %d, want 1", count)
	}
	if err := WriteLearnedOrigin(ctx, db, "stale.example.com", "http", now.Add(-31*24*time.Hour)); err != nil {
		t.Fatalf("WriteLearnedOrigin stale host: %v", err)
	}
	for index := 0; index < learnedOriginLimit; index++ {
		host := fmt.Sprintf("host-%04d.example.com", index)
		if err := WriteLearnedOrigin(ctx, db, host, "https", now.Add(time.Duration(index+1)*time.Second)); err != nil {
			t.Fatalf("WriteLearnedOrigin %s: %v", host, err)
		}
	}
	if err := CleanupLearnedOrigins(ctx, db, now); err != nil {
		t.Fatalf("CleanupLearnedOrigins: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM learned_origins`).Scan(&count); err != nil {
		t.Fatalf("count cleaned origins: %v", err)
	}
	if count != learnedOriginLimit {
		t.Fatalf("cleaned origins count = %d, want %d", count, learnedOriginLimit)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM learned_origins WHERE host = 'stale.example.com'`).Scan(&count); err != nil {
		t.Fatalf("check stale origin: %v", err)
	}
	if count != 0 {
		t.Fatalf("stale origin count = %d, want 0", count)
	}
}

func TestWriteLearnedOriginSupportsAdditiveLegacySchema(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`CREATE TABLE learned_origins (
		origin TEXT PRIMARY KEY,
		first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		observed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		hits INTEGER NOT NULL DEFAULT 1
	)`); err != nil {
		t.Fatalf("create legacy learned origins: %v", err)
	}
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if err := WriteLearnedOrigin(ctx, db, "edge.example.com", "https", now); err != nil {
		t.Fatalf("WriteLearnedOrigin: %v", err)
	}
	if err := WriteLearnedOrigin(ctx, db, "edge.example.com", "http", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("update learned scheme: %v", err)
	}
	var origin, host, scheme, source string
	if err := db.QueryRow(`SELECT origin, host, scheme, source FROM learned_origins`).Scan(&origin, &host, &scheme, &source); err != nil {
		t.Fatalf("read upgraded learned origin: %v", err)
	}
	if origin != "https://edge.example.com" || host != "edge.example.com" || scheme != "http" || source != "trusted_proxy" {
		t.Fatalf("upgraded origin = (%q, %q, %q, %q)", origin, host, scheme, source)
	}
	learned, err := ReadLearnedOrigins(ctx, db, now.Add(3*time.Minute))
	if err != nil || fmt.Sprint(learned) != "[edge.example.com]" {
		t.Fatalf("ReadLearnedOrigins = %v, %v", learned, err)
	}
}

func TestLearnedOriginCleanupClearsUnassociatedLegacyScheme(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if err := WriteTrustedProxyScheme(ctx, db, "https"); err != nil {
		t.Fatalf("WriteTrustedProxyScheme: %v", err)
	}
	if scheme, err := ReadTrustedProxyScheme(ctx, db); err != nil || scheme != "https" {
		t.Fatalf("ReadTrustedProxyScheme before cleanup = %q, %v", scheme, err)
	}
	if err := CleanupLearnedOrigins(ctx, db, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("CleanupLearnedOrigins: %v", err)
	}
	if scheme, err := ReadTrustedProxyScheme(ctx, db); err != nil || scheme != "" {
		t.Fatalf("ReadTrustedProxyScheme after cleanup = %q, %v", scheme, err)
	}
}
