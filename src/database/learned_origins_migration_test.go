package database

import (
	"context"
	"testing"
)

func TestEnsureServerSchemaMigratesLearnedOriginFieldsAdditively(t *testing.T) {
	db := openTestDB(t)
	if _, err := db.Exec(`CREATE TABLE learned_origins (
		origin TEXT PRIMARY KEY,
		first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		observed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		hits INTEGER NOT NULL DEFAULT 1
	)`); err != nil {
		t.Fatalf("create legacy learned origins table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO learned_origins (origin, hits)
		VALUES ('https://Example.COM:443', 4), ('http://edge.example.com:8080', 2), ('https://192.0.2.1', 1)`); err != nil {
		t.Fatalf("insert legacy learned origins: %v", err)
	}
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema migration: %v", err)
	}
	rows, err := db.Query(`SELECT origin, COALESCE(host, ''), scheme, source, hits FROM learned_origins ORDER BY origin`)
	if err != nil {
		t.Fatalf("read migrated origins: %v", err)
	}
	defer func() { _ = rows.Close() }()
	type originRow struct {
		origin, host, scheme, source string
		hits                         int
	}
	var got []originRow
	for rows.Next() {
		var row originRow
		if err := rows.Scan(&row.origin, &row.host, &row.scheme, &row.source, &row.hits); err != nil {
			t.Fatalf("scan migrated origin: %v", err)
		}
		got = append(got, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read migrated origins: %v", err)
	}
	want := []originRow{
		{origin: "http://edge.example.com:8080", host: "edge.example.com:8080", scheme: "http", source: "trusted_proxy", hits: 2},
		{origin: "https://192.0.2.1", scheme: "https", source: "trusted_proxy", hits: 1},
		{origin: "https://Example.COM:443", host: "example.com", scheme: "https", source: "trusted_proxy", hits: 4},
	}
	if len(got) != len(want) {
		t.Fatalf("migrated origin rows = %+v, want %+v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Errorf("migrated origin[%d] = %+v, want %+v", index, got[index], want[index])
		}
	}
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("second EnsureServerSchema: %v", err)
	}
	columns, err := legacyTOTPColumns(ctx, db, "learned_origins")
	if err != nil {
		t.Fatalf("read migrated table columns: %v", err)
	}
	for _, name := range []string{"origin", "first_seen", "observed_at", "hits", "host", "scheme", "source"} {
		found := false
		for _, column := range columns {
			found = found || column.name == name
		}
		if !found {
			t.Errorf("learned_origins lost or failed to add %q", name)
		}
	}
}

func TestNormalizeLegacyLearnedOrigin(t *testing.T) {
	tests := []struct {
		input      string
		wantHost   string
		wantScheme string
		wantOK     bool
	}{
		{input: "https://EXAMPLE.com:443", wantHost: "example.com", wantScheme: "https", wantOK: true},
		{input: "http://Edge.Example.com:8080", wantHost: "edge.example.com:8080", wantScheme: "http", wantOK: true},
		{input: "https://192.0.2.1", wantOK: false},
		{input: "ftp://example.com", wantOK: false},
		{input: "https://example.com/path", wantOK: false},
	}
	for _, test := range tests {
		host, scheme, ok := normalizeLegacyLearnedOrigin(test.input)
		if host != test.wantHost || scheme != test.wantScheme || ok != test.wantOK {
			t.Errorf("normalizeLegacyLearnedOrigin(%q) = (%q, %q, %t), want (%q, %q, %t)",
				test.input, host, scheme, ok, test.wantHost, test.wantScheme, test.wantOK)
		}
	}
}
