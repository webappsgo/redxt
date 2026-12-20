package database

import (
	"context"
	"testing"
)

func TestWritePGPSecretPairUsesAtomicAppSecretVersions(t *testing.T) {
	db := openServerDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	version, err := WritePGPSecretPair(ctx, db, "enc:v1:public-1", "enc:v1:private-1")
	if err != nil || version != 1 {
		t.Fatalf("WritePGPSecretPair() = %d, %v; want version 1", version, err)
	}
	pair, err := ReadPGPSecretPair(ctx, db)
	if err != nil || !pair.Found || pair.Version != 1 || pair.Public != "enc:v1:public-1" || pair.PrivateEncrypted != "enc:v1:private-1" {
		t.Fatalf("ReadPGPSecretPair() = %+v, %v", pair, err)
	}
	version, err = WritePGPSecretPair(ctx, db, "enc:v1:public-2", "enc:v1:private-2")
	if err != nil || version != 2 {
		t.Fatalf("WritePGPSecretPair() = %d, %v; want version 2", version, err)
	}
	pair, err = ReadPGPSecretPair(ctx, db)
	if err != nil || pair.Version != 2 || pair.Public != "enc:v1:public-2" || pair.PrivateEncrypted != "enc:v1:private-2" {
		t.Fatalf("ReadPGPSecretPair() after rotation = %+v, %v", pair, err)
	}
	version, err = WritePGPSecretPair(ctx, db, "", "")
	if err != nil || version != 3 {
		t.Fatalf("WritePGPSecretPair() tombstone = %d, %v; want version 3", version, err)
	}
	pair, err = ReadPGPSecretPair(ctx, db)
	if err != nil || !pair.Found || pair.Version != 3 || pair.Public != "" || pair.PrivateEncrypted != "" {
		t.Fatalf("ReadPGPSecretPair() tombstone = %+v, %v", pair, err)
	}
}

func TestInitializePGPSecretPairDoesNotOverwriteExistingClusterPair(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	initialized, version, err := InitializePGPSecretPair(ctx, db, "enc:v1:public-1", "enc:v1:private-1")
	if err != nil || !initialized || version != 1 {
		t.Fatalf("first InitializePGPSecretPair() = %t, %d, %v; want true, 1, nil", initialized, version, err)
	}
	initialized, version, err = InitializePGPSecretPair(ctx, db, "enc:v1:other-public", "enc:v1:other-private")
	if err != nil || initialized || version != 1 {
		t.Fatalf("second InitializePGPSecretPair() = %t, %d, %v; want false, 1, nil", initialized, version, err)
	}
	pair, err := ReadPGPSecretPair(ctx, db)
	if err != nil || pair.Public != "enc:v1:public-1" || pair.PrivateEncrypted != "enc:v1:private-1" {
		t.Fatalf("initialized pair was overwritten: %+v, %v", pair, err)
	}
}

func TestReadPGPSecretPairRejectsMixedRows(t *testing.T) {
	db := openServerDB(t)
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`INSERT INTO app_secrets (name, version, value, created_at) VALUES (?, 1, ?, CURRENT_TIMESTAMP)`, PGPPublicSecretName, "enc:v1:public"); err != nil {
		t.Fatalf("insert public key: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO app_secrets (name, version, value, created_at) VALUES (?, 2, ?, CURRENT_TIMESTAMP)`, PGPPrivateSecretName, "enc:v1:private"); err != nil {
		t.Fatalf("insert private key: %v", err)
	}
	if _, err := ReadPGPSecretPair(context.Background(), db); err == nil {
		t.Fatal("ReadPGPSecretPair accepted mixed versions")
	}
}
