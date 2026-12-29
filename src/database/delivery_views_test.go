package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func TestDeliveryViewIsOwnerBoundAndConsumedOnce(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	id := sha256.Sum256([]byte("opaque-cookie-id"))
	idHash := hex.EncodeToString(id[:])
	expires := time.Now().UTC().Add(time.Minute)
	if err := PutDeliveryView(ctx, db, DeliveryView{
		IDHash: idHash, OwnerType: "admin", OwnerID: 7,
		ValueEncrypted: "v1:encrypted-value", PagePath: "/server/admin/nodes/add",
		ExpiresAt: expires,
	}); err != nil {
		t.Fatalf("PutDeliveryView: %v", err)
	}
	read, found, err := ReadDeliveryView(ctx, db, idHash, "admin", 7, time.Now())
	if err != nil || !found || read.ValueEncrypted != "v1:encrypted-value" || read.PagePath != "/server/admin/nodes/add" {
		t.Fatalf("ReadDeliveryView = %#v, found %v, err %v", read, found, err)
	}

	if _, found, err := ConsumeDeliveryView(ctx, db, idHash, "admin", 8, time.Now()); err != nil || found {
		t.Fatalf("wrong owner ConsumeDeliveryView = found %v, err %v", found, err)
	}

	got, found, err := ConsumeDeliveryView(ctx, db, idHash, "admin", 7, time.Now())
	if err != nil || !found {
		t.Fatalf("ConsumeDeliveryView = found %v, err %v", found, err)
	}
	if got.ValueEncrypted != "v1:encrypted-value" || got.PagePath != "/server/admin/nodes/add" {
		t.Fatalf("consumed view = %+v", got)
	}
	if _, found, err := ConsumeDeliveryView(ctx, db, idHash, "admin", 7, time.Now()); err != nil || found {
		t.Fatalf("replayed ConsumeDeliveryView = found %v, err %v", found, err)
	}
}

func TestDeliveryViewExpiryAndCleanup(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	expiredID := sha256.Sum256([]byte("expired-cookie-id"))
	expiredHash := hex.EncodeToString(expiredID[:])
	expiredAt := time.Now().UTC().Add(-time.Minute)
	if _, err := db.ExecContext(ctx, `INSERT INTO delivery_views (id_hash, owner_type, owner_id, value_enc, page_path, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		expiredHash, "user", 12, "v1:encrypted-value", "/users/tokens", expiredAt.Unix()); err != nil {
		t.Fatalf("insert expired delivery view: %v", err)
	}

	if _, found, err := ConsumeDeliveryView(ctx, db, expiredHash, "user", 12, time.Now()); err != nil || found {
		t.Fatalf("expired ConsumeDeliveryView = found %v, err %v", found, err)
	}
	deleted, err := DeleteExpiredDeliveryViews(ctx, db, time.Now())
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteExpiredDeliveryViews = %d, err %v", deleted, err)
	}
	if _, found, err := ConsumeDeliveryView(ctx, db, expiredHash, "user", 12, time.Now()); err != nil || found {
		t.Fatalf("cleaned ConsumeDeliveryView = found %v, err %v", found, err)
	}
	if err := PutDeliveryView(ctx, db, DeliveryView{OwnerType: "agent", OwnerID: 1, ValueEncrypted: "v1:x", PagePath: "/x", ExpiresAt: time.Now().Add(time.Minute)}); err == nil {
		t.Fatal("PutDeliveryView accepted unsupported owner type")
	}
}
