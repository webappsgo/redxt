package admin

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestBootAssetCatalogLifecycle(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	asset, err := store.CreateBootAsset(ctx, BootAsset{
		Name: "Rescue image", OriginalFilename: "rescue.iso", StorageKey: "sha256/ab/rescue.iso",
		SizeBytes: 128, SHA256: strings.Repeat("a", 64), SourceKind: "upload", CreatedBy: "admin-1",
	})
	if err != nil {
		t.Fatalf("CreateBootAsset: %v", err)
	}
	if asset.ID == 0 || asset.State != "pending" || asset.VerificationStatus != "pending" {
		t.Fatalf("created asset = %#v, want persisted pending asset", asset)
	}
	encoded, err := json.Marshal(asset)
	if err != nil {
		t.Fatalf("Marshal asset: %v", err)
	}
	if strings.Contains(string(encoded), "storage_key") || strings.Contains(string(encoded), asset.StorageKey) {
		t.Fatalf("serialized asset exposes internal storage key: %s", encoded)
	}
	if err := store.SetBootAssetState(ctx, asset.ID, "published", "verified"); err != nil {
		t.Fatalf("SetBootAssetState: %v", err)
	}
	got, err := store.BootAssetByID(ctx, asset.ID, false)
	if err != nil {
		t.Fatalf("BootAssetByID: %v", err)
	}
	if got.State != "published" || got.VerificationStatus != "verified" {
		t.Fatalf("updated asset state = %q/%q", got.State, got.VerificationStatus)
	}
	if err := store.AppendBootAssetAudit(ctx, BootAssetAudit{
		AssetID: &asset.ID, AssetName: asset.Name, Action: "published", ActorType: "admin", ActorID: "1", Details: `{"sha256":"` + strings.Repeat("a", 64) + `"}`,
	}); err != nil {
		t.Fatalf("AppendBootAssetAudit: %v", err)
	}
	events, err := store.BootAssetAuditEvents(ctx, &asset.ID, 10)
	if err != nil {
		t.Fatalf("BootAssetAuditEvents: %v", err)
	}
	if len(events) != 1 || events[0].Action != "published" || events[0].AssetID == nil || *events[0].AssetID != asset.ID {
		t.Fatalf("audit events = %#v", events)
	}
}

func TestBootAssetCatalogRejectsUnsafeMetadata(t *testing.T) {
	store := newTestStore(t)
	base := BootAsset{
		Name: "Rescue", OriginalFilename: "rescue.iso", StorageKey: "sha256/ab/rescue.iso",
		SizeBytes: 1, SHA256: strings.Repeat("b", 64), SourceKind: "upload",
	}
	unsafe := base
	unsafe.StorageKey = "../secret"
	if _, err := store.CreateBootAsset(context.Background(), unsafe); err == nil {
		t.Fatal("CreateBootAsset accepted a path traversal storage key")
	}
	invalidSource := base
	invalidSource.SourceKind = "remote"
	if _, err := store.CreateBootAsset(context.Background(), invalidSource); err == nil {
		t.Fatal("CreateBootAsset accepted an unsupported source kind")
	}
	if err := store.SetBootAssetState(context.Background(), 1, "published", "unknown"); err == nil {
		t.Fatal("SetBootAssetState accepted an unknown verification state")
	}
	if err := store.AppendBootAssetAudit(context.Background(), BootAssetAudit{Action: "test", ActorType: "admin", Details: "not json"}); err == nil {
		t.Fatal("AppendBootAssetAudit accepted invalid JSON details")
	}
	if _, err := store.BootAssetByID(context.Background(), 999, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing BootAssetByID error = %v, want ErrNotFound", err)
	}
}

func TestOrgBootProfileReferencesWindowsISOAsset(t *testing.T) {
	tests := []struct {
		name      string
		selection string
		assetID   int64
		want      bool
	}{
		{name: "configured ISO", selection: `{"path":"ipxe.efi","windows_iso_asset_id":12}`, assetID: 12, want: true},
		{name: "different asset", selection: `{"windows_iso_asset_id":12}`, assetID: 13},
		{name: "missing ISO", selection: `{"path":"bootx64.efi"}`, assetID: 12},
		{name: "malformed selection", selection: `{bad}`, assetID: 12},
		{name: "noninteger ID", selection: `{"windows_iso_asset_id":"12"}`, assetID: 12},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := orgBootProfileReferencesAsset([]byte(test.selection), test.assetID); got != test.want {
				t.Fatalf("orgBootProfileReferencesAsset() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestBootAssetReferenceCountIncludesWindowsISOSelection(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	ownerResult, err := store.db.ExecContext(ctx, `INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)`, "pxe-owner", "pxe-owner@example.test", "hash")
	if err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	ownerID, err := ownerResult.LastInsertId()
	if err != nil {
		t.Fatalf("read owner ID: %v", err)
	}
	orgResult, err := store.db.ExecContext(ctx, `INSERT INTO organizations (slug, name, owner_id) VALUES (?, ?, ?)`, "pxe-org", "PXE Org", ownerID)
	if err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	orgID, err := orgResult.LastInsertId()
	if err != nil {
		t.Fatalf("read organization ID: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `INSERT INTO org_boot_profiles (org_id, name, asset_id, architecture, firmware, boot_selection, access_policy) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		orgID, "Windows profile", 10, "amd64", "uefi", `{"path":"ipxe.efi","windows_iso_asset_id":11}`, `{}`); err != nil {
		t.Fatalf("insert boot profile: %v", err)
	}
	for assetID, want := range map[int64]int64{10: 1, 11: 1, 12: 0} {
		got, err := store.BootAssetReferenceCount(ctx, assetID)
		if err != nil || got != want {
			t.Errorf("BootAssetReferenceCount(%d) = (%d, %v), want (%d, nil)", assetID, got, err, want)
		}
	}
}
