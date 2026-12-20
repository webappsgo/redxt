package startup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/store"
)

type tftpCatalogProfileStub struct {
	profile store.OrgBootProfile
	err     error
}

func (stub tftpCatalogProfileStub) OrgBootProfileForDelivery(context.Context, int64) (store.OrgBootProfile, error) {
	return stub.profile, stub.err
}

type tftpCatalogAssetStub struct {
	asset admin.BootAsset
	err   error
}

func (stub tftpCatalogAssetStub) PublishedBootAsset(context.Context, int64) (admin.BootAsset, error) {
	return stub.asset, stub.err
}

func TestPXECatalogOpenerRequiresPublishedProfilePathAndConfinedObject(t *testing.T) {
	dataDir := t.TempDir()
	objectDir := filepath.Join(dataDir, "boot", "assets", "objects")
	if err := os.MkdirAll(objectDir, 0o700); err != nil {
		t.Fatal(err)
	}
	want := []byte("verified boot asset")
	if err := os.WriteFile(filepath.Join(objectDir, "asset-1"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	profile := store.OrgBootProfile{
		ID: 12, AssetID: 34, Enabled: true,
		BootSelection: json.RawMessage(`{"path":"boot/loader.efi"}`),
	}
	asset := admin.BootAsset{
		ID: 34, StorageKey: "objects/asset-1", State: "published", VerificationStatus: "verified",
	}
	opener := pxeCatalogOpener{
		dataDir: dataDir, profiles: tftpCatalogProfileStub{profile: profile},
		assets: tftpCatalogAssetStub{asset: asset},
	}
	file, err := opener.OpenCatalogAsset(context.Background(), "profiles/12/boot/loader.efi")
	if err != nil {
		t.Fatalf("OpenCatalogAsset: %v", err)
	}
	got, readErr := io.ReadAll(file)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || string(got) != string(want) {
		t.Fatalf("opened asset = %q, read error %v, close error %v", got, readErr, closeErr)
	}
	for _, requestPath := range []string{
		"profiles/12/boot/other.efi", "profiles/012/boot/loader.efi", "profiles/12/../boot.efi",
	} {
		if file, err := opener.OpenCatalogAsset(context.Background(), requestPath); file != nil || !errors.Is(err, os.ErrNotExist) {
			if file != nil {
				_ = file.Close()
			}
			t.Errorf("OpenCatalogAsset(%q) = %v, %v, want not found", requestPath, file, err)
		}
	}
	for _, revoked := range []admin.BootAsset{
		{ID: 34, StorageKey: "objects/asset-1", State: "revoked", VerificationStatus: "verified"},
		{ID: 34, StorageKey: "objects/asset-1", State: "published", VerificationStatus: "failed"},
		{ID: 34, StorageKey: "../asset-1", State: "published", VerificationStatus: "verified"},
	} {
		blocked := opener
		blocked.assets = tftpCatalogAssetStub{asset: revoked}
		if file, err := blocked.OpenCatalogAsset(context.Background(), "profiles/12/boot/loader.efi"); file != nil || !errors.Is(err, os.ErrNotExist) {
			if file != nil {
				_ = file.Close()
			}
			t.Errorf("unpublished or unsafe asset = %v, %v, want not found", file, err)
		}
	}
}
