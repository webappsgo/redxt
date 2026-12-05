package store

import (
	"bytes"
	"context"
	"testing"

	"github.com/webappsgo/redxt/src/avatar"
)

func TestUserAndOrganizationAvatarStorageAndReset(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "avatar-owner", "avatar-owner@example.test")
	org := makeOrg(t, s, "avatar-team", account.ID)
	asset := avatar.Asset{
		Original: []byte("original-raster"),
		Variants: map[int][]byte{256: []byte("256"), 128: []byte("128"), 64: []byte("64"), 32: []byte("32")},
	}

	if err := s.SaveUserAvatar(ctx, account.ID, asset); err != nil {
		t.Fatalf("SaveUserAvatar: %v", err)
	}
	storedUser, err := s.UserAvatarAsset(ctx, account.ID)
	if err != nil {
		t.Fatalf("UserAvatarAsset: %v", err)
	}
	if !bytes.Equal(storedUser.Original, asset.Original) || !bytes.Equal(storedUser.Variants[128], asset.Variants[128]) {
		t.Fatal("stored user avatar differs from upload")
	}
	userRow, err := s.UserByID(ctx, account.ID)
	if err != nil || userRow.AvatarType != "upload" || userRow.AvatarURL == "" {
		t.Fatalf("user avatar selection = (%q, %q), error = %v", userRow.AvatarType, userRow.AvatarURL, err)
	}

	if err := s.SaveOrgAvatar(ctx, org.ID, asset); err != nil {
		t.Fatalf("SaveOrgAvatar: %v", err)
	}
	storedOrg, err := s.OrgAvatarAsset(ctx, org.ID)
	if err != nil {
		t.Fatalf("OrgAvatarAsset: %v", err)
	}
	if !bytes.Equal(storedOrg.Original, asset.Original) || !bytes.Equal(storedOrg.Variants[32], asset.Variants[32]) {
		t.Fatal("stored organization avatar differs from upload")
	}
	orgRow, err := s.OrgByID(ctx, org.ID)
	if err != nil || orgRow.AvatarType != "upload" || orgRow.AvatarURL == "" {
		t.Fatalf("organization avatar selection = (%q, %q), error = %v", orgRow.AvatarType, orgRow.AvatarURL, err)
	}

	if err := s.ResetUserAvatar(ctx, account.ID); err != nil {
		t.Fatalf("ResetUserAvatar: %v", err)
	}
	if _, err := s.UserAvatarAsset(ctx, account.ID); err == nil {
		t.Fatal("user avatar remained after reset")
	}
	userRow, err = s.UserByID(ctx, account.ID)
	if err != nil || userRow.AvatarType != "gravatar" || userRow.AvatarURL != "" {
		t.Fatalf("user reset selection = (%q, %q), error = %v", userRow.AvatarType, userRow.AvatarURL, err)
	}

	if err := s.ResetOrgAvatar(ctx, org.ID); err != nil {
		t.Fatalf("ResetOrgAvatar: %v", err)
	}
	if _, err := s.OrgAvatarAsset(ctx, org.ID); err == nil {
		t.Fatal("organization avatar remained after reset")
	}
	orgRow, err = s.OrgByID(ctx, org.ID)
	if err != nil || orgRow.AvatarType != "gravatar" || orgRow.AvatarURL != "" {
		t.Fatalf("organization reset selection = (%q, %q), error = %v", orgRow.AvatarType, orgRow.AvatarURL, err)
	}
}
