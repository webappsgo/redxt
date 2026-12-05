package service

import (
	"context"
	"fmt"

	"github.com/webappsgo/redxt/src/avatar"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/user"
)

// AvatarSettings describes the selected source and its server-owned URLs.
type AvatarSettings struct {
	Type string            `json:"type"`
	URLs map[string]string `json:"urls"`
}

// UploadUserAvatar validates and stores the authenticated user's raster image.
func (s *Service) UploadUserAvatar(ctx context.Context, userID int64, encoded []byte) (AvatarSettings, error) {
	if !s.users().Profile.AllowAvatar {
		return AvatarSettings{}, ErrDisabled
	}
	asset, err := avatar.Process(encoded)
	if err != nil {
		return AvatarSettings{}, validationError(err.Error())
	}
	if err := s.store.SaveUserAvatar(ctx, userID, asset); err != nil {
		return AvatarSettings{}, mapStoreErr(err)
	}
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return AvatarSettings{}, mapStoreErr(err)
	}
	return userAvatarSettingsFor(account), nil
}

// SetUserAvatar selects Gravatar or an uploaded image; external URLs are rejected.
func (s *Service) SetUserAvatar(ctx context.Context, userID int64, kind string) (AvatarSettings, error) {
	if !s.users().Profile.AllowAvatar {
		return AvatarSettings{}, ErrDisabled
	}
	switch kind {
	case "gravatar":
		if err := s.store.ResetUserAvatar(ctx, userID); err != nil {
			return AvatarSettings{}, mapStoreErr(err)
		}
	case "upload":
		if _, err := s.store.UserAvatarAsset(ctx, userID); err != nil {
			return AvatarSettings{}, mapStoreErr(err)
		}
		account, err := s.store.UserByID(ctx, userID)
		if err != nil {
			return AvatarSettings{}, mapStoreErr(err)
		}
		if err := s.store.SetUserAvatarSelection(ctx, userID, "upload", userAvatarPath(userID, "original")); err != nil {
			return AvatarSettings{}, mapStoreErr(err)
		}
		account.AvatarType = "upload"
		account.AvatarURL = userAvatarPath(userID, "original")
	default:
		return AvatarSettings{}, validationError("avatar type must be gravatar or upload; external URLs are unsupported")
	}
	return s.UserAvatarSettings(ctx, userID)
}

// UserAvatarSettings returns the owner's current avatar selection.
func (s *Service) UserAvatarSettings(ctx context.Context, userID int64) (AvatarSettings, error) {
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return AvatarSettings{}, mapStoreErr(err)
	}
	return userAvatarSettingsFor(account), nil
}

// UserAvatarAsset returns the owner's normalized image variants.
func (s *Service) UserAvatarAsset(ctx context.Context, userID int64) (avatar.Asset, error) {
	asset, err := s.store.UserAvatarAsset(ctx, userID)
	return asset, mapStoreErr(err)
}

// UserAvatarAssetForViewer hides private profiles and missing uploads alike.
func (s *Service) UserAvatarAssetForViewer(ctx context.Context, userID, viewerID int64) (avatar.Asset, error) {
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return avatar.Asset{}, ErrNotFound
	}
	if _, err := s.UserProfile(ctx, account.Username, viewerID); err != nil {
		return avatar.Asset{}, ErrNotFound
	}
	return s.UserAvatarAsset(ctx, userID)
}

// OrgAvatarAssetByIDForViewer hides private organizations and missing uploads alike.
func (s *Service) OrgAvatarAssetByIDForViewer(ctx context.Context, orgID, viewerID int64) (avatar.Asset, error) {
	org, err := s.store.OrgByID(ctx, orgID)
	if err != nil {
		return avatar.Asset{}, ErrNotFound
	}
	if _, err := s.OrgProfile(ctx, org.Slug, viewerID); err != nil {
		return avatar.Asset{}, ErrNotFound
	}
	return s.OrgAvatarAsset(ctx, org.Slug, viewerID)
}

// UploadOrgAvatar stores a raster image after checking organization settings permission.
func (s *Service) UploadOrgAvatar(ctx context.Context, slug string, actorID int64, encoded []byte) (AvatarSettings, error) {
	org, err := s.store.OrgBySlug(ctx, slug)
	if err != nil {
		return AvatarSettings{}, mapStoreErr(err)
	}
	if _, err := s.require(ctx, org.ID, actorID, user.PermOrgSettings); err != nil {
		return AvatarSettings{}, err
	}
	asset, err := avatar.Process(encoded)
	if err != nil {
		return AvatarSettings{}, validationError(err.Error())
	}
	if err := s.store.SaveOrgAvatar(ctx, org.ID, asset); err != nil {
		return AvatarSettings{}, mapStoreErr(err)
	}
	return orgAvatarSettings(org.ID), nil
}

// SetOrgAvatar selects Gravatar or a previously uploaded organization image.
func (s *Service) SetOrgAvatar(ctx context.Context, slug string, actorID int64, kind string) (AvatarSettings, error) {
	org, err := s.store.OrgBySlug(ctx, slug)
	if err != nil {
		return AvatarSettings{}, mapStoreErr(err)
	}
	if _, err := s.require(ctx, org.ID, actorID, user.PermOrgSettings); err != nil {
		return AvatarSettings{}, err
	}
	switch kind {
	case "gravatar":
		if err := s.store.ResetOrgAvatar(ctx, org.ID); err != nil {
			return AvatarSettings{}, mapStoreErr(err)
		}
	case "upload":
		if _, err := s.store.OrgAvatarAsset(ctx, org.ID); err != nil {
			return AvatarSettings{}, mapStoreErr(err)
		}
		if err := s.store.SetOrgAvatarSelection(ctx, org.ID, "upload", orgAvatarPath(org.ID, "original")); err != nil {
			return AvatarSettings{}, mapStoreErr(err)
		}
	default:
		return AvatarSettings{}, validationError("avatar type must be gravatar or upload; external URLs are unsupported")
	}
	return orgAvatarSettings(org.ID), nil
}

// OrgAvatarSettings returns an organization's selection to a visible member or visitor.
func (s *Service) OrgAvatarSettings(ctx context.Context, slug string, viewerID int64) (AvatarSettings, error) {
	org, err := s.store.OrgBySlug(ctx, slug)
	if err != nil {
		return AvatarSettings{}, mapStoreErr(err)
	}
	if _, err := s.OrgProfile(ctx, slug, viewerID); err != nil {
		return AvatarSettings{}, err
	}
	return organizationAvatarSettings(org), nil
}

// OrgAvatarAsset returns an organization's variants only to a visible viewer.
func (s *Service) OrgAvatarAsset(ctx context.Context, slug string, viewerID int64) (avatar.Asset, error) {
	org, err := s.store.OrgBySlug(ctx, slug)
	if err != nil {
		return avatar.Asset{}, mapStoreErr(err)
	}
	if _, err := s.OrgProfile(ctx, slug, viewerID); err != nil {
		return avatar.Asset{}, err
	}
	asset, err := s.store.OrgAvatarAsset(ctx, org.ID)
	return asset, mapStoreErr(err)
}

func userAvatarSettingsFor(account model.User) AvatarSettings {
	if account.AvatarType == "upload" {
		return AvatarSettings{Type: "upload", URLs: avatarURLs(userAvatarPath(account.ID, "original"), account.ID, "user")}
	}
	return AvatarSettings{Type: "gravatar", URLs: avatarURLsForEmail(account.ContactEmail())}
}

func orgAvatarSettings(orgID int64) AvatarSettings {
	return AvatarSettings{Type: "upload", URLs: avatarURLs(orgAvatarPath(orgID, "original"), orgID, "org")}
}

func organizationAvatarSettings(org model.Org) AvatarSettings {
	if org.AvatarType == "upload" {
		return AvatarSettings{Type: "upload", URLs: avatarURLs(orgAvatarPath(org.ID, "original"), org.ID, "org")}
	}
	return AvatarSettings{Type: "gravatar", URLs: identiconURLs(org.Slug)}
}

func avatarURLs(original string, id int64, ownerType string) map[string]string {
	urls := map[string]string{
		"original": original,
		"256":      fmt.Sprintf("/uploads/avatars/%s_%d_256.png", ownerType, id),
		"128":      fmt.Sprintf("/uploads/avatars/%s_%d_128.png", ownerType, id),
		"64":       fmt.Sprintf("/uploads/avatars/%s_%d_64.png", ownerType, id),
		"32":       fmt.Sprintf("/uploads/avatars/%s_%d_32.png", ownerType, id),
	}
	addAvatarGraphQLAliases(urls)
	return urls
}

func avatarURLsForEmail(email string) map[string]string {
	urls := map[string]string{"original": avatar.GravatarURL(email, 1024), "256": avatar.GravatarURL(email, 256), "128": avatar.GravatarURL(email, 128), "64": avatar.GravatarURL(email, 64), "32": avatar.GravatarURL(email, 32)}
	addAvatarGraphQLAliases(urls)
	return urls
}

func identiconURLs(slug string) map[string]string {
	urls := map[string]string{"original": avatar.IdenticonURL(slug, 1024), "256": avatar.IdenticonURL(slug, 256), "128": avatar.IdenticonURL(slug, 128), "64": avatar.IdenticonURL(slug, 64), "32": avatar.IdenticonURL(slug, 32)}
	addAvatarGraphQLAliases(urls)
	return urls
}

func addAvatarGraphQLAliases(urls map[string]string) {
	for _, size := range []string{"256", "128", "64", "32"} {
		urls["size"+size] = urls[size]
	}
}

func userAvatarPath(userID int64, size string) string {
	return fmt.Sprintf("/uploads/avatars/user_%d_%s.png", userID, size)
}

func orgAvatarPath(orgID int64, size string) string {
	return fmt.Sprintf("/uploads/avatars/org_%d_%s.png", orgID, size)
}

func userAvatarURL(account model.User, size int) string {
	if account.AvatarType == "upload" {
		return userAvatarPath(account.ID, fmt.Sprint(size))
	}
	return avatar.GravatarURL(account.ContactEmail(), size)
}

func orgAvatarURL(org model.Org, size int) string {
	if org.AvatarType == "upload" {
		return orgAvatarPath(org.ID, fmt.Sprint(size))
	}
	return avatar.IdenticonURL(org.Slug, size)
}
