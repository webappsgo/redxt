package startup

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

type pxeProfileReader interface {
	OrgBootProfileForDelivery(context.Context, int64) (store.OrgBootProfile, error)
}

type pxeBootAssetReader interface {
	PublishedBootAsset(context.Context, int64) (admin.BootAsset, error)
}

type pxeCatalogOpener struct {
	dataDir  string
	profiles pxeProfileReader
	assets   pxeBootAssetReader
}

func (o pxeCatalogOpener) OpenCatalogAsset(ctx context.Context, requestPath string) (*os.File, error) {
	if ctx == nil || o.profiles == nil || o.assets == nil {
		return nil, os.ErrNotExist
	}
	profileID, assetPath, ok := parsePXECatalogRequestPath(requestPath)
	if !ok {
		return nil, os.ErrNotExist
	}
	profile, err := o.profiles.OrgBootProfileForDelivery(ctx, profileID)
	if err != nil {
		return nil, os.ErrNotExist
	}
	selectedPath, ok := service.OrgPXEBootPath(profile)
	if !ok || selectedPath != assetPath {
		return nil, os.ErrNotExist
	}
	asset, err := o.assets.PublishedBootAsset(ctx, profile.AssetID)
	if err != nil || asset.State != "published" || asset.VerificationStatus != "verified" {
		return nil, os.ErrNotExist
	}
	return openPXECatalogObject(o.dataDir, asset.StorageKey)
}

func parsePXECatalogRequestPath(value string) (int64, string, bool) {
	const prefix = "profiles/"
	if !strings.HasPrefix(value, prefix) {
		return 0, "", false
	}
	remainder := strings.TrimPrefix(value, prefix)
	profileText, assetPath, ok := strings.Cut(remainder, "/")
	if !ok || profileText == "" || assetPath == "" {
		return 0, "", false
	}
	profileID, err := strconv.ParseInt(profileText, 10, 64)
	if err != nil || profileID < 1 || strconv.FormatInt(profileID, 10) != profileText || !safePXERelativePath(assetPath) {
		return 0, "", false
	}
	return profileID, assetPath, true
}

func safePXERelativePath(value string) bool {
	return value != "" && value != "." && !strings.Contains(value, `\`) &&
		!strings.ContainsRune(value, '\x00') && fs.ValidPath(value) && path.Clean(value) == value
}

func openPXECatalogObject(dataDir, storageKey string) (*os.File, error) {
	if dataDir == "" || !strings.HasPrefix(storageKey, "objects/") || strings.Contains(storageKey, `\`) ||
		!fs.ValidPath(storageKey) || path.Clean(storageKey) != storageKey || strings.Count(storageKey, "/") != 1 {
		return nil, os.ErrNotExist
	}
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dataRoot.Close() }()
	assetRoot, err := dataRoot.OpenRoot(filepath.ToSlash(filepath.Join("boot", "assets")))
	if err != nil {
		return nil, err
	}
	defer func() { _ = assetRoot.Close() }()
	file, err := assetRoot.Open(storageKey)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("boot asset is not a regular file")
	}
	return file, nil
}
