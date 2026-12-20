package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

func (h *Handler) webPXEAsset(w http.ResponseWriter, r *http.Request) {
	profileID, err := strconv.ParseInt(r.PathValue("profile_id"), 10, 64)
	if err != nil || profileID < 1 || h.svc == nil || h.admin == nil || h.dataDir == "" || h.clientIP == nil {
		http.NotFound(w, r)
		return
	}
	clientIP := net.ParseIP(h.clientIP(r))
	profile, err := h.svc.BootProfileForHTTPDelivery(r.Context(), profileID, clientIP)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	requestedPath := r.PathValue("asset_path")
	if requestedPath == "windows.iso" {
		asset, ok := h.windowsISOAsset(r, profile)
		if !ok {
			http.NotFound(w, r)
			return
		}
		h.servePXEAsset(w, r, asset)
		return
	}
	asset, err := h.admin.PublishedBootAsset(r.Context(), profile.AssetID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	expectedPath, ok := bootProfileDeliveryPath(profile, asset.OriginalFilename)
	if !ok || !validPXERelativePath(expectedPath) || requestedPath != expectedPath {
		http.NotFound(w, r)
		return
	}
	h.servePXEAsset(w, r, asset)
}

func (h *Handler) webPXEWindowsScript(w http.ResponseWriter, r *http.Request) {
	profileID, err := strconv.ParseInt(r.PathValue("profile_id"), 10, 64)
	if err != nil || profileID < 1 || h.svc == nil || h.admin == nil || h.dataDir == "" || h.clientIP == nil || h.publicURLs == nil {
		http.NotFound(w, r)
		return
	}
	profile, err := h.svc.BootProfileForHTTPDelivery(r.Context(), profileID, net.ParseIP(h.clientIP(r)))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_, hasBootPath := bootProfileDeliveryPath(profile, "ipxe.efi")
	asset, hasISO := h.windowsISOAsset(r, profile)
	if !hasBootPath || !hasISO {
		http.NotFound(w, r)
		return
	}
	isoFile, _, err := openBootAssetFile(h.dataDir, asset.StorageKey)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_ = isoFile.Close()
	baseURL := strings.TrimSuffix(h.publicURLs.BaseURLPrefix(r), "/")
	path := baseURL + fmt.Sprintf("/pxeboot/%d/windows.iso", profile.ID)
	isoURL := h.publicURLs.BuildURL(r, path)
	if isoURL == "" || (!strings.HasPrefix(isoURL, "http://") && !strings.HasPrefix(isoURL, "https://")) {
		http.NotFound(w, r)
		return
	}
	script := "#!ipxe\nsanboot --drive 0x80 --no-describe " + isoURL + "\n"
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(script)))
	_, _ = w.Write([]byte(script))
}

func (h *Handler) windowsISOAsset(r *http.Request, profile store.OrgBootProfile) (admin.BootAsset, bool) {
	assetID, ok := service.OrgPXEWindowsISOAssetID(profile.BootSelection)
	if !ok {
		return admin.BootAsset{}, false
	}
	asset, err := h.admin.PublishedBootAsset(r.Context(), assetID)
	if err != nil || !strings.EqualFold(filepath.Ext(asset.OriginalFilename), ".iso") {
		return admin.BootAsset{}, false
	}
	return asset, true
}

func (h *Handler) servePXEAsset(w http.ResponseWriter, r *http.Request, asset admin.BootAsset) {
	file, info, err := openBootAssetFile(h.dataDir, asset.StorageKey)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = file.Close() }()
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", bootAssetDisposition(asset.OriginalFilename, asset.ID))
	w.Header().Set("ETag", `"`+asset.SHA256+`"`)
	w.Header().Set("Content-Type", bootAssetContentType(asset.OriginalFilename))
	http.ServeContent(w, r, asset.OriginalFilename, info.ModTime(), file)
}

func bootProfileDeliveryPath(profile store.OrgBootProfile, filename string) (string, bool) {
	selectionJSON := bytes.TrimSpace(profile.BootSelection)
	if len(selectionJSON) == 0 || string(selectionJSON) == `{}` {
		return filename, true
	}
	var selection map[string]json.RawMessage
	if err := json.Unmarshal(selectionJSON, &selection); err != nil || selection == nil {
		return "", false
	}
	pathJSON, configured := selection["path"]
	if !configured {
		return filename, true
	}
	var configuredPath string
	if err := json.Unmarshal(pathJSON, &configuredPath); err != nil || configuredPath == "" {
		return "", false
	}
	return configuredPath, true
}

func validPXERelativePath(value string) bool {
	return value != "" && value != "." && !strings.Contains(value, `\`) && !strings.ContainsRune(value, '\x00') && fs.ValidPath(value) && path.Clean(value) == value
}

func openBootAssetFile(dataDir, storageKey string) (*os.File, os.FileInfo, error) {
	if dataDir == "" || !strings.HasPrefix(storageKey, "objects/") || strings.Contains(storageKey, `\`) ||
		!fs.ValidPath(storageKey) || path.Clean(storageKey) != storageKey || strings.Count(storageKey, "/") != 1 {
		return nil, nil, os.ErrNotExist
	}
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = dataRoot.Close() }()
	assetRoot, err := dataRoot.OpenRoot(filepath.ToSlash(filepath.Join("boot", "assets")))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = assetRoot.Close() }()
	file, err := assetRoot.Open(storageKey)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if err == nil {
			err = fs.ErrInvalid
		}
		return nil, nil, err
	}
	return file, info, nil
}

func bootAssetDisposition(filename string, id int64) string {
	if filename == "" {
		filename = "boot-asset-" + strconv.FormatInt(id, 10)
	}
	value := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
	if value == "" {
		return `attachment; filename="boot-asset-` + strconv.FormatInt(id, 10) + `"`
	}
	return value
}

func bootAssetContentType(filename string) string {
	contentType := mime.TypeByExtension(filepath.Ext(filename))
	if contentType == "" {
		return "application/octet-stream"
	}
	return contentType
}
