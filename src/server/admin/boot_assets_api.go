package admin

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
)

const bootAssetRequestOverhead = 1 << 20

type bootAssetImportInput struct {
	URL            string `json:"url"`
	MaxSize        int64  `json:"max_size"`
	ExpectedDigest string `json:"expected_digest"`
}

type bootAssetUpload struct {
	StorageKey     string
	Size           int64
	Digest         string
	Filename       string
	Name           string
	ExpectedDigest string
}

func (h *Handler) apiBootAssets(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit, offset, valid := bootAssetPage(r)
		if !valid {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		assets, err := h.svc.store.ListBootAssets(r.Context(), limit, offset)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOKWithPagination(w, map[string]any{"assets": assets}, map[string]any{"limit": limit, "offset": offset})
	case http.MethodPost:
		h.apiUploadBootAsset(w, r, auth)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiBootAssetContent(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("asset_id"), 10, 64)
	if err != nil || id < 1 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	asset, err := h.svc.PublishedBootAsset(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	file, err := openBootAssetFile(h.dataDir, asset.StorageKey)
	if errors.Is(err, fs.ErrNotExist) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || info.Size() != asset.SizeBytes {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-SHA256", asset.SHA256)
	w.Header().Set("X-Content-Length", strconv.FormatInt(asset.SizeBytes, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if asset.OriginalFilename != "" {
		if value := mime.FormatMediaType("attachment", map[string]string{"filename": asset.OriginalFilename}); value != "" {
			w.Header().Set("Content-Disposition", value)
		}
	}
	http.ServeContent(w, r, "boot-asset", asset.UpdatedAt, file)
}

func (h *Handler) apiBootAsset(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("asset_id"), 10, 64)
	if err != nil || id < 1 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		asset, err := h.svc.store.BootAssetByID(r.Context(), id, false)
		if errors.Is(err, ErrNotFound) {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, asset)
	case http.MethodDelete:
		asset, err := h.svc.store.RevokeBootAsset(r.Context(), id)
		if errors.Is(err, ErrNotFound) {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		if errors.Is(err, ErrConflict) {
			_ = apierror.SendErrorCode(w, apierror.CodeConflict)
			return
		}
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		actorType, actorID := bootAssetActor(auth)
		if err := appendBootAssetAudit(r.Context(), h.svc.store, asset, "revoked", actorType, actorID, map[string]any{"sha256": asset.SHA256}); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if err := removeBootAssetFile(h.dataDir, asset.StorageKey); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditAPI(r.Context(), "boot_asset.revoked", actorID, map[string]any{"asset_id": id, "name": asset.Name}, true)
		_ = apierror.SendOK(w, map[string]any{"id": id, "message": "Boot asset revoked"})
	default:
		w.Header().Set("Allow", "GET, HEAD, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiImportBootAsset(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	var input bootAssetImportInput
	if !decodeBootAssetImport(w, r, &input) {
		return
	}
	if input.MaxSize < 1 || input.ExpectedDigest != "" && !validBootAssetDigest(input.ExpectedDigest) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	usage, err := disk.Usage(h.dataDir)
	if err != nil || usage == nil || usage.Free == 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	freeCap := usage.Free - usage.Free/10
	if uint64(input.MaxSize) > freeCap {
		_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
		return
	}
	ctx := r.Context()
	response, host, err := openBootAssetImport(ctx, input.URL, input.MaxSize)
	if errors.Is(err, errBootAssetTooLarge) {
		_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
		return
	}
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	defer func() { _ = response.Body.Close() }()
	filename := bootAssetFilename(response.Request.URL.Path, host)
	asset, err := h.persistBootAsset(ctx, response.Body, filename, filename, input.ExpectedDigest, input.MaxSize, "import", host, auth)
	if errors.Is(err, errBootAssetTooLarge) {
		_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
		return
	}
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = apierror.SendOK(w, asset)
}

func (h *Handler) apiUploadBootAsset(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	limit := h.config.Server.PXE.MaxUploadBytes.Bytes()
	if limit <= 0 || limit > int64(^uint64(0)>>1)-bootAssetRequestOverhead {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	upload, code := readBootAssetUpload(w, r, h.dataDir, limit, false)
	if code != "" {
		_ = apierror.SendErrorCode(w, code)
		return
	}
	asset, err := h.createBootAsset(r.Context(), upload.StorageKey, upload.Size, upload.Digest, upload.Filename, upload.Name, "upload", "", auth)
	if err != nil {
		_ = removeBootAssetFile(h.dataDir, upload.StorageKey)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = apierror.SendOK(w, asset)
}

func readBootAssetUpload(w http.ResponseWriter, r *http.Request, dataDir string, limit int64, allowCSRFField bool) (bootAssetUpload, string) {
	if limit <= 0 || limit > int64(^uint64(0)>>1)-bootAssetRequestOverhead {
		return bootAssetUpload{}, apierror.CodeServerError
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit+bootAssetRequestOverhead)
	reader, err := r.MultipartReader()
	if err != nil {
		return bootAssetUpload{}, apierror.CodeBadRequest
	}
	var upload bootAssetUpload
	seen := make(map[string]bool)
	for {
		part, partErr := reader.NextPart()
		if errors.Is(partErr, io.EOF) {
			break
		}
		if partErr != nil {
			removeUploadFile(dataDir, upload.StorageKey)
			var maxBytesErr *http.MaxBytesError
			if errors.As(partErr, &maxBytesErr) {
				return bootAssetUpload{}, apierror.CodePayloadTooLarge
			}
			return bootAssetUpload{}, apierror.CodeBadRequest
		}
		field := part.FormName()
		validField := field == "file" || field == "name" || field == "expected_digest" || allowCSRFField && field == "csrf_token"
		if seen[field] || !validField {
			_ = part.Close()
			removeUploadFile(dataDir, upload.StorageKey)
			return bootAssetUpload{}, apierror.CodeBadRequest
		}
		seen[field] = true
		if field == "file" {
			upload.Filename = bootAssetFilename(part.FileName(), "")
			if upload.Filename == "" {
				_ = part.Close()
				removeUploadFile(dataDir, upload.StorageKey)
				return bootAssetUpload{}, apierror.CodeBadRequest
			}
			upload.StorageKey, upload.Size, upload.Digest, err = saveBootAsset(dataDir, part, limit, "")
			_ = part.Close()
			if err != nil {
				var maxBytesErr *http.MaxBytesError
				if errors.Is(err, errBootAssetTooLarge) || errors.As(err, &maxBytesErr) {
					return bootAssetUpload{}, apierror.CodePayloadTooLarge
				}
				return bootAssetUpload{}, apierror.CodeBadRequest
			}
			continue
		}
		value, readErr := io.ReadAll(io.LimitReader(part, 4097))
		_ = part.Close()
		if readErr != nil || len(value) > 4096 || part.FileName() != "" {
			removeUploadFile(dataDir, upload.StorageKey)
			return bootAssetUpload{}, apierror.CodeBadRequest
		}
		switch field {
		case "name":
			upload.Name = strings.TrimSpace(string(value))
		case "expected_digest":
			upload.ExpectedDigest = strings.TrimSpace(string(value))
		case "csrf_token":
		}
	}
	if upload.StorageKey == "" || upload.ExpectedDigest != "" && (!validBootAssetDigest(upload.ExpectedDigest) || !constantDigestEqual(upload.Digest, upload.ExpectedDigest)) {
		removeUploadFile(dataDir, upload.StorageKey)
		return bootAssetUpload{}, apierror.CodeBadRequest
	}
	if upload.Name == "" {
		upload.Name = upload.Filename
	}
	if len(upload.Name) > 200 || containsControlCharacter(upload.Name) {
		removeUploadFile(dataDir, upload.StorageKey)
		return bootAssetUpload{}, apierror.CodeBadRequest
	}
	return upload, ""
}

func removeUploadFile(dataDir, storageKey string) {
	if storageKey != "" {
		_ = removeBootAssetFile(dataDir, storageKey)
	}
}

func (h *Handler) persistBootAsset(ctx context.Context, source io.Reader, filename, name, expectedDigest string, limit int64, sourceKind, sourceHost string, auth apiTokenAuth) (BootAsset, error) {
	storageKey, size, digest, err := saveBootAsset(h.dataDir, source, limit, expectedDigest)
	if err != nil {
		return BootAsset{}, err
	}
	asset, err := h.createBootAsset(ctx, storageKey, size, digest, filename, name, sourceKind, sourceHost, auth)
	if err != nil {
		_ = removeBootAssetFile(h.dataDir, storageKey)
	}
	return asset, err
}

func (h *Handler) createBootAsset(ctx context.Context, storageKey string, size int64, digest, filename, name, sourceKind, sourceHost string, auth apiTokenAuth) (BootAsset, error) {
	actorType, actorID := bootAssetActor(auth)
	asset, err := h.svc.store.CreateBootAsset(ctx, BootAsset{
		Name: name, OriginalFilename: filename, StorageKey: storageKey, SizeBytes: size,
		SHA256: digest, SourceKind: sourceKind, SourceHost: sourceHost,
		State: "published", VerificationStatus: "verified", CreatedBy: actorID,
	})
	if err != nil {
		return BootAsset{}, err
	}
	if err := appendBootAssetAudit(ctx, h.svc.store, asset, "published", actorType, actorID, map[string]any{
		"size_bytes": size, "sha256": digest, "source_kind": sourceKind,
	}); err != nil {
		_ = h.svc.store.SetBootAssetState(ctx, asset.ID, "error", "failed")
		return BootAsset{}, err
	}
	h.auditAPI(ctx, "boot_asset.published", actorID, map[string]any{"asset_id": asset.ID, "name": asset.Name, "size_bytes": size, "sha256": digest}, true)
	return asset, nil
}

func appendBootAssetAudit(ctx context.Context, store *Store, asset BootAsset, action, actorType, actorID string, details map[string]any) error {
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	return store.AppendBootAssetAudit(ctx, BootAssetAudit{
		AssetID: &asset.ID, AssetName: asset.Name, Action: action,
		ActorType: actorType, ActorID: actorID, Details: string(encoded),
	})
}

func bootAssetActor(auth apiTokenAuth) (string, string) {
	if auth.operator {
		return "operator", "operator"
	}
	return "admin", strconv.FormatInt(auth.adminID, 10)
}

func bootAssetPage(r *http.Request) (int, int, bool) {
	limit, offset := 50, 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			return 0, 0, false
		}
		limit = parsed
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			return 0, 0, false
		}
		offset = parsed
	}
	return limit, offset, true
}

func decodeBootAssetImport(w http.ResponseWriter, r *http.Request, target *bootAssetImportInput) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.Decode(new(any)) != io.EOF {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	return true
}

func bootAssetFilename(value, fallback string) string {
	filename := path.Base(strings.ReplaceAll(strings.TrimSpace(value), `\`, "/"))
	if filename == "." || filename == "/" || filename == "" {
		filename = fallback
	}
	if len(filename) > 255 {
		filename = filename[:255]
	}
	return filename
}

func validBootAssetDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func constantDigestEqual(actual, expected string) bool {
	actualBytes, actualErr := hex.DecodeString(actual)
	expectedBytes, expectedErr := hex.DecodeString(expected)
	if actualErr != nil || expectedErr != nil || len(actualBytes) != len(expectedBytes) {
		return false
	}
	return subtle.ConstantTimeCompare(actualBytes, expectedBytes) == 1
}
