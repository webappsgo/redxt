package admin

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	commonformat "github.com/webappsgo/redxt/src/common/format"
)

type bootAssetPageData struct {
	Assets         []bootAssetCard
	Error          string
	HasPrevious    bool
	PreviousOffset int
	HasNext        bool
	NextOffset     int
	PageDisplay    string
}

type bootAssetCard struct {
	ID                 int64
	Name               string
	State              string
	OriginalFilename   string
	SizeDisplay        string
	SHA256             string
	SourceKind         string
	SourceHost         string
	VerificationStatus string
	ReferenceCount     int64
	CreatedAt          string
	CreatedAtDisplay   string
}

type bootAssetAddPageData struct {
	Error                 string
	UploadMaxBytesDisplay string
	ImportMaxBytes        int64
	ImportMaxBytesDisplay string
	Name                  string
	ExpectedDigest        string
	URL                   string
	MaxSize               string
}

func (h *Handler) bootAssetPageRoutes(base string) []adminPageRoute {
	return []adminPageRoute{
		{method: http.MethodGet, path: base + "/boot-assets", handler: h.bootAssetsPage},
		{method: http.MethodGet, path: base + "/boot-assets/add", handler: h.bootAssetAddPage},
		{method: http.MethodPost, path: base + "/boot-assets/add", class: "upload", handler: h.uploadBootAssetPage},
		{method: http.MethodPost, path: base + "/boot-assets/import", handler: h.importBootAssetPage},
		{method: http.MethodPost, path: base + "/boot-assets/{asset_id}/delete", handler: h.deleteBootAssetPage},
	}
}

func (h *Handler) bootAssetsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	data, status := h.bootAssetPageData(w, r, r.URL.Query().Get("offset"), admin.ID)
	notice := ""
	switch r.URL.Query().Get("result") {
	case "uploaded":
		notice = h.translate(w, r, "admin_boot_assets.uploaded")
	case "imported":
		notice = h.translate(w, r, "admin_boot_assets.imported")
	case "removed":
		notice = h.translate(w, r, "admin_boot_assets.removed")
	}
	h.renderBootAssets(w, r, status, data, notice)
}

func (h *Handler) bootAssetPageData(w http.ResponseWriter, r *http.Request, rawOffset string, adminID int64) (bootAssetPageData, int) {
	const limit = 50
	offset := 0
	if rawOffset != "" {
		parsed, err := strconv.Atoi(rawOffset)
		if err != nil || parsed < 0 {
			return bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.invalid_page")}, http.StatusBadRequest
		}
		offset = parsed
	}
	assets, err := h.svc.store.ListBootAssets(r.Context(), limit, offset)
	if err != nil {
		return bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.load_error")}, http.StatusInternalServerError
	}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, adminID)
	data := bootAssetPageData{
		Assets: assetsToCards(assets, lang), HasPrevious: offset > 0,
		PreviousOffset: max(0, offset-limit), HasNext: len(assets) == limit,
		NextOffset: offset + limit, PageDisplay: commonformat.CountInLanguage(int64(offset/limit+1), lang),
	}
	for index := range data.Assets {
		data.Assets[index].CreatedAtDisplay = formatAdminAgentTime(assets[index].CreatedAt, lang, zone, dateFormat, timeFormat).Display
		count, countErr := h.svc.store.BootAssetReferenceCount(r.Context(), data.Assets[index].ID)
		if countErr != nil {
			return bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.load_error")}, http.StatusInternalServerError
		}
		data.Assets[index].ReferenceCount = count
	}
	return data, http.StatusOK
}

func assetsToCards(assets []BootAsset, lang string) []bootAssetCard {
	cards := make([]bootAssetCard, 0, len(assets))
	for _, asset := range assets {
		created := asset.CreatedAt.UTC()
		cards = append(cards, bootAssetCard{
			ID: asset.ID, Name: asset.Name, State: asset.State,
			OriginalFilename: asset.OriginalFilename,
			SizeDisplay:      commonformat.SizeInLanguage(asset.SizeBytes, lang), SHA256: asset.SHA256,
			SourceKind: asset.SourceKind, SourceHost: asset.SourceHost,
			VerificationStatus: asset.VerificationStatus,
			CreatedAt:          created.Format(time.RFC3339),
		})
	}
	return cards
}

func (h *Handler) bootAssetAddPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	lang, _, _, _ := h.adminDisplaySettings(w, r, admin.ID)
	h.renderBootAssetAdd(w, r, http.StatusOK, h.newBootAssetAddPageData(lang), "")
}

func (h *Handler) newBootAssetAddPageData(lang string) bootAssetAddPageData {
	data := bootAssetAddPageData{UploadMaxBytesDisplay: commonformat.SizeInLanguage(h.config.Server.PXE.MaxUploadBytes.Bytes(), lang)}
	cap, err := bootAssetImportCap(h.dataDir)
	if err != nil {
		data.Error = "admin_boot_assets.disk_error"
		return data
	}
	data.ImportMaxBytes = cap
	data.ImportMaxBytesDisplay = commonformat.SizeInLanguage(cap, lang)
	return data
}

func bootAssetImportCap(dataDir string) (int64, error) {
	if strings.TrimSpace(dataDir) == "" {
		return 0, errors.New("admin: boot asset data directory is unavailable")
	}
	usage, err := disk.Usage(dataDir)
	if err != nil || usage == nil {
		return 0, errors.New("admin: boot asset disk space is unavailable")
	}
	free := usage.Free - usage.Free/10
	if free > math.MaxInt64 {
		free = math.MaxInt64
	}
	return int64(free), nil
}

func (h *Handler) uploadBootAssetPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	upload, code := readBootAssetUpload(w, r, h.dataDir, h.config.Server.PXE.MaxUploadBytes.Bytes(), true)
	if code != "" {
		lang, _, _, _ := h.adminDisplaySettings(w, r, admin.ID)
		data := h.newBootAssetAddPageData(lang)
		data.Error = uploadErrorTranslation(code)
		h.renderBootAssetAdd(w, r, httpStatusForUploadError(code), data, "")
		return
	}
	_, err := h.createBootAsset(r.Context(), upload.StorageKey, upload.Size, upload.Digest, upload.Filename, upload.Name, "upload", "", apiTokenAuth{adminID: admin.ID})
	if err != nil {
		removeUploadFile(h.dataDir, upload.StorageKey)
		lang, _, _, _ := h.adminDisplaySettings(w, r, admin.ID)
		data := h.newBootAssetAddPageData(lang)
		data.Error = h.translate(w, r, "admin_boot_assets.save_error")
		h.renderBootAssetAdd(w, r, http.StatusInternalServerError, data, "")
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/boot-assets?result=uploaded")
}

func (h *Handler) importBootAssetPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	lang, _, _, _ := h.adminDisplaySettings(w, r, admin.ID)
	data := h.newBootAssetAddPageData(lang)
	if err := parseForm(r); err != nil {
		data.Error = h.translate(w, r, "admin_boot_assets.import_invalid")
		h.renderBootAssetAdd(w, r, http.StatusBadRequest, data, "")
		return
	}
	data.URL = formValue(r, "url")
	data.MaxSize = formValue(r, "max_size")
	data.ExpectedDigest = formValue(r, "expected_digest")
	maxSize, err := strconv.ParseInt(data.MaxSize, 10, 64)
	if err != nil || maxSize < 1 || data.ExpectedDigest != "" && !validBootAssetDigest(data.ExpectedDigest) {
		data.Error = h.translate(w, r, "admin_boot_assets.import_invalid")
		h.renderBootAssetAdd(w, r, http.StatusUnprocessableEntity, data, "")
		return
	}
	freeCap, err := bootAssetImportCap(h.dataDir)
	if err != nil {
		data.Error = h.translate(w, r, "admin_boot_assets.disk_error")
		h.renderBootAssetAdd(w, r, http.StatusInternalServerError, data, "")
		return
	}
	if maxSize > freeCap {
		data.Error = h.translate(w, r, "admin_boot_assets.import_too_large")
		h.renderBootAssetAdd(w, r, http.StatusRequestEntityTooLarge, data, "")
		return
	}
	response, host, err := openBootAssetImport(r.Context(), data.URL, maxSize)
	if err != nil {
		data.Error = h.translate(w, r, "admin_boot_assets.import_invalid")
		h.renderBootAssetAdd(w, r, http.StatusUnprocessableEntity, data, "")
		return
	}
	defer func() { _ = response.Body.Close() }()
	filename := bootAssetFilename(response.Request.URL.Path, host)
	_, err = h.persistBootAsset(r.Context(), response.Body, filename, filename, data.ExpectedDigest, maxSize, "import", host, apiTokenAuth{adminID: admin.ID})
	if err != nil {
		if errors.Is(err, errBootAssetTooLarge) {
			data.Error = h.translate(w, r, "admin_boot_assets.import_too_large")
			h.renderBootAssetAdd(w, r, http.StatusRequestEntityTooLarge, data, "")
			return
		}
		data.Error = h.translate(w, r, "admin_boot_assets.import_invalid")
		h.renderBootAssetAdd(w, r, http.StatusUnprocessableEntity, data, "")
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/boot-assets?result=imported")
}

func (h *Handler) deleteBootAssetPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBootAssets(w, r, http.StatusBadRequest, bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.remove_invalid")}, "")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("asset_id"), 10, 64)
	if err != nil || id < 1 {
		h.renderBootAssets(w, r, http.StatusNotFound, bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.not_found")}, "")
		return
	}
	asset, err := h.svc.store.BootAssetByID(r.Context(), id, false)
	if errors.Is(err, ErrNotFound) {
		h.renderBootAssets(w, r, http.StatusNotFound, bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.not_found")}, "")
		return
	}
	if err != nil {
		h.renderBootAssets(w, r, http.StatusInternalServerError, bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.load_error")}, "")
		return
	}
	if formValue(r, "confirm") != asset.Name {
		h.renderBootAssets(w, r, http.StatusUnprocessableEntity, bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.confirm_required")}, "")
		return
	}
	asset, err = h.svc.store.RevokeBootAsset(r.Context(), id)
	if errors.Is(err, ErrConflict) {
		h.renderBootAssets(w, r, http.StatusConflict, bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.in_use_error")}, "")
		return
	}
	if err != nil {
		h.renderBootAssets(w, r, http.StatusInternalServerError, bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.remove_error")}, "")
		return
	}
	if err := appendBootAssetAudit(r.Context(), h.svc.store, asset, "revoked", "admin", strconv.FormatInt(admin.ID, 10), map[string]any{"sha256": asset.SHA256}); err != nil {
		h.renderBootAssets(w, r, http.StatusInternalServerError, bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.remove_error")}, "")
		return
	}
	if err := removeBootAssetFile(h.dataDir, asset.StorageKey); err != nil {
		h.renderBootAssets(w, r, http.StatusInternalServerError, bootAssetPageData{Error: h.translate(w, r, "admin_boot_assets.remove_error")}, "")
		return
	}
	if h.audit != nil {
		h.audit("boot_asset.revoked", admin.Username, map[string]any{"asset_id": id, "name": asset.Name}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/boot-assets?result=removed")
}

func uploadErrorTranslation(code string) string {
	if code == "PAYLOAD_TOO_LARGE" {
		return "admin_boot_assets.upload_too_large"
	}
	if code == "SERVER_ERROR" {
		return "admin_boot_assets.save_error"
	}
	return "admin_boot_assets.upload_invalid"
}

func httpStatusForUploadError(code string) int {
	switch code {
	case "PAYLOAD_TOO_LARGE":
		return http.StatusRequestEntityTooLarge
	case "SERVER_ERROR":
		return http.StatusInternalServerError
	default:
		return http.StatusBadRequest
	}
}

func (h *Handler) renderBootAssets(w http.ResponseWriter, r *http.Request, status int, data bootAssetPageData, notice string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_boot_assets.title"), data)
	page.Notice = notice
	if err := h.templates.Render(w, status, "adminbootassets", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) renderBootAssetAdd(w http.ResponseWriter, r *http.Request, status int, data bootAssetAddPageData, notice string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_boot_assets.add_title"), data)
	page.Notice = notice
	if err := h.templates.Render(w, status, "adminbootassetadd", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}
