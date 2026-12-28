package admin

import (
	"archive/zip"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/overlay"
)

const maxTorKeyUpload = 1 << 20

type torPageData struct {
	Enabled             bool
	UseNetwork          bool
	AllowUserPreference bool
	Status              string
	BinaryPath          string
	BinaryVersion       string
	OnionAddress        string
	Uptime              string
	CircuitsActive      int
	ManagerAvailable    bool
	Vanity              overlay.TorVanityStatus
	VanityElapsed       string
	MaxWorkers          int
	DefaultWorkers      int
}

func (h *Handler) torPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	h.renderTorPage(w, r, http.StatusOK, "")
}

func (h *Handler) renderTorPage(w http.ResponseWriter, r *http.Request, status int, message string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	cfg := h.config.Server.Tor
	data := torPageData{
		Enabled: cfg.Enabled, UseNetwork: cfg.UseNetwork,
		AllowUserPreference: cfg.AllowUserPreference, Status: "unavailable",
		BinaryPath: cfg.Binary, Vanity: overlay.TorVanityStatus{State: "idle", Candidates: []string{}},
	}
	if data.BinaryPath == "" {
		if path, err := exec.LookPath("tor"); err == nil {
			data.BinaryPath = path
		}
	}
	var managerAddress string
	if h.torManager != nil {
		if manager := h.torManager(); manager != nil {
			data.ManagerAvailable = true
			status := manager.Status()
			data.Status = status.State
			data.BinaryPath = status.BinaryPath
			data.BinaryVersion = status.BinaryVersion
			data.CircuitsActive = status.CircuitsActive
			if status.UptimeSeconds > 0 {
				data.Uptime = (time.Duration(status.UptimeSeconds) * time.Second).String()
			}
			managerAddress = status.OnionAddress
			data.Vanity = manager.VanityStatus()
			data.VanityElapsed = (time.Duration(data.Vanity.ElapsedSeconds) * time.Second).String()
		}
	}
	data.MaxWorkers = runtime.NumCPU()
	data.DefaultWorkers = data.MaxWorkers - 1
	if data.DefaultWorkers < 1 {
		data.DefaultWorkers = 1
	}
	if !data.ManagerAvailable {
		if !cfg.Enabled {
			data.Status = "disabled"
		} else if data.BinaryPath == "" {
			data.Status = "not_installed"
		} else {
			data.Status = "unavailable"
		}
	}
	if h.overlayAddresses != nil {
		data.OnionAddress, _ = h.overlayAddresses()
	}
	if data.OnionAddress == "" {
		data.OnionAddress = managerAddress
	}
	page := h.page(w, r, h.translate(w, r, "admin_tor.title"), data)
	if status >= http.StatusBadRequest {
		page.Error = message
	} else if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_tor.saved")
	} else if r.URL.Query().Get("regenerated") == "1" {
		page.Notice = h.translate(w, r, "admin_tor.regenerated")
	} else if r.URL.Query().Get("imported") == "1" {
		page.Notice = h.translate(w, r, "admin_tor.imported")
	} else if r.URL.Query().Get("vanity_applied") == "1" {
		page.Notice = h.translate(w, r, "admin_tor.vanity_applied")
	}
	if err := h.templates.Render(w, status, "admintor", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveTorPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderTorPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	old := h.config.Server.Tor
	updated := old
	var err error
	updated.Enabled, err = torBooleanForm(r, "enabled")
	if err == nil {
		updated.UseNetwork, err = torBooleanForm(r, "use_network")
	}
	if err == nil {
		updated.AllowUserPreference, err = torBooleanForm(r, "allow_user_preference")
	}
	if err != nil {
		h.renderTorPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_tor.boolean_error"))
		return
	}
	h.config.Server.Tor = updated
	if err := h.config.Save(); err != nil {
		h.config.Server.Tor = old
		h.renderTorPage(w, r, http.StatusInternalServerError, h.translate(w, r, "admin_tor.save_error"))
		return
	}
	var applyErr error
	if h.torConfigChanged != nil {
		applyErr = h.torConfigChanged(updated)
	} else if h.torManager != nil {
		if manager := h.torManager(); manager != nil {
			applyErr = manager.UpdateConfig(&h.config.Server.Tor)
		}
	}
	if applyErr != nil {
		h.config.Server.Tor = old
		persistErr := h.config.Save()
		if persistErr != nil {
			h.renderTorPage(w, r, http.StatusInternalServerError, h.translate(w, r, "admin_tor.rollback_error"))
			return
		}
		if h.torConfigChanged != nil {
			_ = h.torConfigChanged(old)
		} else if h.torManager != nil {
			if manager := h.torManager(); manager != nil {
				_ = manager.UpdateConfig(&h.config.Server.Tor)
			}
		}
		h.renderTorPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_tor.restart_error"))
		return
	}
	if h.audit != nil {
		h.audit("tor.configuration_updated", admin.Username, map[string]any{
			"enabled": updated.Enabled, "use_network": updated.UseNetwork,
			"allow_user_preference": updated.AllowUserPreference,
		}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/tor?saved=1")
}

func torBooleanForm(r *http.Request, name string) (bool, error) {
	value := r.Form.Get(name)
	if value != "true" && value != "false" {
		return false, errors.New("invalid boolean")
	}
	return value == "true", nil
}

func (h *Handler) regenerateTorAddressPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil || r.Form.Get("confirm") != "1" {
		h.renderTorPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_tor.action_error"))
		return
	}
	if h.torManager == nil || h.torManager() == nil {
		h.renderTorPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_tor.unavailable"))
		return
	}
	address, err := h.torManager().RegenerateAddress()
	if err != nil {
		h.renderTorPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_tor.action_error"))
		return
	}
	h.config.Server.Tor.OnionAddress = address
	if h.audit != nil {
		h.audit("tor.address_regenerated", admin.Username, map[string]any{"address": address}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/tor?regenerated=1")
}

func (h *Handler) restartTorPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.torManager == nil || h.torManager() == nil {
		h.renderTorPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_tor.unavailable"))
		return
	}
	if err := h.torManager().Restart(); err != nil {
		h.renderTorPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_tor.restart_error"))
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/tor")
}

func (h *Handler) importTorKeysPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.torManager == nil || h.torManager() == nil {
		h.renderTorPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_tor.unavailable"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTorKeyUpload)
	if err := r.ParseMultipartForm(maxTorKeyUpload); err != nil {
		h.renderTorPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_tor.import_error"))
		return
	}
	if r.Form.Get("confirm") != "1" {
		h.renderTorPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_tor.import_error"))
		return
	}
	file, header, err := r.FormFile("keys")
	if err != nil {
		h.renderTorPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_tor.import_error"))
		return
	}
	var secret []byte
	var public, hostname []byte
	if strings.EqualFold(filepath.Ext(header.Filename), ".zip") {
		secret, public, hostname, err = torKeyFilesFromZip(file, header.Size)
	} else {
		secret, err = io.ReadAll(io.LimitReader(file, maxTorKeyUpload+1))
		if len(secret) > maxTorKeyUpload {
			err = errors.New("key file too large")
		}
	}
	if closeErr := file.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil || len(secret) == 0 {
		h.renderTorPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_tor.import_error"))
		return
	}
	if _, err := overlay.ValidateTorKeyFiles(secret, public, hostname); err != nil {
		h.renderTorPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_tor.import_error"))
		return
	}
	address, err := h.torManager().ApplyKeys(secret)
	if err != nil {
		h.renderTorPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_tor.import_error"))
		return
	}
	h.config.Server.Tor.OnionAddress = address
	if h.audit != nil {
		h.audit("tor.keys_imported", admin.Username, map[string]any{"address": address}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/tor?imported=1")
}

func torKeyFilesFromZip(reader io.ReaderAt, size int64) ([]byte, []byte, []byte, error) {
	archive, err := zip.NewReader(reader, size)
	if err != nil {
		return nil, nil, nil, err
	}
	files := map[string][]byte{}
	for _, item := range archive.File {
		name := filepath.Base(item.Name)
		if name != "hs_ed25519_secret_key" && name != "hs_ed25519_public_key" && name != "hostname" {
			continue
		}
		if item.FileInfo().IsDir() || item.UncompressedSize64 > maxTorKeyUpload {
			return nil, nil, nil, errors.New("invalid key archive entry")
		}
		if _, exists := files[name]; exists {
			return nil, nil, nil, errors.New("duplicate key archive entry")
		}
		stream, err := item.Open()
		if err != nil {
			return nil, nil, nil, err
		}
		contents, readErr := io.ReadAll(io.LimitReader(stream, maxTorKeyUpload+1))
		_ = stream.Close()
		if readErr != nil || len(contents) > maxTorKeyUpload {
			return nil, nil, nil, errors.New("invalid key archive entry")
		}
		files[name] = contents
	}
	secret, hasSecret := files["hs_ed25519_secret_key"]
	public, hasPublic := files["hs_ed25519_public_key"]
	hostname, hasHostname := files["hostname"]
	if !hasSecret || !hasPublic || !hasHostname {
		return nil, nil, nil, errors.New("key archive must contain all Tor key files")
	}
	return secret, public, hostname, nil
}

func (h *Handler) startTorVanityPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderTorPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_tor.vanity_invalid"))
		return
	}
	manager := h.currentTorManager()
	if manager == nil {
		h.renderTorPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_tor.unavailable"))
		return
	}
	value := strings.TrimSpace(r.Form.Get("workers"))
	workers := runtime.NumCPU() - 1
	if workers < 1 {
		workers = 1
	}
	if value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			h.renderTorPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_tor.vanity_invalid"))
			return
		}
		workers = parsed
	}
	prefix := strings.TrimSpace(r.Form.Get("prefix"))
	if !validTorVanityPrefix(prefix) {
		h.renderTorPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_tor.vanity_invalid"))
		return
	}
	if workers < 1 || workers > runtime.NumCPU() {
		h.renderTorPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_tor.vanity_invalid"))
		return
	}
	if err := manager.StartVanity(prefix, workers); err != nil {
		code := http.StatusServiceUnavailable
		status := manager.VanityStatus()
		if status.State == "running" {
			code = http.StatusConflict
		}
		message := h.translate(w, r, "admin_tor.unavailable")
		if code == http.StatusConflict {
			message = h.translate(w, r, "admin_tor.vanity_already_running") + " " + status.Prefix
		}
		h.renderTorPage(w, r, code, message)
		return
	}
	if h.audit != nil {
		h.audit("tor.vanity_started", admin.Username, map[string]any{
			"prefix": strings.ToLower(prefix), "workers": workers,
		}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/tor")
}

func (h *Handler) cancelTorVanityPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	manager := h.currentTorManager()
	if manager == nil {
		h.renderTorPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_tor.unavailable"))
		return
	}
	if !manager.CancelVanity() {
		h.renderTorPage(w, r, http.StatusConflict, h.translate(w, r, "admin_tor.vanity_not_running"))
		return
	}
	if h.audit != nil {
		h.audit("tor.vanity_cancelled", admin.Username, nil, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/tor")
}

func (h *Handler) applyTorVanityPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil || r.Form.Get("confirm") != "1" {
		h.renderTorPage(w, r, http.StatusBadRequest, h.translate(w, r, "admin_tor.vanity_apply_error"))
		return
	}
	manager := h.currentTorManager()
	if manager == nil {
		h.renderTorPage(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_tor.unavailable"))
		return
	}
	address := strings.TrimSpace(r.Form.Get("address"))
	if address == "" {
		h.renderTorPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_tor.vanity_apply_error"))
		return
	}
	newAddress, err := manager.ApplyVanity(address)
	if err != nil {
		h.renderTorPage(w, r, http.StatusUnprocessableEntity, h.translate(w, r, "admin_tor.vanity_apply_error"))
		return
	}
	h.config.Server.Tor.OnionAddress = newAddress
	if h.audit != nil {
		h.audit("tor.vanity_applied", admin.Username, map[string]any{"address": newAddress}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/tor?vanity_applied=1")
}

func (h *Handler) currentTorManager() *overlay.TorManager {
	if h.torManager == nil {
		return nil
	}
	return h.torManager()
}

func validTorVanityPrefix(prefix string) bool {
	if len(prefix) < 1 || len(prefix) > 6 {
		return false
	}
	for _, char := range prefix {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return false
		}
	}
	return true
}
