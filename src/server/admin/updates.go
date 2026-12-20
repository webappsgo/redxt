package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/update"
)

// UpdateRunner is the verified update flow exposed to Server Admins.
type UpdateRunner interface {
	CheckLatest(context.Context, string, string) (*update.Release, error)
	Update(context.Context, string, string, string, string) (*update.Release, error)
}

type updateRunnerWithDataDir interface {
	UpdateWithDataDir(context.Context, string, string, string, string, string) (*update.Release, error)
}

type updateStager interface {
	StageUpdate(context.Context, *update.Release, string, string) error
}

type updateSettingsData struct {
	Branch          string
	AutoInstall     bool
	DeferDays       int
	CLIMinVersion   string
	AgentMinVersion string
	CurrentVersion  string
	LatestVersion   string
	Checked         bool
	NoUpdate        bool
}

func (h *Handler) updateSettings() updateSettingsData {
	u := h.config.Server.Update
	return updateSettingsData{
		Branch: u.Branch, AutoInstall: u.AutoInstall, DeferDays: u.DeferDays,
		CLIMinVersion: u.CLIMinVersion, AgentMinVersion: u.AgentMinVersion,
		CurrentVersion: version.Version(),
	}
}

func (h *Handler) applyUpdate(ctx context.Context) (*update.Release, bool, bool, error) {
	if h.updates == nil || h.binaryPath == "" || h.serviceName == "" {
		return nil, false, false, errors.New("admin: update service is unavailable")
	}
	if pending, err := update.ReadPendingUpdate(h.binaryPath); err != nil {
		return nil, false, false, fmt.Errorf("admin: inspect pending update: %w", err)
	} else if pending != nil {
		return nil, false, false, errors.New("admin: an update is already pending")
	}
	if h.startedElevated && runtime.GOOS != "windows" {
		stager, ok := h.updates.(updateStager)
		if !ok || h.requestRestart == nil {
			return nil, false, false, errors.New("admin: staged update restart is unavailable")
		}
		release, err := h.updates.CheckLatest(ctx, version.Version(), h.config.Server.Update.Branch)
		if err != nil || release == nil {
			return release, false, false, err
		}
		if err := stager.StageUpdate(ctx, release, h.dataDir, h.binaryPath); err != nil {
			return nil, false, false, err
		}
		return release, true, h.requestRestart(), nil
	}
	if runner, ok := h.updates.(updateRunnerWithDataDir); ok {
		release, err := runner.UpdateWithDataDir(ctx, version.Version(), h.config.Server.Update.Branch, h.dataDir, h.binaryPath, h.serviceName)
		return release, false, release != nil, err
	}
	release, err := h.updates.Update(ctx, version.Version(), h.config.Server.Update.Branch, h.binaryPath, h.serviceName)
	return release, false, release != nil, err
}

func (h *Handler) updatesPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	data := h.updateSettings()
	page := h.page(w, r, h.translate(w, r, "admin_updates.title"), data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_panel.settings_saved")
	}
	if r.URL.Query().Get("checked") == "1" {
		data.Checked = true
		data.LatestVersion = r.URL.Query().Get("latest")
		data.NoUpdate = r.URL.Query().Get("none") == "1"
		page.Data = data
	}
	if r.URL.Query().Get("applied") == "1" {
		data.Checked = true
		data.LatestVersion = r.URL.Query().Get("latest")
		data.NoUpdate = r.URL.Query().Get("none") == "1"
		page.Data = data
		page.Notice = h.translate(w, r, "admin_updates.installed")
	}
	if r.URL.Query().Get("staged") == "1" {
		data.Checked = true
		data.LatestVersion = r.URL.Query().Get("latest")
		page.Data = data
		page.Notice = h.translate(w, r, "admin_updates.staged")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminupdates", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) saveUpdateSettings(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderUpdatesError(w, r, http.StatusBadRequest, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	branch, validBranch := config.NormalizeUpdateBranch(formValue(r, "branch"))
	deferDays, err := strconv.Atoi(formValue(r, "defer_days"))
	cliMin := strings.TrimSpace(formValue(r, "cli_min_version"))
	agentMin := strings.TrimSpace(formValue(r, "agent_min_version"))
	if !validBranch || err != nil || deferDays < 0 || deferDays > 365 || len(cliMin) > 100 || len(agentMin) > 100 || strings.ContainsAny(cliMin+agentMin, "\x00\r\n") {
		h.renderUpdatesError(w, r, http.StatusBadRequest, h.translate(w, r, "admin_updates.validation_error"))
		return
	}
	previous := h.config.Server.Update
	h.config.Server.Update.Branch = branch
	h.config.Server.Update.AutoInstall = formValue(r, "auto_install") == "1"
	h.config.Server.Update.DeferDays = deferDays
	h.config.Server.Update.CLIMinVersion = cliMin
	h.config.Server.Update.AgentMinVersion = agentMin
	if err := h.config.Save(); err != nil {
		h.config.Server.Update = previous
		h.renderUpdatesError(w, r, http.StatusInternalServerError, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	if h.audit != nil {
		h.audit("admin.update.settings", admin.Username, map[string]any{"branch": branch, "auto_install": h.config.Server.Update.AutoInstall, "defer_days": deferDays}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/updates?saved=1")
}

func (h *Handler) checkForUpdates(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderUpdatesError(w, r, http.StatusBadRequest, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	release, err := h.updates.CheckLatest(ctx, version.Version(), h.config.Server.Update.Branch)
	data := h.updateSettings()
	data.Checked = true
	if err != nil {
		if h.audit != nil {
			h.audit("admin.update.check", admin.Username, map[string]any{"branch": h.config.Server.Update.Branch}, false)
		}
		h.renderUpdatesError(w, r, http.StatusBadGateway, h.translate(w, r, "admin_updates.check_error"))
		return
	}
	if release == nil {
		data.NoUpdate = true
	} else {
		data.LatestVersion = release.TagName
	}
	if h.audit != nil {
		h.audit("admin.update.check", admin.Username, map[string]any{"branch": h.config.Server.Update.Branch, "available": release != nil}, true)
	}
	query := url.Values{"checked": {"1"}}
	if release == nil {
		query.Set("none", "1")
	} else {
		query.Set("latest", release.TagName)
	}
	redirect(w, r, h.config.AdminBasePath()+"/updates?"+query.Encode())
}

func (h *Handler) installUpdate(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || formValue(r, "confirm") != "UPDATE" {
		h.renderUpdatesError(w, r, http.StatusBadRequest, h.translate(w, r, "admin_updates.confirm_required"))
		return
	}
	if h.binaryPath == "" || h.serviceName == "" {
		h.renderUpdatesError(w, r, http.StatusServiceUnavailable, h.translate(w, r, "admin_updates.install_error"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	release, staged, _, err := h.applyUpdate(ctx)
	data := h.updateSettings()
	data.Checked = true
	if err != nil {
		if h.audit != nil {
			h.audit("admin.update.install", admin.Username, map[string]any{"branch": h.config.Server.Update.Branch}, false)
		}
		h.renderUpdatesError(w, r, http.StatusBadGateway, h.translate(w, r, "admin_updates.install_error"))
		return
	}
	if release == nil {
		data.NoUpdate = true
	} else {
		data.LatestVersion = release.TagName
	}
	if h.audit != nil {
		event := "admin.update.install"
		if staged {
			event = "admin.update.stage"
		}
		h.audit(event, admin.Username, map[string]any{"branch": h.config.Server.Update.Branch, "version": data.LatestVersion}, true)
	}
	query := url.Values{"applied": {"1"}}
	if staged {
		query = url.Values{"staged": {"1"}}
	}
	if release == nil {
		query.Set("none", "1")
	} else {
		query.Set("latest", release.TagName)
	}
	redirect(w, r, h.config.AdminBasePath()+"/updates?"+query.Encode())
}

func (h *Handler) renderUpdatesError(w http.ResponseWriter, r *http.Request, status int, message string) {
	h.renderUpdates(w, r, status, h.updateSettings(), message)
}

func (h *Handler) renderUpdates(w http.ResponseWriter, r *http.Request, status int, data updateSettingsData, message string) {
	if h.templates == nil {
		http.Error(w, message, status)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_updates.title"), data)
	if status >= http.StatusBadRequest {
		page.Error = message
	} else {
		page.Notice = message
	}
	if err := h.templates.Render(w, status, "adminupdates", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

var _ UpdateRunner = (*update.Client)(nil)
