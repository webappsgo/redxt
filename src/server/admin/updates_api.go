package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/update"
)

var (
	stableMinimumVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	betaMinimumVersion   = regexp.MustCompile(`^[0-9]{14}-beta$`)
	develMinimumVersion  = regexp.MustCompile(`^[0-9a-f]{7}$`)
	updateTagPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
)

type updateAPISettings struct {
	Branch          string `json:"branch"`
	AutoInstall     bool   `json:"auto_install"`
	DeferDays       int    `json:"defer_days"`
	CLIMinVersion   string `json:"cli_min_version"`
	AgentMinVersion string `json:"agent_min_version"`
}

type updateAPISettingsPatch struct {
	Branch          *string `json:"branch"`
	AutoInstall     *bool   `json:"auto_install"`
	DeferDays       *int    `json:"defer_days"`
	CLIMinVersion   *string `json:"cli_min_version"`
	AgentMinVersion *string `json:"agent_min_version"`
}

type updateAPISettingsRequest struct {
	Update *updateAPISettingsPatch `json:"update"`
}

func (h *Handler) apiUpdateSettings(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		h.apiGetUpdateSettings(w, r)
	case http.MethodPatch:
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		h.apiPatchUpdateSettings(w, r, auth)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiUpdateCheck(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.updates == nil {
		writeUpdateAPIError(w, http.StatusServiceUnavailable, apierror.CodeServerError, "The update service is unavailable.", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	current := version.Version()
	channel := h.config.Server.Update.Branch
	release, err := h.updates.CheckLatest(ctx, current, channel)
	if err != nil {
		h.auditUpdateAPI(r, auth, "admin.update.check", map[string]any{"branch": channel}, false)
		slog.ErrorContext(r.Context(), "admin update check failed", "error", err)
		writeUpdateAPIError(w, http.StatusBadGateway, apierror.CodeServerError, "The release check failed.", nil)
		return
	}
	var latest *string
	if release != nil {
		latest = &release.TagName
	}
	h.auditUpdateAPI(r, auth, "admin.update.check", map[string]any{"branch": channel, "available": release != nil}, true)
	_ = apierror.SendOK(w, map[string]any{
		"current":          current,
		"latest":           latest,
		"channel":          channel,
		"update_available": release != nil,
	})
}

func (h *Handler) apiUpdateApply(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.updates == nil || h.binaryPath == "" || h.serviceName == "" {
		writeUpdateAPIError(w, http.StatusServiceUnavailable, apierror.CodeServerError, "The update service is unavailable.", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	release, staged, restarting, err := h.applyUpdate(ctx)
	if err != nil {
		event := "admin.update.install"
		if h.startedElevated {
			event = "admin.update.stage"
		}
		h.auditUpdateAPI(r, auth, event, map[string]any{"branch": h.config.Server.Update.Branch}, false)
		if !h.startedElevated && strings.Contains(err.Error(), "current user does not own a writable install path") {
			manualCommand := manualUpdateCommand(h.binaryPath)
			writeUpdateAPIError(w, http.StatusConflict, "NOT_ELEVATED", "The server cannot update this installation with its current privileges.", map[string]any{"manual_command": manualCommand})
			return
		}
		slog.ErrorContext(r.Context(), "admin update apply failed", "error", err)
		writeUpdateAPIError(w, http.StatusBadGateway, apierror.CodeServerError, "The update could not be applied.", nil)
		return
	}
	versionTag := ""
	if release != nil {
		versionTag = release.TagName
	}
	event := "admin.update.install"
	if staged {
		event = "admin.update.stage"
	}
	h.auditUpdateAPI(r, auth, event, map[string]any{"branch": h.config.Server.Update.Branch, "version": versionTag}, true)
	_ = apierror.SendOK(w, map[string]any{
		"applied":    release != nil && !staged,
		"staged":     staged,
		"version":    versionTag,
		"restarting": restarting,
	})
}

func (h *Handler) apiGetUpdateSettings(w http.ResponseWriter, r *http.Request) {
	settings := updateAPISettingsFromConfig(h.config.Server.Update)
	var staged *string
	if h.dataDir != "" {
		value, err := readStagedUpdateVersion(h.dataDir)
		if err != nil {
			slog.ErrorContext(r.Context(), "admin staged update state read failed", "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		staged = value
	}
	pending := false
	if h.binaryPath != "" {
		record, err := update.ReadPendingUpdate(h.binaryPath)
		if err != nil {
			slog.ErrorContext(r.Context(), "admin pending update state read failed", "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		pending = record != nil
	}
	_ = apierror.SendOK(w, map[string]any{
		"current":        version.Version(),
		"channel":        settings.Branch,
		"staged":         staged,
		"update_pending": pending,
		"settings":       map[string]any{"update": settings},
	})
}

func (h *Handler) apiPatchUpdateSettings(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	var input updateAPISettingsRequest
	if !decodeUpdateSettingsRequest(w, r, &input) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if input.Update == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	previous := h.config.Server.Update
	candidate := previous
	patch := input.Update
	if patch.Branch != nil {
		branch, ok := config.NormalizeUpdateBranch(*patch.Branch)
		if !ok {
			writeUpdateValidationError(w)
			return
		}
		candidate.Branch = branch
	}
	if patch.AutoInstall != nil {
		candidate.AutoInstall = *patch.AutoInstall
	}
	if patch.DeferDays != nil {
		if *patch.DeferDays < 0 || *patch.DeferDays > 365 {
			writeUpdateValidationError(w)
			return
		}
		candidate.DeferDays = *patch.DeferDays
	}
	if patch.CLIMinVersion != nil {
		candidate.CLIMinVersion = strings.TrimSpace(*patch.CLIMinVersion)
	}
	if patch.AgentMinVersion != nil {
		candidate.AgentMinVersion = strings.TrimSpace(*patch.AgentMinVersion)
	}
	if len(candidate.CLIMinVersion) > 100 || len(candidate.AgentMinVersion) > 100 || strings.ContainsAny(candidate.CLIMinVersion+candidate.AgentMinVersion, "\x00\r\n") || !validUpdateMinimum(candidate.Branch, candidate.CLIMinVersion, false) || !validUpdateMinimum(candidate.Branch, candidate.AgentMinVersion, true) {
		writeUpdateValidationError(w)
		return
	}
	if candidate == previous {
		_ = apierror.SendOK(w, map[string]any{"settings": map[string]any{"update": updateAPISettingsFromConfig(candidate)}})
		return
	}
	h.config.Server.Update = candidate
	if err := h.config.Save(); err != nil {
		h.config.Server.Update = previous
		slog.ErrorContext(r.Context(), "admin update settings save failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	changed := changedUpdateSettings(previous, candidate)
	h.auditUpdateAPI(r, auth, "admin.update.settings", map[string]any{"fields": changed}, true)
	_ = apierror.SendOK(w, map[string]any{"settings": map[string]any{"update": updateAPISettingsFromConfig(candidate)}})
}

func decodeUpdateSettingsRequest(w http.ResponseWriter, r *http.Request, target *updateAPISettingsRequest) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return false
	}
	return errors.Is(decoder.Decode(new(any)), io.EOF)
}

func updateAPISettingsFromConfig(settings config.Update) updateAPISettings {
	return updateAPISettings{
		Branch: settings.Branch, AutoInstall: settings.AutoInstall, DeferDays: settings.DeferDays,
		CLIMinVersion: settings.CLIMinVersion, AgentMinVersion: settings.AgentMinVersion,
	}
}

func validUpdateMinimum(channel, value string, agent bool) bool {
	if value == "" {
		return true
	}
	switch channel {
	case "stable":
		return stableMinimumVersion.MatchString(value)
	case "beta":
		if !betaMinimumVersion.MatchString(value) {
			return false
		}
		_, err := time.Parse("20060102150405-beta", value)
		return err == nil
	case "devel":
		return !agent && develMinimumVersion.MatchString(value)
	default:
		return false
	}
}

func readStagedUpdateVersion(dataDir string) (*string, error) {
	stageDir := filepath.Join(dataDir, "update")
	binaryPath := filepath.Join(stageDir, paths.ProjectName()+".new")
	versionPath := binaryPath + ".version"
	if _, err := os.Lstat(binaryPath); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	info, err := os.Lstat(versionPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 130 {
		return nil, errors.New("staged update metadata is invalid")
	}
	body, err := os.ReadFile(versionPath)
	if err != nil {
		return nil, err
	}
	value := strings.TrimSpace(string(body))
	if value == "" || !updateTagPattern.MatchString(value) {
		return nil, errors.New("staged update metadata is invalid")
	}
	return &value, nil
}

func writeUpdateValidationError(w http.ResponseWriter) {
	_ = apierror.SendError(w, &apierror.Error{
		Code: apierror.CodeValidationFailed, Message: "Update settings are invalid.", HTTPStatusCode: http.StatusUnprocessableEntity,
	})
}

func writeUpdateAPIError(w http.ResponseWriter, status int, code, message string, details map[string]any) {
	_ = apierror.SendError(w, &apierror.Error{Code: code, Message: message, HTTPStatusCode: status, Details: details})
}

func changedUpdateSettings(previous, candidate config.Update) []string {
	changed := make([]string, 0, 5)
	if previous.Branch != candidate.Branch {
		changed = append(changed, "branch")
	}
	if previous.AutoInstall != candidate.AutoInstall {
		changed = append(changed, "auto_install")
	}
	if previous.DeferDays != candidate.DeferDays {
		changed = append(changed, "defer_days")
	}
	if previous.CLIMinVersion != candidate.CLIMinVersion {
		changed = append(changed, "cli_min_version")
	}
	if previous.AgentMinVersion != candidate.AgentMinVersion {
		changed = append(changed, "agent_min_version")
	}
	return changed
}

func manualUpdateCommand(binaryPath string) string {
	binary := binaryPath
	if binary == "" {
		binary = paths.ProjectName()
	}
	if strings.ContainsAny(binary, " \t") {
		binary = `"` + strings.ReplaceAll(binary, `"`, `\"`) + `"`
	}
	if runtime.GOOS != "windows" {
		return "sudo " + binary + " --update yes"
	}
	return binary + " --update yes"
}

func (h *Handler) auditUpdateAPI(r *http.Request, auth apiTokenAuth, event string, details map[string]any, success bool) {
	if h.audit == nil && h.auditContext == nil {
		return
	}
	actor := auth.actor
	if actor == "" {
		actor = "operator"
		if !auth.operator && auth.adminID > 0 {
			if item, err := h.svc.store.AdminByID(r.Context(), auth.adminID); err == nil {
				actor = item.Username
			}
		}
	}
	h.auditAPI(r.Context(), event, actor, details, success)
}
