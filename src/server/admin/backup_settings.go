package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/scheduler"
)

var errBackupSettingsInvalid = errors.New("invalid backup settings")
var errBackupEncryptionReadOnly = errors.New("backup encryption state is read-only")

// backupSettingsView is the safe settings projection shared by the page and API.
type backupSettingsView struct {
	Backup backupSettingsBackupView `json:"backup"`
	Import backupSettingsImportView `json:"import"`
}

type backupSettingsBackupView struct {
	Enabled       bool                         `json:"enabled"`
	HourlyEnabled bool                         `json:"hourly_enabled"`
	Schedule      string                       `json:"schedule"`
	Retention     config.BackupRetention       `json:"retention"`
	Encryption    backupSettingsEncryptionView `json:"encryption"`
}

type backupSettingsEncryptionView struct {
	Enabled bool `json:"enabled"`
}

type backupSettingsImportView struct {
	MaxArchiveSize  string `json:"max_archive_size"`
	MaxExpandedSize string `json:"max_expanded_size"`
	MaxFiles        int    `json:"max_files"`
	MaxFileSize     string `json:"max_file_size"`
	MaxRatio        int    `json:"max_ratio"`
}

type backupSettingsUpdate struct {
	Backup *backupSettingsBackupUpdate `json:"backup"`
	Import *backupSettingsImportUpdate `json:"import"`
}

type backupSettingsBackupUpdate struct {
	Enabled       *bool                           `json:"enabled"`
	HourlyEnabled *bool                           `json:"hourly_enabled"`
	Schedule      *string                         `json:"schedule"`
	Retention     *backupSettingsRetentionUpdate  `json:"retention"`
	Encryption    *backupSettingsEncryptionUpdate `json:"encryption"`
}

type backupSettingsRetentionUpdate struct {
	MaxBackups   *int    `json:"max_backups"`
	KeepWeekly   *int    `json:"keep_weekly"`
	KeepMonthly  *int    `json:"keep_monthly"`
	KeepYearly   *int    `json:"keep_yearly"`
	MaxTotalSize *string `json:"max_total_size"`
}

type backupSettingsEncryptionUpdate struct {
	Enabled *bool `json:"enabled"`
}

type backupSettingsImportUpdate struct {
	MaxArchiveSize  *string `json:"max_archive_size"`
	MaxExpandedSize *string `json:"max_expanded_size"`
	MaxFiles        *int    `json:"max_files"`
	MaxFileSize     *string `json:"max_file_size"`
	MaxRatio        *int    `json:"max_ratio"`
}

func (h *Handler) backupSettings() backupSettingsView {
	daily := h.config.Server.Scheduler.Tasks["backup_daily"]
	hourly := h.config.Server.Scheduler.Tasks["backup_hourly"]
	return backupSettingsView{
		Backup: backupSettingsBackupView{
			Enabled:       daily.Enabled,
			HourlyEnabled: hourly.Enabled,
			Schedule:      daily.Schedule,
			Retention:     h.config.Server.Backup.Retention,
			Encryption:    backupSettingsEncryptionView{Enabled: h.config.Server.Backup.Encryption.Password != ""},
		},
		Import: backupSettingsImportView{
			MaxArchiveSize:  h.config.Server.Import.MaxArchiveSize.String(),
			MaxExpandedSize: h.config.Server.Import.MaxExpandedSize.String(),
			MaxFiles:        h.config.Server.Import.MaxFiles,
			MaxFileSize:     h.config.Server.Import.MaxFileSize.String(),
			MaxRatio:        h.config.Server.Import.MaxRatio,
		},
	}
}

func (h *Handler) saveBackupSettings(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	update, err := backupSettingsUpdateFromForm(r)
	if err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.settings_invalid"))
		return
	}
	if err := h.applyBackupSettings(r.Context(), update); err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.settings_save_error"))
		return
	}
	if h.audit != nil {
		h.audit("backup.settings_updated", admin.Username, map[string]any{"settings": h.backupSettings()}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/backup?saved=1")
}

func backupSettingsUpdateFromForm(r *http.Request) (backupSettingsUpdate, error) {
	parseBool := func(name string) (*bool, error) {
		value := formValue(r, name)
		if value == "1" || strings.EqualFold(value, "on") {
			result := true
			return &result, nil
		}
		if value == "0" || value == "" || strings.EqualFold(value, "off") {
			result := false
			return &result, nil
		}
		result, ok := config.ParseBool(value)
		if !ok {
			return nil, errBackupSettingsInvalid
		}
		return &result, nil
	}
	parseInt := func(name string) (*int, error) {
		value, err := strconv.Atoi(formValue(r, name))
		return &value, err
	}
	enabled, err := parseBool("backup.enabled")
	if err != nil {
		return backupSettingsUpdate{}, err
	}
	hourly, err := parseBool("backup.hourly_enabled")
	if err != nil {
		return backupSettingsUpdate{}, err
	}
	maxBackups, err := parseInt("backup.retention.max_backups")
	if err != nil {
		return backupSettingsUpdate{}, err
	}
	weekly, err := parseInt("backup.retention.keep_weekly")
	if err != nil {
		return backupSettingsUpdate{}, err
	}
	monthly, err := parseInt("backup.retention.keep_monthly")
	if err != nil {
		return backupSettingsUpdate{}, err
	}
	yearly, err := parseInt("backup.retention.keep_yearly")
	if err != nil {
		return backupSettingsUpdate{}, err
	}
	archiveSize, expandedSize, fileSize := formValue(r, "import.max_archive_size"), formValue(r, "import.max_expanded_size"), formValue(r, "import.max_file_size")
	files, err := parseInt("import.max_files")
	if err != nil {
		return backupSettingsUpdate{}, err
	}
	ratio, err := parseInt("import.max_ratio")
	if err != nil {
		return backupSettingsUpdate{}, err
	}
	schedule := formValue(r, "backup.schedule")
	maxTotalSize := formValue(r, "backup.retention.max_total_size")
	return backupSettingsUpdate{Backup: &backupSettingsBackupUpdate{
		Enabled: enabled, HourlyEnabled: hourly, Schedule: &schedule,
		Retention: &backupSettingsRetentionUpdate{MaxBackups: maxBackups, KeepWeekly: weekly, KeepMonthly: monthly, KeepYearly: yearly, MaxTotalSize: &maxTotalSize},
	}, Import: &backupSettingsImportUpdate{MaxArchiveSize: &archiveSize, MaxExpandedSize: &expandedSize, MaxFiles: files, MaxFileSize: &fileSize, MaxRatio: ratio}}, nil
}

func (h *Handler) applyBackupSettings(ctx context.Context, update backupSettingsUpdate) error {
	if update.Backup == nil && update.Import == nil {
		return errBackupSettingsInvalid
	}
	oldImport := h.config.Server.Import
	newRetention := h.config.Server.Backup.Retention
	newImport := oldImport
	if h.config.Server.Scheduler.Tasks == nil {
		h.config.Server.Scheduler.Tasks = config.DefaultConfig().Server.Scheduler.Tasks
	}
	daily := h.config.Server.Scheduler.Tasks["backup_daily"]
	hourly := h.config.Server.Scheduler.Tasks["backup_hourly"]
	newDaily, newHourly := daily, hourly

	if v := update.Backup; v != nil {
		if v.Encryption != nil && v.Encryption.Enabled != nil {
			return errBackupEncryptionReadOnly
		}
		if v.Enabled != nil {
			newDaily.Enabled = *v.Enabled
		}
		if v.HourlyEnabled != nil {
			newHourly.Enabled = *v.HourlyEnabled
		}
		if v.Schedule != nil {
			if !validFiveFieldCron(*v.Schedule) {
				return errBackupSettingsInvalid
			}
			newDaily.Schedule = strings.TrimSpace(*v.Schedule)
		}
		if v.Retention != nil {
			r := v.Retention
			if r.MaxBackups != nil {
				newRetention.MaxBackups = *r.MaxBackups
			}
			if r.KeepWeekly != nil {
				newRetention.KeepWeekly = *r.KeepWeekly
			}
			if r.KeepMonthly != nil {
				newRetention.KeepMonthly = *r.KeepMonthly
			}
			if r.KeepYearly != nil {
				newRetention.KeepYearly = *r.KeepYearly
			}
			if r.MaxTotalSize != nil {
				newRetention.MaxTotalSize = strings.TrimSpace(*r.MaxTotalSize)
			}
		}
	}
	if newRetention.MaxBackups < 1 || newRetention.KeepWeekly < 0 || newRetention.KeepMonthly < 0 || newRetention.KeepYearly < 0 {
		return errBackupSettingsInvalid
	}
	if _, _, err := backup.ParseSizeCap(newRetention.MaxTotalSize, 1); err != nil || percentageAbove100(newRetention.MaxTotalSize) {
		return errBackupSettingsInvalid
	}
	if v := update.Import; v != nil {
		if v.MaxArchiveSize != nil {
			parsed, err := config.ParseByteSize(*v.MaxArchiveSize)
			if err != nil || parsed <= 0 {
				return errBackupSettingsInvalid
			}
			newImport.MaxArchiveSize = config.ByteSize(parsed)
		}
		if v.MaxExpandedSize != nil {
			parsed, err := config.ParseByteSize(*v.MaxExpandedSize)
			if err != nil || parsed <= 0 {
				return errBackupSettingsInvalid
			}
			newImport.MaxExpandedSize = config.ByteSize(parsed)
		}
		if v.MaxFiles != nil {
			if *v.MaxFiles <= 0 {
				return errBackupSettingsInvalid
			}
			newImport.MaxFiles = *v.MaxFiles
		}
		if v.MaxFileSize != nil {
			parsed, err := config.ParseByteSize(*v.MaxFileSize)
			if err != nil || parsed <= 0 {
				return errBackupSettingsInvalid
			}
			newImport.MaxFileSize = config.ByteSize(parsed)
		}
		if v.MaxRatio != nil {
			if *v.MaxRatio <= 0 {
				return errBackupSettingsInvalid
			}
			newImport.MaxRatio = *v.MaxRatio
		}
	}

	tasksChanged := daily != newDaily || hourly != newHourly
	manager := h.schedulerManager()
	if tasksChanged && manager == nil {
		return errors.New("scheduler unavailable")
	}
	var updated []struct {
		name string
		old  config.SchedulerTask
	}
	rollbackTasks := func() {
		for i := len(updated) - 1; i >= 0; i-- {
			item := updated[i]
			_ = manager.Update(context.Background(), item.name, item.old.Schedule, item.old.Enabled)
		}
	}
	applyTask := func(name string, before, after config.SchedulerTask) error {
		if before == after {
			return nil
		}
		if err := manager.Update(ctx, name, after.Schedule, after.Enabled); err != nil {
			return err
		}
		updated = append(updated, struct {
			name string
			old  config.SchedulerTask
		}{name: name, old: before})
		return nil
	}
	if tasksChanged {
		if err := applyTask("backup_daily", daily, newDaily); err != nil {
			return err
		}
		if err := applyTask("backup_hourly", hourly, newHourly); err != nil {
			rollbackTasks()
			return err
		}
	}
	oldRetention := h.config.Server.Backup.Retention
	h.config.Server.Backup.Retention = newRetention
	h.config.Server.Scheduler.Tasks["backup_daily"] = newDaily
	h.config.Server.Scheduler.Tasks["backup_hourly"] = newHourly
	h.config.Server.Import = newImport
	if err := h.config.Save(); err != nil {
		h.config.Server.Backup.Retention = oldRetention
		h.config.Server.Scheduler.Tasks["backup_daily"] = daily
		h.config.Server.Scheduler.Tasks["backup_hourly"] = hourly
		h.config.Server.Import = oldImport
		rollbackTasks()
		return err
	}
	if setter, ok := h.backups.(interface{ SetRetention(config.BackupRetention) }); ok {
		setter.SetRetention(newRetention)
	}
	return nil
}

func validFiveFieldCron(expression string) bool {
	fields := strings.Fields(expression)
	if len(fields) != 5 {
		return false
	}
	_, err := scheduler.ParseSchedule(strings.Join(fields, " "))
	return err == nil
}

func percentageAbove100(raw string) bool {
	value := strings.TrimSpace(raw)
	if !strings.HasSuffix(value, "%") {
		return false
	}
	percent, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(value, "%")), 64)
	return err != nil || percent > 100
}

func (h *Handler) setBackupPassword(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	password := r.PostFormValue("password")
	if password == "" || password != r.PostFormValue("confirm_password") {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.password_mismatch"))
		return
	}
	previous := h.config.Server.Backup.Encryption
	h.config.Server.Backup.Encryption.Password = password
	h.config.Server.Backup.Encryption.Enabled = true
	if err := h.config.Save(); err != nil {
		h.config.Server.Backup.Encryption = previous
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.password_save_error"))
		return
	}
	if h.audit != nil {
		h.audit("backup.password_changed", admin.Username, nil, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/backup?saved=1")
}

func (h *Handler) removeBackupPassword(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	if complianceEnabled(h.config.Server.Compliance) {
		h.renderErr(w, r, http.StatusConflict, "adminbackup", h.translate(w, r, "admin_backup.title"), backupPageData{Settings: h.backupSettings()}, h.translate(w, r, "admin_backup.compliance_requires_encryption"))
		return
	}
	previous := h.config.Server.Backup.Encryption
	h.config.Server.Backup.Encryption.Password = ""
	h.config.Server.Backup.Encryption.Enabled = false
	if err := h.config.Save(); err != nil {
		h.config.Server.Backup.Encryption = previous
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.password_save_error"))
		return
	}
	if err := h.config.RemoveBackupPasswordSecret(); err != nil {
		h.config.Server.Backup.Encryption = previous
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.password_save_error"))
		return
	}
	if h.audit != nil {
		h.audit("backup.password_removed", admin.Username, nil, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/backup?saved=1")
}

func complianceEnabled(c config.Compliance) bool {
	return c.GDPR || c.CCPA || c.HIPAA || c.SOC2 || c.PCIDSS || c.ISO27001 || c.FedRAMP || c.LGPD || c.PIPEDA || c.APPI || c.PDPA
}

func (h *Handler) apiBackupSettings(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if r.Method == http.MethodPatch && !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = apierror.SendOK(w, map[string]any{"settings": h.backupSettings()})
	case http.MethodPatch:
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		var update backupSettingsUpdate
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&update); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		if err := h.applyBackupSettings(r.Context(), update); err != nil {
			if errors.Is(err, errBackupEncryptionReadOnly) {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			if errors.Is(err, errBackupSettingsInvalid) {
				writeBackupSettingsError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Backup settings are invalid")
				return
			}
			if strings.Contains(err.Error(), "scheduler unavailable") {
				_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
				return
			}
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if h.audit != nil {
			h.audit("backup.settings_updated", "api", map[string]any{"settings": h.backupSettings()}, true)
		}
		_ = apierror.SendOK(w, map[string]any{"settings": h.backupSettings()})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func writeBackupSettingsError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = apierror.WriteJSON(w, apierror.Response{OK: false, Error: code, Message: message})
}
