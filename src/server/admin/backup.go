package admin

import (
	"errors"
	"mime"
	"net/http"
	"os"
	"strings"

	"github.com/webappsgo/redxt/src/backup"
	commonformat "github.com/webappsgo/redxt/src/common/format"
)

// BackupManager is the backup functionality the authenticated admin surface
// may perform. The concrete implementation is backup.Service.
type BackupManager interface {
	List() ([]backup.BackupFile, error)
	CreateManual(backup.CreateOptions) (*backup.Result, error)
	Test(filename, password string) (backup.VerifyReport, error)
	TestDefault(password string) ([]backup.BackupTestResult, error)
	DefaultTestFilenames() ([]string, error)
	RestoreNamed(filename, password, scheduledBackupPassword, actor, source string, auth backup.RestoreAuthContext) (*backup.RestoreResult, error)
	Delete(filename, actor string) error
	DeleteWithDetails(filename, actor string) ([]string, error)
	DeleteWithDetailsSource(filename, actor, source string) ([]string, error)
	Open(filename string) (*os.File, backup.BackupFile, error)
}

type backupPageData struct {
	Files            []backup.BackupFile
	FilesView        []backupPageFile
	StorageSizeBytes int64
	StorageSize      string
	ArchivesCount    string
	TestResults      []backupTestOutcome
	Settings         backupSettingsView
}

type backupPageFile struct {
	backup.BackupFile
	CreatedAtDisplay string
	CreatedAtRFC3339 string
	SizeDisplay      string
}

type backupTestOutcome struct {
	Filename    string
	Passed      bool
	FailedCheck string
}

func (h *Handler) backupPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.templates == nil {
		h.render(w, r, http.StatusNotFound, "adminbackup", h.translate(w, r, "admin_backup.title"), backupPageData{})
		return
	}
	data, err := h.loadBackupPageData(w, r, admin.ID)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminbackup", h.translate(w, r, "admin_backup.title"), data, h.translate(w, r, "admin_backup.list_error"))
		return
	}
	p := h.page(w, r, h.translate(w, r, "admin_backup.title"), data)
	if r.URL.Query().Get("saved") == "1" {
		p.Notice = h.translate(w, r, "admin_backup.settings_saved")
	} else if r.URL.Query().Get("created") == "1" {
		p.Notice = h.translate(w, r, "admin_backup.created")
	} else if r.URL.Query().Get("deleted") == "1" {
		p.Notice = h.translate(w, r, "admin_backup.deleted")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminbackup", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) createBackup(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.backups == nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.unavailable"))
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	password := r.PostFormValue("password")
	if password == "" {
		password = h.config.Server.Backup.Encryption.Password
	}
	result, err := h.backups.CreateManual(backup.CreateOptions{
		Filename:    formValue(r, "filename"),
		Password:    password,
		IncludeSSL:  r.PostFormValue("include_ssl") == "1",
		IncludeData: r.PostFormValue("include_data") == "1",
		CreatedBy:   admin.Username,
		AuditSource: "web",
	})
	if err != nil {
		h.svc.NotifyBackupResult(r.Context(), false, "")
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.create_error"))
		return
	}
	h.svc.NotifyBackupResult(r.Context(), true, result.Filename)
	redirect(w, r, h.config.AdminBasePath()+"/backup?created=1")
}

func (h *Handler) testBackup(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.templates == nil {
		h.render(w, r, http.StatusNotFound, "adminbackup", h.translate(w, r, "admin_backup.title"), backupPageData{})
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	filename := formValue(r, "filename")
	if h.backups == nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.test_error"))
		return
	}
	password := r.PostFormValue("password")
	var results []backupTestOutcome
	if filename == "" {
		verified, err := h.backups.TestDefault(password)
		if err != nil {
			h.renderBackupError(w, r, h.translate(w, r, "admin_backup.test_error"))
			return
		}
		for _, result := range verified {
			results = append(results, backupTestOutcome{Filename: result.Filename, Passed: result.Err == nil, FailedCheck: result.Report.FailedCheck})
		}
	} else {
		report, err := h.backups.Test(filename, password)
		results = append(results, backupTestOutcome{Filename: filename, Passed: err == nil, FailedCheck: report.FailedCheck})
	}
	data, err := h.loadBackupPageData(w, r, admin.ID)
	if err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.list_error"))
		return
	}
	data.TestResults = results
	p := h.page(w, r, h.translate(w, r, "admin_backup.title"), data)
	if err := h.templates.Render(w, http.StatusOK, "adminbackup", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) deleteBackup(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	filename := r.PathValue("id")
	if filename == "" || formValue(r, "confirm") != filename || h.backups == nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.delete_error"))
		return
	}
	if _, err := h.backups.DeleteWithDetailsSource(filename, admin.Username, "web"); err != nil {
		if errors.Is(err, backup.ErrBackupBaseInUse) {
			h.renderBackupError(w, r, h.translate(w, r, "admin_backup.base_protected"))
			return
		}
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.delete_error"))
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/backup?deleted=1")
}

func (h *Handler) restoreBackup(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if h.backups == nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.unavailable"))
		return
	}
	if err := parseForm(r); err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_panel.form_error"))
		return
	}
	filename := formValue(r, "filename")
	if filename == "" || formValue(r, "confirm") != "RESTORE" {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.restore_confirm_error"))
		return
	}
	if h.afterRestore == nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.unavailable"))
		return
	}
	password := r.PostFormValue("password")
	scheduledBackupPassword := r.PostFormValue("scheduled_backup_password")
	if strings.HasSuffix(filename, ".enc") && scheduledBackupPassword == "" {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.restore_error"))
		return
	}
	if _, err := h.backups.Test(filename, password); err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.restore_error"))
		return
	}
	queued := h.afterRestore(func() error {
		_, err := h.backups.RestoreNamed(filename, password, scheduledBackupPassword, admin.Username, "web", backup.RestoreAuthContext{
			IsServiceUser: true, AdminAuthenticated: true,
		})
		return err
	})
	if !queued {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.unavailable"))
		return
	}
	data, err := h.loadBackupPageData(w, r, admin.ID)
	if err != nil {
		data = backupPageData{}
	}
	p := h.page(w, r, h.translate(w, r, "admin_backup.title"), data)
	p.Notice = h.translate(w, r, "admin_backup.restore_queued")
	if h.templates == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if err := h.templates.Render(w, http.StatusAccepted, "adminbackup", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
		return
	}
}

func (h *Handler) downloadBackup(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	filename := r.URL.Query().Get("filename")
	if filename == "" || h.backups == nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.download_error"))
		return
	}
	file, item, err := h.backups.Open(filename)
	if err != nil {
		h.renderBackupError(w, r, h.translate(w, r, "admin_backup.download_error"))
		return
	}
	defer func() { _ = file.Close() }()
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": item.Filename}))
	http.ServeContent(w, r, item.Filename, item.CreatedAt, file)
}

func (h *Handler) loadBackupPageData(w http.ResponseWriter, r *http.Request, adminID int64) (backupPageData, error) {
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, adminID)
	if h.backups == nil {
		return backupPageData{StorageSize: commonformat.SizeInLanguage(0, lang), ArchivesCount: commonformat.CountInLanguage(0, lang), Settings: h.backupSettings()}, nil
	}
	files, err := h.backups.List()
	if err != nil {
		return backupPageData{}, err
	}
	data := backupPageData{Files: files, FilesView: make([]backupPageFile, 0, len(files)), Settings: h.backupSettings()}
	maxInt64 := int64(^uint64(0) >> 1)
	for _, file := range files {
		if file.SizeBytes <= 0 {
			continue
		}
		if file.SizeBytes > maxInt64-data.StorageSizeBytes {
			data.StorageSizeBytes = maxInt64
			break
		}
		data.StorageSizeBytes += file.SizeBytes
	}
	data.StorageSize = commonformat.SizeInLanguage(data.StorageSizeBytes, lang)
	data.ArchivesCount = commonformat.CountInLanguage(int64(len(files)), lang)
	for _, file := range files {
		created := formatAdminAgentTime(file.CreatedAt, lang, zone, dateFormat, timeFormat)
		data.FilesView = append(data.FilesView, backupPageFile{
			BackupFile: file, CreatedAtDisplay: created.Display, CreatedAtRFC3339: created.RFC3339,
			SizeDisplay: commonformat.SizeInLanguage(file.SizeBytes, lang),
		})
	}
	return data, nil
}

func (h *Handler) renderBackupError(w http.ResponseWriter, r *http.Request, message string) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	data, err := h.loadBackupPageData(w, r, admin.ID)
	if err != nil {
		data = backupPageData{}
	}
	h.renderErr(w, r, http.StatusBadRequest, "adminbackup", h.translate(w, r, "admin_backup.title"), data, message)
}
