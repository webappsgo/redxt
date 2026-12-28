package admin

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

type fakeBackupManager struct {
	tempDir            string
	files              []backup.BackupFile
	created            backup.CreateOptions
	restored           string
	restorePW          string
	restoreScheduledPW string
	restoreAs          string
	restoreSource      string
	restoreAuth        backup.RestoreAuthContext
	testedFile         string
	testDefault        bool
	password           string
	deleted            string
	deleteSource       string
	testErr            error
	deleteErr          error
	dependents         []string
	restoreErr         error
}

func (f *fakeBackupManager) List() ([]backup.BackupFile, error) {
	return f.files, nil
}

func (f *fakeBackupManager) CreateManual(options backup.CreateOptions) (*backup.Result, error) {
	f.created = options
	return &backup.Result{Filename: "redxt_backup_2026-11-26_120000.tar.gz"}, nil
}

func (f *fakeBackupManager) Test(filename, password string) (backup.VerifyReport, error) {
	f.testedFile, f.password = filename, password
	return backup.VerifyReport{}, f.testErr
}

func (f *fakeBackupManager) TestDefault(password string) ([]backup.BackupTestResult, error) {
	f.testDefault, f.password = true, password
	results := make([]backup.BackupTestResult, 0, len(f.files))
	for _, file := range f.files {
		results = append(results, backup.BackupTestResult{Filename: file.Filename, Err: f.testErr})
	}
	return results, nil
}

func (f *fakeBackupManager) DefaultTestFilenames() ([]string, error) {
	names := make([]string, 0, len(f.files))
	for _, file := range f.files {
		names = append(names, file.Filename)
	}
	return names, nil
}

func (f *fakeBackupManager) RestoreNamed(filename, password, scheduledPassword, actor, source string, auth backup.RestoreAuthContext) (*backup.RestoreResult, error) {
	f.restored, f.restorePW, f.restoreScheduledPW, f.restoreAs, f.restoreSource, f.restoreAuth = filename, password, scheduledPassword, actor, source, auth
	return &backup.RestoreResult{}, f.restoreErr
}

func (f *fakeBackupManager) Delete(filename, _ string) error {
	f.deleted = filename
	return f.deleteErr
}

func (f *fakeBackupManager) DeleteWithDetails(filename, actor string) ([]string, error) {
	f.deleted = filename
	return f.dependents, f.deleteErr
}

func (f *fakeBackupManager) DeleteWithDetailsSource(filename, actor, source string) ([]string, error) {
	f.deleted, f.deleteSource = filename, source
	return f.dependents, f.deleteErr
}

func (f *fakeBackupManager) Open(filename string) (*os.File, backup.BackupFile, error) {
	if filename == "" {
		return nil, backup.BackupFile{}, backup.ErrBackupNotFound
	}
	path := filepath.Join(f.tempDir, filename)
	if err := os.WriteFile(path, []byte("archive-data"), 0o600); err != nil {
		return nil, backup.BackupFile{}, err
	}
	file, err := os.Open(path)
	return file, backup.BackupFile{Filename: filename, CreatedAt: time.Now()}, err
}

func TestBackupPageRequiresAdminAndListsArchives(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	manager := &fakeBackupManager{files: []backup.BackupFile{{
		Filename: "redxt_backup_2026-11-26.tar.gz.enc", SizeBytes: 512,
		CreatedAt: time.Date(2026, time.January, 5, 14, 3, 7, 0, time.UTC), Encrypted: true,
	}}, tempDir: t.TempDir()}
	h.backups = manager
	mux := h.Web()

	unauthorized := httptest.NewRecorder()
	mux.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/backup", nil))
	if unauthorized.Code != http.StatusSeeOther || unauthorized.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthorized backup page: status %d, location %q", unauthorized.Code, unauthorized.Header().Get("Location"))
	}

	sessionToken := createAdmin(t, svc, token)
	request := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/backup", nil)
	request.Host = "redxt-example.onion"
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized backup page: status %d, body: %s", response.Code, response.Body.String())
	}
	for _, want := range []string{"Backup and restore", manager.files[0].Filename, "Current storage: 512 bytes (1 Backup archives)", "512 bytes", `<time datetime="2026-01-05T14:03:07Z">January 05, 2026 at 14:03:07 UTC</time>`, `action="/server/administration/backup"`, `action="/server/administration/backup/test"`, `action="/server/administration/backup/restore"`, `name="scheduled_backup_password"`, `backup/download?filename=`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("backup page omitted %q", want)
		}
	}
	if strings.Contains(response.Body.String(), "backup-import-") || strings.Contains(response.Body.String(), "import.max_") {
		t.Fatalf("backup page exposed undeclared archive-import controls: %s", response.Body.String())
	}
}

func TestBackupDownloadRequiresAdminAndStreamsArchive(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	filename := "redxt_backup_2026-11-26.tar.gz.enc"
	manager := &fakeBackupManager{files: []backup.BackupFile{{Filename: filename}}, tempDir: t.TempDir()}
	h.backups = manager
	mux := h.Web()
	path := h.config.AdminBasePath() + "/backup/download?filename=" + url.QueryEscape(filename)

	unauthorized := httptest.NewRecorder()
	mux.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, path, nil))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthorized download status = %d, want redirect", unauthorized.Code)
	}

	sessionToken := createAdmin(t, svc, token)
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "archive-data" {
		t.Fatalf("download status %d, body %q", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(response.Header().Get("Content-Disposition"), filename) {
		t.Fatalf("download headers = %v", response.Header())
	}
}

func TestBackupPageActionsUseAuthenticatedManager(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	manager := &fakeBackupManager{files: []backup.BackupFile{{Filename: "redxt_backup_2026-11-26.tar.gz.enc", Encrypted: true}}, tempDir: t.TempDir()}
	h.backups = manager
	var restoreAction func() error
	h.afterRestore = func(action func() error) bool { restoreAction = action; return true }
	sessionToken := createAdmin(t, svc, token)
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
		response := httptest.NewRecorder()
		h.Web().ServeHTTP(response, request)
		return response
	}

	created := post("/backup", url.Values{
		"password":     {"backup-secret"},
		"include_ssl":  {"1"},
		"include_data": {"1"},
	})
	if created.Code != http.StatusSeeOther || manager.created.CreatedBy != "site-manager" || manager.created.Password != "backup-secret" || !manager.created.IncludeSSL || !manager.created.IncludeData {
		t.Fatalf("create action status %d, options %+v", created.Code, manager.created)
	}

	tested := post("/backup/test", url.Values{"filename": {manager.files[0].Filename}, "password": {"old-password"}})
	if tested.Code != http.StatusOK || manager.testedFile != manager.files[0].Filename || manager.password != "old-password" {
		t.Fatalf("test action status %d, file %q, password %q", tested.Code, manager.testedFile, manager.password)
	}

	deleted := post("/backup/"+url.PathEscape(manager.files[0].Filename)+"/delete", url.Values{"confirm": {manager.files[0].Filename}})
	if deleted.Code != http.StatusSeeOther || manager.deleted != manager.files[0].Filename {
		t.Fatalf("delete action status %d, filename %q", deleted.Code, manager.deleted)
	}
	manager.deleteErr = backup.ErrBackupBaseInUse
	protected := post("/backup/"+url.PathEscape(manager.files[0].Filename)+"/delete", url.Values{"confirm": {manager.files[0].Filename}})
	if protected.Code != http.StatusBadRequest || !strings.Contains(protected.Body.String(), "required by a retained incremental") {
		t.Fatalf("protected delete status %d, body: %s", protected.Code, protected.Body.String())
	}
	restored := post("/backup/restore", url.Values{
		"filename": {manager.files[0].Filename}, "password": {"archive-password"},
		"scheduled_backup_password": {"scheduled-password"}, "confirm": {"RESTORE"},
	})
	if restored.Code != http.StatusAccepted || manager.testedFile != manager.files[0].Filename || manager.password != "archive-password" ||
		manager.restoreAs != "" || restoreAction == nil || !strings.Contains(restored.Body.String(), "Restore verified and queued") {
		t.Fatalf("restore action status %d, request %+v, queued %t, body %s", restored.Code, manager, restoreAction != nil, restored.Body.String())
	}
	if err := restoreAction(); err != nil || manager.restoreAs != "site-manager" || manager.restoreScheduledPW != "scheduled-password" || !manager.restoreAuth.AdminAuthenticated {
		t.Fatalf("deferred web restore actor/password/auth = %q/%q/%+v, err %v", manager.restoreAs, manager.restoreScheduledPW, manager.restoreAuth, err)
	}
}

func TestBackupAPIListsReadsCreatesDeletesAndDownloads(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	filename := "redxt_backup_2026-11-26.tar.gz.enc"
	manager := &fakeBackupManager{files: []backup.BackupFile{{Filename: filename, SizeBytes: 16, Encrypted: true}}, tempDir: t.TempDir()}
	h.backups = manager
	operator, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operator
	var restoreAction func() error
	h.afterRestore = func(action func() error) bool { restoreAction = action; return true }
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, base+path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+operator)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		return response
	}

	listed := call(http.MethodGet, "/backup", "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), filename) {
		t.Fatalf("list backup API status %d: %s", listed.Code, listed.Body.String())
	}
	got := call(http.MethodGet, "/backup/"+filename, "")
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"encrypted": true`) {
		t.Fatalf("get backup API status %d: %s", got.Code, got.Body.String())
	}
	created := call(http.MethodPost, "/backup", `{"password":"passphrase","include_ssl":true}`)
	if created.Code != http.StatusOK || manager.created.Password != "passphrase" || !manager.created.IncludeSSL || manager.created.AuditSource != "api" || !strings.Contains(created.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("create backup API status %d, options %+v, headers %v, body %s", created.Code, manager.created, created.Header(), created.Body.String())
	}
	missingTestPassword := call(http.MethodPost, "/backup/test", `{"backup_file":"`+filename+`"}`)
	if missingTestPassword.Code != http.StatusUnprocessableEntity {
		t.Fatalf("backup test missing-password status/body = %d/%s", missingTestPassword.Code, missingTestPassword.Body.String())
	}
	tested := call(http.MethodPost, "/backup/test", `{"backup_file":"`+filename+`","password":"archive-password"}`)
	if tested.Code != http.StatusOK || manager.testedFile != filename || !strings.Contains(tested.Body.String(), `"result": "passed"`) {
		t.Fatalf("backup test status/file/body = %d/%q/%s", tested.Code, manager.testedFile, tested.Body.String())
	}
	defaultTest := call(http.MethodPost, "/backup/test", `{"password":"archive-password"}`)
	if defaultTest.Code != http.StatusOK || !manager.testDefault {
		t.Fatalf("default backup test status/default/body = %d/%t/%s", defaultTest.Code, manager.testDefault, defaultTest.Body.String())
	}
	missingPassword := call(http.MethodPost, "/backup/restore", `{"backup_file":"`+filename+`","confirm":"RESTORE"}`)
	if missingPassword.Code != http.StatusBadRequest || !strings.Contains(missingPassword.Body.String(), "Encrypted backup requires password") {
		t.Fatalf("restore API missing-password status/body = %d/%s", missingPassword.Code, missingPassword.Body.String())
	}
	missingScheduledPassword := call(http.MethodPost, "/backup/restore", `{"backup_file":"`+filename+`","password":"archive-password","confirm":"RESTORE"}`)
	if missingScheduledPassword.Code != http.StatusBadRequest || !strings.Contains(missingScheduledPassword.Body.String(), "SCHEDULED_BACKUP_PASSWORD_REQUIRED") {
		t.Fatalf("restore API missing scheduled-password status/body = %d/%s", missingScheduledPassword.Code, missingScheduledPassword.Body.String())
	}
	missingConfirmation := call(http.MethodPost, "/backup/restore", `{"backup_file":"`+filename+`","password":"archive-password","scheduled_backup_password":"scheduled-password"}`)
	if missingConfirmation.Code != http.StatusUnprocessableEntity {
		t.Fatalf("restore API missing confirmation status/body = %d/%s", missingConfirmation.Code, missingConfirmation.Body.String())
	}
	restored := call(http.MethodPost, "/backup/restore", `{"backup_file":"`+filename+`","password":"archive-password","scheduled_backup_password":"scheduled-password","confirm":"RESTORE"}`)
	if restored.Code != http.StatusAccepted || manager.restored != "" || manager.restorePW != "" ||
		restoreAction == nil || !strings.Contains(restored.Body.String(), `"restart_required": true`) {
		t.Fatalf("restore API status %d, manager %+v, queued %t, body %s", restored.Code, manager, restoreAction != nil, restored.Body.String())
	}
	if err := restoreAction(); err != nil || manager.restored != filename || manager.restorePW != "archive-password" || manager.restoreScheduledPW != "scheduled-password" || manager.restoreSource != "api" || !manager.restoreAuth.AdminAuthenticated {
		t.Fatalf("deferred API restore manager = %+v, err %v", manager, err)
	}
	downloaded := call(http.MethodGet, "/backup/"+filename+"/download", "")
	if downloaded.Code != http.StatusOK || downloaded.Body.String() != "archive-data" || downloaded.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("download backup API status %d, body %q, headers %v", downloaded.Code, downloaded.Body.String(), downloaded.Header())
	}
	manager.deleteErr = backup.ErrBackupBaseInUse
	manager.dependents = []string{"redxt-daily.tar.gz.enc"}
	protectedDelete := call(http.MethodDelete, "/backup/"+filename, "")
	if protectedDelete.Code != http.StatusConflict || !strings.Contains(protectedDelete.Body.String(), "BACKUP_BASE_IN_USE") || !strings.Contains(protectedDelete.Body.String(), "redxt-daily.tar.gz.enc") {
		t.Fatalf("protected backup delete status/body = %d/%s", protectedDelete.Code, protectedDelete.Body.String())
	}
	manager.deleteErr = nil
	deleted := call(http.MethodDelete, "/backup/"+filename, "")
	if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"deleted": true`) || manager.deleted != filename || manager.deleteSource != "api" {
		t.Fatalf("delete backup API status %d, filename %q, body %s", deleted.Code, manager.deleted, deleted.Body.String())
	}
	manager.deleteErr = errors.New("disk write failed")
	failedDelete := call(http.MethodDelete, "/backup/"+filename, "")
	if failedDelete.Code != http.StatusInternalServerError {
		t.Fatalf("storage failure delete status/body = %d/%s", failedDelete.Code, failedDelete.Body.String())
	}
	manager.deleteErr = backup.ErrBackupNotFound
	missingDelete := call(http.MethodDelete, "/backup/"+filename, "")
	if missingDelete.Code != http.StatusNotFound {
		t.Fatalf("missing backup delete status/body = %d/%s", missingDelete.Code, missingDelete.Body.String())
	}
}

func TestRequestAuditSourceRecognizesMCP(t *testing.T) {
	request := middleware.WithAuthInfo(httptest.NewRequest(http.MethodPost, "/", nil), middleware.AuthInfo{Source: "mcp"})
	if got := requestAuditSource(request.Context()); got != "mcp" {
		t.Fatalf("requestAuditSource() = %q, want mcp", got)
	}
}
