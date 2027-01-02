package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/update"
)

type fakeUpdateRunner struct {
	release        *update.Release
	err            error
	checkCalled    bool
	installCalled  bool
	stageCalled    bool
	currentVersion string
	branch         string
	binaryPath     string
	serviceName    string
	dataDir        string
}

func (f *fakeUpdateRunner) CheckLatest(_ context.Context, currentVersion, branch string) (*update.Release, error) {
	f.checkCalled = true
	f.currentVersion, f.branch = currentVersion, branch
	return f.release, f.err
}

func (f *fakeUpdateRunner) Update(_ context.Context, currentVersion, branch, binaryPath, serviceName string) (*update.Release, error) {
	f.installCalled = true
	f.currentVersion, f.branch, f.binaryPath, f.serviceName = currentVersion, branch, binaryPath, serviceName
	return f.release, f.err
}

func (f *fakeUpdateRunner) StageUpdate(_ context.Context, release *update.Release, dataDir, binaryPath string) error {
	f.stageCalled = true
	f.release = release
	f.dataDir, f.binaryPath = dataDir, binaryPath
	return f.err
}

func TestUpdatesPageRequiresAdminAndRendersSettings(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	web := h.Web()
	response := httptest.NewRecorder()
	web.ServeHTTP(response, httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/updates", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("anonymous updates page response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	session := createAdmin(t, svc, setupToken)
	legacyReq := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/update", nil)
	legacyReq.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	legacy := httptest.NewRecorder()
	web.ServeHTTP(legacy, legacyReq)
	if legacy.Code != http.StatusNotFound {
		t.Fatalf("singular update route status = %d, want %d", legacy.Code, http.StatusNotFound)
	}
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/updates", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response = httptest.NewRecorder()
	web.ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Release channel") || !strings.Contains(response.Body.String(), "updates/check") || !strings.Contains(response.Body.String(), "updates/apply") || !strings.Contains(response.Body.String(), `name="confirm"`) {
		t.Fatalf("authorized updates page response = %d, body %s", response.Code, response.Body.String())
	}
}

func TestSaveUpdateSettingsNormalizesBranchAndPersists(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	form := url.Values{
		"branch": {"daily"}, "defer_days": {"14"}, "cli_min_version": {"1.2.0"},
		"agent_min_version": {"2.0.0"}, "auto_install": {"1"},
	}
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/updates/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != h.config.AdminBasePath()+"/updates?saved=1" {
		t.Fatalf("save update settings response = %d, location %q, body %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	got := h.config.Server.Update
	if got.Branch != "devel" || !got.AutoInstall || got.DeferDays != 14 || got.CLIMinVersion != "1.2.0" || got.AgentMinVersion != "2.0.0" {
		t.Fatalf("saved update settings = %+v", got)
	}
}

func TestCheckForUpdatesUsesSessionAndShowsRelease(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	runner := &fakeUpdateRunner{release: &update.Release{TagName: "v1.2.3"}}
	h.updates = runner
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/updates/check", strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	if response.Code != http.StatusSeeOther || !runner.checkCalled || !strings.Contains(response.Header().Get("Location"), "checked=1") {
		t.Fatalf("check response = %d, called=%v, body %s", response.Code, runner.checkCalled, response.Body.String())
	}
	pageRequest := httptest.NewRequest(http.MethodGet, response.Header().Get("Location"), nil)
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	h.Web().ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "v1.2.3") {
		t.Fatalf("redirected check page = %d %s", page.Code, page.Body.String())
	}
}

func TestInstallUpdateRequiresConfirmationAndUsesVerifiedFlow(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	runner := &fakeUpdateRunner{release: &update.Release{TagName: "v1.2.3"}}
	h.updates = runner
	h.binaryPath, h.serviceName = "/usr/local/bin/redxt", "redxt"
	web := h.Web()
	makeRequest := func(confirm string) *httptest.ResponseRecorder {
		form := url.Values{"confirm": {confirm}}
		req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/updates/apply", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		web.ServeHTTP(response, req)
		return response
	}
	if response := makeRequest("1"); response.Code != http.StatusBadRequest || runner.installCalled {
		t.Fatalf("incorrectly confirmed update response = %d, install called %v", response.Code, runner.installCalled)
	}
	response := makeRequest("UPDATE")
	if response.Code != http.StatusSeeOther || !runner.installCalled || runner.binaryPath != h.binaryPath || runner.serviceName != h.serviceName || !strings.Contains(response.Header().Get("Location"), "applied=1") {
		t.Fatalf("confirmed install response = %d, runner=%+v, body %s", response.Code, runner, response.Body.String())
	}
	pageRequest := httptest.NewRequest(http.MethodGet, response.Header().Get("Location"), nil)
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	web.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "v1.2.3") || !strings.Contains(page.Body.String(), "The update flow completed") {
		t.Fatalf("redirected update page = %d %s", page.Code, page.Body.String())
	}
}

func TestElevatedAdminUpdateStagesThenRequestsSupervisedRestart(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	runner := &fakeUpdateRunner{release: &update.Release{TagName: "v1.2.3"}}
	h.updates = runner
	h.binaryPath, h.serviceName, h.dataDir = "/usr/local/bin/redxt", "redxt", t.TempDir()
	h.startedElevated = true
	restartRequested := false
	h.requestRestart = func() bool {
		restartRequested = true
		return true
	}
	form := url.Values{"confirm": {"UPDATE"}}
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/updates/apply", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	if response.Code != http.StatusSeeOther || !runner.stageCalled || runner.installCalled || !restartRequested || !strings.Contains(response.Header().Get("Location"), "staged=1") {
		t.Fatalf("elevated update response=%d, runner=%+v, restart=%v, location=%q", response.Code, runner, restartRequested, response.Header().Get("Location"))
	}
}
