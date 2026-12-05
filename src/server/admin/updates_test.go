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
	currentVersion string
	branch         string
	binaryPath     string
	serviceName    string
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

func TestUpdatesPageRequiresAdminAndRendersSettings(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	web := h.Web()
	response := httptest.NewRecorder()
	web.ServeHTTP(response, httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/updates", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("anonymous updates page response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	session := createAdmin(t, svc, setupToken)
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/updates", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response = httptest.NewRecorder()
	web.ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Release channel") || !strings.Contains(response.Body.String(), "updates/check") {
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
	if response.Code != http.StatusOK || !runner.checkCalled || !strings.Contains(response.Body.String(), "v1.2.3") {
		t.Fatalf("check response = %d, called=%v, body %s", response.Code, runner.checkCalled, response.Body.String())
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
		req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/updates/install", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		web.ServeHTTP(response, req)
		return response
	}
	if response := makeRequest(""); response.Code != http.StatusBadRequest || runner.installCalled {
		t.Fatalf("unconfirmed install response = %d, install called %v", response.Code, runner.installCalled)
	}
	response := makeRequest("1")
	if response.Code != http.StatusOK || !runner.installCalled || runner.binaryPath != h.binaryPath || runner.serviceName != h.serviceName || !strings.Contains(response.Body.String(), "v1.2.3") {
		t.Fatalf("confirmed install response = %d, runner=%+v, body %s", response.Code, runner, response.Body.String())
	}
}
