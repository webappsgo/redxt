package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/update"
)

func newUpdatesAPITest(t *testing.T) (*Handler, http.Handler, string) {
	t.Helper()
	h, svc, setupToken := newTestHandler(t, nil)
	createAdmin(t, svc, setupToken)
	admin, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatalf("read primary admin: %v", err)
	}
	bearer, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate admin token: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, 'updates-test', ?, ?, ?)`,
		string(security.OwnerAdmin), admin.ID, security.HashToken(bearer), security.TokenPrefixDisplay(bearer), string(security.ScopeGlobal)); err != nil {
		t.Fatalf("insert admin token: %v", err)
	}
	return h, jsonAPIForTest(h), bearer
}

func TestUpdatesAPIGetAndPatchSettings(t *testing.T) {
	h, api, bearer := newUpdatesAPITest(t)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/updates"
	call := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, base, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		api.ServeHTTP(res, req)
		return res
	}

	got := call(http.MethodGet, "")
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Current       string  `json:"current"`
			Channel       string  `json:"channel"`
			Staged        *string `json:"staged"`
			UpdatePending bool    `json:"update_pending"`
			Settings      struct {
				Update updateAPISettings `json:"update"`
			} `json:"settings"`
		} `json:"data"`
	}
	if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &payload) != nil || !payload.OK || payload.Data.Channel == "" || payload.Data.Settings.Update.Branch != payload.Data.Channel {
		t.Fatalf("GET updates = %d %s", got.Code, got.Body.String())
	}
	if got.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET updates cache control = %q, want no-store", got.Header().Get("Cache-Control"))
	}

	patched := call(http.MethodPatch, `{"update":{"branch":"beta","defer_days":3,"auto_install":true}}`)
	if patched.Code != http.StatusOK || h.config.Server.Update.Branch != "beta" || h.config.Server.Update.DeferDays != 3 || !h.config.Server.Update.AutoInstall {
		t.Fatalf("PATCH updates = %d settings=%+v body=%s", patched.Code, h.config.Server.Update, patched.Body.String())
	}
	unknown := call(http.MethodPatch, `{"update":{"unknown":true}}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("PATCH unknown field status = %d, want 400: %s", unknown.Code, unknown.Body.String())
	}
	invalid := call(http.MethodPatch, `{"update":{"branch":"beta","cli_min_version":"1.2.3"}}`)
	if invalid.Code != http.StatusUnprocessableEntity || h.config.Server.Update.CLIMinVersion != "" {
		t.Fatalf("PATCH invalid minimum = %d, settings=%+v body=%s", invalid.Code, h.config.Server.Update, invalid.Body.String())
	}
}

func TestUpdatesAPICheckAndApply(t *testing.T) {
	h, api, bearer := newUpdatesAPITest(t)
	h.updates = &fakeUpdateRunner{release: &update.Release{TagName: "v1.2.3"}}
	h.binaryPath = "/usr/local/bin/redxt"
	h.serviceName = "redxt"
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/updates"
	call := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, base+path, nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		res := httptest.NewRecorder()
		api.ServeHTTP(res, req)
		return res
	}
	checked := call("/check")
	var checkPayload struct {
		Data struct {
			Current         string  `json:"current"`
			Latest          *string `json:"latest"`
			Channel         string  `json:"channel"`
			UpdateAvailable bool    `json:"update_available"`
		} `json:"data"`
	}
	if checked.Code != http.StatusOK || json.Unmarshal(checked.Body.Bytes(), &checkPayload) != nil || !checkPayload.Data.UpdateAvailable || checkPayload.Data.Latest == nil || *checkPayload.Data.Latest != "v1.2.3" {
		t.Fatalf("POST update check = %d %s", checked.Code, checked.Body.String())
	}
	applied := call("/apply")
	if applied.Code != http.StatusOK || !strings.Contains(applied.Body.String(), `"applied": true`) || !strings.Contains(applied.Body.String(), `"version": "v1.2.3"`) {
		t.Fatalf("POST update apply = %d %s", applied.Code, applied.Body.String())
	}
}

func TestElevatedUpdatesAPIStagesAndRequestsRestart(t *testing.T) {
	h, api, bearer := newUpdatesAPITest(t)
	runner := &fakeUpdateRunner{release: &update.Release{TagName: "v1.2.3"}}
	h.updates = runner
	h.binaryPath, h.serviceName, h.startedElevated = "/usr/local/bin/redxt", "redxt", true
	restartRequested := false
	h.requestRestart = func() bool {
		restartRequested = true
		return true
	}
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/updates/apply"
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"staged": true`) || !strings.Contains(response.Body.String(), `"applied": false`) || !runner.stageCalled || runner.installCalled || !restartRequested {
		t.Fatalf("elevated apply response=%d, runner=%+v, restart=%v, body=%s", response.Code, runner, restartRequested, response.Body.String())
	}
}
