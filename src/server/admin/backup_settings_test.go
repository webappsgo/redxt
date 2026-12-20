package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestAdminAPIBackupSettingsReadUpdateAndSecretRedaction(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate operator token: %v", err)
	}
	h.config.Server.Token = operatorToken
	h.config.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	h.config.Server.Security.EncryptionKeyVersion = 1
	h.config.Server.Backup.Encryption.Password = "private-backup-secret"
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/backup/settings"

	request := httptest.NewRequest(http.MethodGet, base, nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "private-backup-secret") {
		t.Fatalf("GET settings status=%d body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), `"import"`) {
		t.Fatalf("GET settings exposed undeclared archive-import settings: %s", response.Body.String())
	}
	var result struct {
		Data struct {
			Settings backupSettingsView `json:"settings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode settings response: %v", err)
	}
	if !result.Data.Settings.Backup.Encryption.Enabled {
		t.Fatal("encryption enabled was false despite a configured password")
	}
	body := []byte(`{"backup":{"retention":{"max_backups":3,"keep_weekly":1}}}`)
	request = httptest.NewRequest(http.MethodPatch, base, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH settings status=%d body=%s", response.Code, response.Body.String())
	}
	if h.config.Server.Backup.Retention.MaxBackups != 3 || h.config.Server.Backup.Retention.KeepWeekly != 1 {
		t.Fatalf("settings were not applied: backup=%+v", h.config.Server.Backup.Retention)
	}
}

func TestAdminAPIBackupSettingsRejectsReadOnlyEncryptionAndInvalidValues(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate operator token: %v", err)
	}
	h.config.Server.Token = operatorToken
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/backup/settings"
	for _, test := range []struct {
		name   string
		body   string
		status int
	}{
		{name: "derived encryption flag", body: `{"backup":{"encryption":{"enabled":true}}}`, status: http.StatusBadRequest},
		{name: "invalid count", body: `{"backup":{"retention":{"max_backups":0}}}`, status: http.StatusUnprocessableEntity},
		{name: "invalid cron", body: `{"backup":{"schedule":"@daily"}}`, status: http.StatusUnprocessableEntity},
		{name: "unknown setting", body: `{"backup":{"unexpected":true}}`, status: http.StatusBadRequest},
		{name: "undeclared archive import settings", body: `{"import":{"max_archive_size":"1G"}}`, status: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, base, strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer "+operatorToken)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			api.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("PATCH status=%d body=%s, want %d", response.Code, response.Body.String(), test.status)
			}
		})
	}
}

func TestBackupSettingsFormRejectsUndeclaredArchiveImportFields(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("import.max_files=1"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatalf("parse form: %v", err)
	}
	if _, err := backupSettingsUpdateFromForm(request); err == nil {
		t.Fatal("backup settings form accepted undeclared archive import fields")
	}
}
