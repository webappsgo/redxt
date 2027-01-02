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
)

func TestAdminPagesAPIUpdatePreviewResetAndContactSecret(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	createAdmin(t, svc, setupToken)
	admin, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatalf("PrimaryAdmin: %v", err)
	}
	bearer, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, 'pages-test', ?, ?, ?)`,
		string(security.OwnerAdmin), admin.ID, security.HashToken(bearer), security.TokenPrefixDisplay(bearer), string(security.ScopeGlobal)); err != nil {
		t.Fatalf("insert admin token: %v", err)
	}
	h.config.Server.Pages.Contact.CaptchaSecretKey = "never-return-this-secret"
	h.config.Server.Contact.General.Email = "reports@example.com"
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/pages"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		api.ServeHTTP(res, req)
		return res
	}
	updated := call(http.MethodPatch, base+"/about", `{"format":"md","body":"# Hello <script>alert(1)</script>"}`)
	if updated.Code != http.StatusOK {
		t.Fatalf("PATCH about: status=%d body=%s", updated.Code, updated.Body.String())
	}
	preview := call(http.MethodPost, base+"/about/preview", `{"format":"md","body":"# Safe\n\n<script>alert(1)</script>"}`)
	var previewPayload struct {
		Data struct {
			HTML string `json:"html"`
		} `json:"data"`
	}
	decodeErr := json.Unmarshal(preview.Body.Bytes(), &previewPayload)
	if preview.Code != http.StatusOK || decodeErr != nil || strings.Contains(previewPayload.Data.HTML, "<script>") || !strings.Contains(previewPayload.Data.HTML, "<h3>Safe</h3>") {
		t.Fatalf("preview did not sanitize and shift headings: status=%d body=%s", preview.Code, preview.Body.String())
	}
	contact := call(http.MethodGet, base+"/contact", "")
	if contact.Code != http.StatusOK || strings.Contains(contact.Body.String(), h.config.Server.Pages.Contact.CaptchaSecretKey) || !strings.Contains(contact.Body.String(), `"recipient_email": "reports@example.com"`) {
		t.Fatalf("contact settings response leaked, omitted recipient, or failed: status=%d body=%s", contact.Code, contact.Body.String())
	}
	contactUpdate := call(http.MethodPatch, base+"/contact", `{"recipient_email":"reports@example.org"}`)
	if contactUpdate.Code != http.StatusOK || h.config.Server.Contact.General.Email != "reports@example.org" {
		t.Fatalf("PATCH contact recipient: status=%d body=%s recipient=%q", contactUpdate.Code, contactUpdate.Body.String(), h.config.Server.Contact.General.Email)
	}
	invalidRecipient := call(http.MethodPatch, base+"/contact", `{"recipient_email":"not-an-email"}`)
	if invalidRecipient.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH invalid contact recipient: status=%d body=%s", invalidRecipient.Code, invalidRecipient.Body.String())
	}
	clearRecipient := call(http.MethodPatch, base+"/contact", `{"recipient_email":""}`)
	if clearRecipient.Code != http.StatusOK || h.config.Server.Contact.General.Email != "" {
		t.Fatalf("PATCH clear contact recipient: status=%d body=%s recipient=%q", clearRecipient.Code, clearRecipient.Body.String(), h.config.Server.Contact.General.Email)
	}
	help := call(http.MethodPatch, base+"/help", `{"content":"## Operator DNS help","mcp":"Project tool guide"}`)
	if help.Code != http.StatusOK || h.config.Server.Pages.Help.Content != "## Operator DNS help" || h.config.Server.Pages.Help.MCP != "Project tool guide" {
		t.Fatalf("PATCH help: status=%d body=%s", help.Code, help.Body.String())
	}
	helpRead := call(http.MethodGet, base+"/help", "")
	if helpRead.Code != http.StatusOK || !strings.Contains(helpRead.Body.String(), `"content": "## Operator DNS help"`) || !strings.Contains(helpRead.Body.String(), `"mcp": "Project tool guide"`) {
		t.Fatalf("GET help settings: status=%d body=%s", helpRead.Code, helpRead.Body.String())
	}
	readWriteBearer, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken read-write: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, 'pages-read-write-test', ?, ?, ?)`,
		string(security.OwnerAdmin), admin.ID, security.HashToken(readWriteBearer), security.TokenPrefixDisplay(readWriteBearer), string(security.ScopeReadWrite)); err != nil {
		t.Fatalf("insert read-write admin token: %v", err)
	}
	previewReq := httptest.NewRequest(http.MethodPost, base+"/about/preview", strings.NewReader(`{"body":"preview"}`))
	previewReq.Header.Set("Authorization", "Bearer "+readWriteBearer)
	previewReq.Header.Set("Content-Type", "application/json")
	previewRes := httptest.NewRecorder()
	api.ServeHTTP(previewRes, previewReq)
	if previewRes.Code != http.StatusForbidden {
		t.Fatalf("read-write preview scope: status=%d body=%s", previewRes.Code, previewRes.Body.String())
	}
	reset := call(http.MethodDelete, base+"/about", "")
	if reset.Code != http.StatusOK {
		t.Fatalf("DELETE about: status=%d body=%s", reset.Code, reset.Body.String())
	}
	if _, exists := h.config.Server.Branding.Content["about"]; exists {
		t.Fatal("about override remained after reset")
	}
}
