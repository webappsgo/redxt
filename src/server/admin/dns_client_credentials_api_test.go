package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestDNSClientCredentialsAPICreateRotateListAndRevoke(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	adminToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = adminToken
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/dns/client-credentials"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+adminToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		return response
	}
	created := call(http.MethodPost, base, `{"name":"router","doh_enabled":true}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create credential = %d %s", created.Code, created.Body.String())
	}
	var envelope struct {
		Data struct {
			Credential struct {
				ID string `json:"id"`
			} `json:"credential"`
			Secret string `json:"doh_secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &envelope); err != nil || envelope.Data.Credential.ID == "" || envelope.Data.Secret == "" {
		t.Fatalf("create response payload = %+v, error %v", envelope, err)
	}
	if created.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create Cache-Control = %q, want no-store", created.Header().Get("Cache-Control"))
	}
	listed := call(http.MethodGet, base, "")
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), envelope.Data.Secret) || strings.Contains(listed.Body.String(), security.HashToken(envelope.Data.Secret)) {
		t.Fatalf("list response leaks a credential secret or digest: %d %s", listed.Code, listed.Body.String())
	}
	rotated := call(http.MethodPost, base+"/"+envelope.Data.Credential.ID+"/rotate", "")
	if rotated.Code != http.StatusOK || strings.Contains(rotated.Body.String(), envelope.Data.Secret) {
		t.Fatalf("rotate response = %d %s", rotated.Code, rotated.Body.String())
	}
	revoked := call(http.MethodDelete, base+"/"+envelope.Data.Credential.ID, "")
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"revoked": true`) {
		t.Fatalf("revoke response = %d %s", revoked.Code, revoked.Body.String())
	}
}
