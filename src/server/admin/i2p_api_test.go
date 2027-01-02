package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestI2PAPIReadsAndPartiallyUpdatesOnlyEditableSettings(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	h.config.Server.I2P.Enabled = false
	h.config.Server.I2P.PublishAddress = true
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/network/i2p"
	request := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	read := request(http.MethodGet, path, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"state": "disabled"`) || strings.Contains(read.Body.String(), `"expose"`) {
		t.Fatalf("GET I2P settings = %d: %s", read.Code, read.Body.String())
	}
	updated := request(http.MethodPatch, path, `{"binary":"/usr/bin/i2pd","sam_address":""}`)
	if updated.Code != http.StatusOK || h.config.Server.I2P.Enabled || h.config.Server.I2P.Binary != "/usr/bin/i2pd" {
		t.Fatalf("PATCH I2P settings = %d config=%+v: %s", updated.Code, h.config.Server.I2P, updated.Body.String())
	}
	if h.config.Server.I2P.SAMAddress != "" {
		t.Fatalf("SAM address = %q, want empty", h.config.Server.I2P.SAMAddress)
	}
}

func TestI2PAPIValidationNamesInvalidSAMAddress(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/network/i2p"
	req := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"sam_address":"not-a-host-port"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"field": "sam_address"`) {
		t.Fatalf("invalid SAM address = %d: %s", response.Code, response.Body.String())
	}
}
