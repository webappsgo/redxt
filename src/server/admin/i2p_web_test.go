package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

func TestValidateI2PPageChecksSettingsWithoutSaving(t *testing.T) {
	h, service, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, service, setupToken)
	h.config.Server.I2P = config.I2P{Enabled: false, Binary: "previous", SAMAddress: ""}
	request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/network/i2p/validate", strings.NewReader(url.Values{
		"enabled":     {"true"},
		"binary":      {"/usr/bin/i2pd"},
		"sam_address": {"127.0.0.1:7656"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != h.config.AdminBasePath()+"/network/i2p?validated=1" {
		t.Fatalf("validation response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	if h.config.Server.I2P.Enabled || h.config.Server.I2P.Binary != "previous" || h.config.Server.I2P.SAMAddress != "" {
		t.Fatalf("validation changed persisted settings: %+v", h.config.Server.I2P)
	}
}
