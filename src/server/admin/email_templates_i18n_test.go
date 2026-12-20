package admin

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestEmailTemplateSampleTimestampsUseAdminLocale(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	session := createAdmin(t, svc, token)
	request := httptest.NewRequest("GET", h.config.AdminBasePath()+"/email/templates/test", nil)
	request.Header.Set("Accept-Language", "de")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})

	values := h.templateSampleValues(httptest.NewRecorder(), request)
	parsed, err := time.Parse("02.01.2006 15:04:05 MST", values["timestamp"])
	if err != nil {
		t.Fatalf("timestamp sample %q is not rendered in the German date-time layout: %v", values["timestamp"], err)
	}
	if values["time"] != values["timestamp"] {
		t.Fatalf("time sample = %q, want localized timestamp %q", values["time"], values["timestamp"])
	}
	if values["year"] != strconv.Itoa(parsed.Year()) {
		t.Fatalf("year sample = %q, want localized year %d", values["year"], parsed.Year())
	}
}
