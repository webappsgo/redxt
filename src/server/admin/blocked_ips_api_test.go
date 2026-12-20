package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestBlockedIPAPIManagesManualBlocksAndReloadsMatcher(t *testing.T) {
	h, svc, _ := newTestHandler(t, nil)
	h.securityDB = svc.serverDB
	lookup, err := middleware.NewIPBlockLookup(nil)
	if err != nil {
		t.Fatal(err)
	}
	h.ipBlockLookup = lookup
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/blocked-ips"
	request := func(method, suffix, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, base+suffix, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	created := request(http.MethodPost, "", `{"ip":"203.0.113.9","reason":"abuse","duration":"1h"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"type": "temporary"`) || !lookup.Contains("203.0.113.9") {
		t.Fatalf("POST blocked IP = %d, matched=%v: %s", created.Code, lookup.Contains("203.0.113.9"), created.Body.String())
	}
	duplicate := request(http.MethodPost, "", `{"ip":"203.0.113.9/32"}`)
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("POST duplicate blocked IP = %d: %s", duplicate.Code, duplicate.Body.String())
	}
	updated := request(http.MethodPatch, "/203.0.113.9", `{"extend":"24h"}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"type": "extended"`) {
		t.Fatalf("PATCH blocked IP = %d: %s", updated.Code, updated.Body.String())
	}
	read := request(http.MethodGet, "/203.0.113.9", "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"reason": "abuse"`) {
		t.Fatalf("GET blocked IP = %d: %s", read.Code, read.Body.String())
	}
	export := request(http.MethodGet, "/export?format=csv", "")
	if export.Code != http.StatusOK || !strings.Contains(export.Body.String(), "offense_count") || !strings.Contains(export.Body.String(), "203.0.113.9") {
		t.Fatalf("GET blocked IP export = %d: %s", export.Code, export.Body.String())
	}
	removed := request(http.MethodDelete, "/203.0.113.9", "")
	if removed.Code != http.StatusNoContent || lookup.Contains("203.0.113.9") {
		t.Fatalf("DELETE blocked IP = %d, still matched=%v: %s", removed.Code, lookup.Contains("203.0.113.9"), removed.Body.String())
	}
	var historyCount int
	if err := svc.serverDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM ip_block_history`).Scan(&historyCount); err != nil || historyCount != 1 {
		t.Fatalf("released IP history count = %d, err=%v; want 1", historyCount, err)
	}
	_, err = svc.serverDB.ExecContext(context.Background(),
		`INSERT INTO ip_blocks (cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"192.0.2.4/32", "temporary", "auto", "temporary", 1, "", database.FormatTime(time.Now().UTC().Add(-time.Hour)), database.FormatTime(time.Now().UTC().Add(-time.Minute)))
	if err != nil {
		t.Fatalf("insert expired block: %v", err)
	}
	purged := request(http.MethodDelete, "/expired", "")
	if purged.Code != http.StatusOK || !strings.Contains(purged.Body.String(), `"deleted": 1`) {
		t.Fatalf("DELETE expired blocks = %d: %s", purged.Code, purged.Body.String())
	}
	if err := svc.serverDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM ip_block_history`).Scan(&historyCount); err != nil || historyCount != 2 {
		t.Fatalf("history count after expiry cleanup = %d, err=%v; want 2", historyCount, err)
	}
}

func TestBlockedIPDurationAcceptsOnlyContractUnitsAndBounds(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "1m", valid: true}, {value: "365d", valid: true},
		{value: "1s"}, {value: "1ms"}, {value: "366d"}, {value: "0h"}, {value: "999999999999999999999h"},
	} {
		if _, valid := parseBlockedIPDuration(test.value); valid != test.valid {
			t.Errorf("parseBlockedIPDuration(%q) valid = %v, want %v", test.value, valid, test.valid)
		}
	}
}

func TestBlockedIPsAdminPagesAndActions(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	h, svc, setupToken := newTestHandler(t, nil)
	h.securityDB = svc.serverDB
	if h.ipBlockLookup == nil {
		var err error
		h.ipBlockLookup, err = middleware.NewIPBlockLookup(nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	session := createAdmin(t, svc, setupToken)
	web := h.Web()
	base := h.config.AdminBasePath() + "/security/blocked-ips"
	request := func(method, path, form, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(form))
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
		}
		rec := httptest.NewRecorder()
		web.ServeHTTP(rec, req)
		return rec
	}
	page := request(http.MethodGet, base, "", "")
	for _, want := range []string{"Active blocks", "Block history", "Add block", "name=\"csrf_token\"", "/security/allowlist"} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), want) {
			t.Fatalf("blocked IP page missing %q: status=%d body=%s", want, page.Code, page.Body.String())
		}
	}
	csrf := "blocked-ip-page-csrf"
	form := "csrf_token=" + csrf + "&ip=203.0.113.18&reason=manual&duration=1h"
	added := request(http.MethodPost, base, form, csrf)
	if added.Code != http.StatusSeeOther || !h.ipBlockLookup.Contains("203.0.113.18") {
		t.Fatalf("add blocked IP page = %d, matched=%v: %s", added.Code, h.ipBlockLookup.Contains("203.0.113.18"), added.Body.String())
	}
	page = request(http.MethodGet, base, "", "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "203.0.113.18") {
		t.Fatalf("blocked IP list page = %d: %s", page.Code, page.Body.String())
	}
	blockedAt := "2026-01-05T19:04:07Z"
	if _, err := svc.serverDB.Exec(`UPDATE ip_blocks SET created_at = ? WHERE cidr = ?`, blockedAt, "203.0.113.18/32"); err != nil {
		t.Fatalf("set blocked IP timestamp: %v", err)
	}
	localized := httptest.NewRequest(http.MethodGet, base, nil)
	localized.Header.Set("Accept-Language", "de")
	localized.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	localizedResponse := httptest.NewRecorder()
	web.ServeHTTP(localizedResponse, localized)
	for _, want := range []string{`datetime="2026-01-05T19:04:07Z"`, "05.01.2026 14:04:07 EST", "Aktive Sperren", "Sperrverlauf", "Sperre hinzufügen"} {
		if localizedResponse.Code != http.StatusOK || !strings.Contains(localizedResponse.Body.String(), want) {
			t.Fatalf("localized blocked IP page missing %q: status=%d body=%s", want, localizedResponse.Code, localizedResponse.Body.String())
		}
	}
	detail := request(http.MethodGet, base+"/203.0.113.18", "", "")
	for _, want := range []string{"Blocked IP details", "Related events", "Make permanent", "/logs/audit?q=203.0.113.18"} {
		if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), want) {
			t.Fatalf("blocked IP detail missing %q: status=%d body=%s", want, detail.Code, detail.Body.String())
		}
	}
	localizedDetail := httptest.NewRequest(http.MethodGet, base+"/203.0.113.18", nil)
	localizedDetail.Header.Set("Accept-Language", "de")
	localizedDetail.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	localizedDetailResponse := httptest.NewRecorder()
	web.ServeHTTP(localizedDetailResponse, localizedDetail)
	for _, want := range []string{`datetime="2026-01-05T19:04:07Z"`, "05.01.2026 14:04:07 EST", "Details zur IP-Sperre", "Gesperrt am", "Dauerhaft sperren", "Zugehörige Ereignisse"} {
		if localizedDetailResponse.Code != http.StatusOK || !strings.Contains(localizedDetailResponse.Body.String(), want) {
			t.Fatalf("localized blocked IP detail missing %q: status=%d body=%s", want, localizedDetailResponse.Code, localizedDetailResponse.Body.String())
		}
	}
	for _, unexpected := range []string{"Blocked IP Details", "Blocked at", "Make Permanent", "Related Events"} {
		if strings.Contains(localizedDetailResponse.Body.String(), unexpected) {
			t.Errorf("localized blocked IP detail contains English text %q", unexpected)
		}
	}
	permanent := request(http.MethodPost, base+"/203.0.113.18/permanent", "csrf_token="+csrf, csrf)
	if permanent.Code != http.StatusSeeOther {
		t.Fatalf("make permanent page = %d: %s", permanent.Code, permanent.Body.String())
	}
	removed := request(http.MethodPost, base+"/203.0.113.18/delete", "csrf_token="+csrf, csrf)
	if removed.Code != http.StatusSeeOther || h.ipBlockLookup.Contains("203.0.113.18") {
		t.Fatalf("unblock page = %d, still matched=%v: %s", removed.Code, h.ipBlockLookup.Contains("203.0.113.18"), removed.Body.String())
	}
	export := request(http.MethodGet, base+"/export", "", "")
	if export.Code != http.StatusOK || !strings.Contains(export.Header().Get("Content-Disposition"), "blocked-ips.csv") {
		t.Fatalf("blocked IP export page = %d headers=%v body=%s", export.Code, export.Header(), export.Body.String())
	}
}

func TestBlockedIPExpiryCountdownUsesLocalizedDuration(t *testing.T) {
	expires := time.Now().Add(90 * time.Minute)
	entry := blockedIPPageEntryFrom(blockedIPView{IP: "192.0.2.1", ExpiresAt: &expires}, "192.0.2.1/32", func(time.Time) adminAgentTimeView {
		return adminAgentTimeView{}
	}, "de", "Abgelaufen")
	if entry.ExpiryCountdown != "1 Stunde 30 Minuten" {
		t.Fatalf("localized expiry countdown = %q, want %q", entry.ExpiryCountdown, "1 Stunde 30 Minuten")
	}
}
