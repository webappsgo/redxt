package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestDNSClientCredentialPageDeliversDoHSecretOnce(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSecurityCipher(cipher)
	web := h.Web()
	base := h.config.AdminBasePath() + "/dns/client-credentials"
	get := httptest.NewRequest(http.MethodGet, base, nil)
	get.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	web.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="doh_enabled"`) || !strings.Contains(page.Body.String(), `name="dot_certificate_sha256"`) {
		t.Fatalf("GET DNS client credentials = %d %s", page.Code, page.Body.String())
	}
	marker := `name="csrf_token" value="`
	start := strings.Index(page.Body.String(), marker)
	if start < 0 {
		t.Fatal("DNS client credential form has no CSRF token")
	}
	valueStart := start + len(marker)
	valueEnd := strings.Index(page.Body.String()[valueStart:], `"`)
	if valueEnd < 0 {
		t.Fatal("DNS client credential form has a malformed CSRF token")
	}
	csrf := page.Body.String()[valueStart : valueStart+valueEnd]
	form := url.Values{"csrf_token": {csrf}, "name": {"router"}, "doh_enabled": {"on"}}
	post := httptest.NewRequest(http.MethodPost, base, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	post.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	created := httptest.NewRecorder()
	web.ServeHTTP(created, post)
	if created.Code != http.StatusSeeOther || created.Header().Get("Location") != base {
		t.Fatalf("POST DNS client credential = %d location=%q body=%s", created.Code, created.Header().Get("Location"), created.Body.String())
	}
	deliveryCookie := created.Result().Cookies()
	var delivery *http.Cookie
	for _, cookie := range deliveryCookie {
		if cookie.Name == dnsClientDeliveryCookie {
			delivery = cookie
		}
	}
	if delivery == nil || delivery.Path != base || !delivery.HttpOnly || delivery.MaxAge != 60 || delivery.SameSite != http.SameSiteStrictMode {
		t.Fatalf("delivery cookie = %+v", delivery)
	}
	head := httptest.NewRequest(http.MethodHead, base, nil)
	head.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	head.AddCookie(delivery)
	headResponse := httptest.NewRecorder()
	web.ServeHTTP(headResponse, head)
	if headResponse.Code != http.StatusOK || headResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("HEAD one-time secret = %d headers=%v", headResponse.Code, headResponse.Header())
	}
	account, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatalf("read primary admin: %v", err)
	}
	view, found, err := database.ReadDeliveryView(context.Background(), svc.serverDB, security.HashToken(delivery.Value), "admin", account.ID, time.Now().UTC())
	if err != nil || !found || view.PagePath != base {
		t.Fatalf("HEAD consumed DNS client delivery view: found=%v path=%q err=%v", found, view.PagePath, err)
	}
	show := httptest.NewRequest(http.MethodGet, base, nil)
	show.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	show.AddCookie(delivery)
	shown := httptest.NewRecorder()
	web.ServeHTTP(shown, show)
	if shown.Code != http.StatusOK || !strings.Contains(shown.Body.String(), `class="copy-value"`) ||
		!strings.Contains(shown.Body.String(), `popovertarget="dns-client-revoke-`) || strings.Contains(shown.Body.String(), `name="confirm_name"`) ||
		shown.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET one-time secret = %d headers=%v body=%s", shown.Code, shown.Header(), shown.Body.String())
	}
	clearedCookie := false
	for _, header := range shown.Header().Values("Set-Cookie") {
		if strings.Contains(header, dnsClientDeliveryCookie+"=") && strings.Contains(header, "Max-Age=0") {
			clearedCookie = true
		}
	}
	if !clearedCookie {
		t.Fatalf("one-time delivery cookie was not cleared with Max-Age=0: %v", shown.Header().Values("Set-Cookie"))
	}
	replay := httptest.NewRequest(http.MethodGet, base, nil)
	replay.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	replay.AddCookie(delivery)
	replayed := httptest.NewRecorder()
	web.ServeHTTP(replayed, replay)
	if strings.Contains(replayed.Body.String(), `class="copy-value"`) {
		t.Fatalf("one-time secret replayed: %s", replayed.Body.String())
	}
	credentials, err := database.ListDNSClientCredentials(context.Background(), svc.serverDB)
	if err != nil || len(credentials) != 1 {
		t.Fatalf("credentials after creation = %d, %v", len(credentials), err)
	}
	revokeForm := url.Values{"csrf_token": {csrf}}
	revoke := httptest.NewRequest(http.MethodPost, base+"/"+credentials[0].ID+"/delete", strings.NewReader(revokeForm.Encode()))
	revoke.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revoke.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	revoke.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	revoked := httptest.NewRecorder()
	web.ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusSeeOther || revoked.Header().Get("Location") != base+"?result=revoked" {
		t.Fatalf("revoke DNS client credential = %d location=%q body=%s", revoked.Code, revoked.Header().Get("Location"), revoked.Body.String())
	}
}
