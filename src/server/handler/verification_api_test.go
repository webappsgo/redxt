package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/apierror"
)

func TestEmailVerificationAPIConsumesTokenWithoutDisclosingAccount(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "email-verify-api")
	me := ts.do(t, http.MethodGet, ts.base+"/users", nil, session)
	var account struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if me.Code != http.StatusOK || json.Unmarshal(me.Body.Bytes(), &account) != nil || account.Data.ID < 1 {
		t.Fatalf("read current account ID: %d %s", me.Code, me.Body.String())
	}
	token, err := ts.svc.StartEmailVerification(context.Background(), account.Data.ID, "verified@example.test")
	if err != nil {
		t.Fatalf("start email verification: %v", err)
	}

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/verify", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		ts.mux.ServeHTTP(rec, req)
		return rec
	}
	verified := post(`{"token":"` + token + `"}`)
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Verified bool `json:"verified"`
		} `json:"data"`
	}
	if verified.Code != http.StatusOK || json.Unmarshal(verified.Body.Bytes(), &result) != nil || !result.OK || !result.Data.Verified {
		t.Fatalf("verify email: %d %s", verified.Code, verified.Body.String())
	}
	if strings.Contains(verified.Body.String(), "email-verify-api") || strings.Contains(verified.Body.String(), "@example.test") {
		t.Fatalf("verification response disclosed account data: %s", verified.Body.String())
	}

	invalid := post(`{"token":"invalid-token"}`)
	replayed := post(`{"token":"` + token + `"}`)
	malformed := post(`{"token":`)
	for name, response := range map[string]*httptest.ResponseRecorder{
		"invalid": invalid, "replayed": replayed, "malformed": malformed,
	} {
		var failure struct {
			Error string `json:"error"`
		}
		if response.Code != http.StatusBadRequest || json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Error != apierror.CodeInvalidVerificationToken {
			t.Errorf("%s token response = %d %s, want 400 %s", name, response.Code, response.Body.String(), apierror.CodeInvalidVerificationToken)
		}
	}
}

func TestEmailVerificationLinkIsNoStoreAndDoesNotConsumeOnGet(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "email-verify-link")
	me := ts.do(t, http.MethodGet, ts.base+"/users", nil, session)
	var account struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if me.Code != http.StatusOK || json.Unmarshal(me.Body.Bytes(), &account) != nil || account.Data.ID < 1 {
		t.Fatalf("read current account ID: %d %s", me.Code, me.Body.String())
	}
	token, err := ts.svc.StartEmailVerification(context.Background(), account.Data.ID, "link-verified@example.test")
	if err != nil {
		t.Fatalf("start email verification: %v", err)
	}
	path := "/server/auth/verify/" + token
	page := ts.do(t, http.MethodGet, path, nil)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || page.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("verification link GET = %d headers=%v body=%s", page.Code, page.Header(), page.Body.String())
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if len(csrfMatch) != 2 {
		t.Fatalf("verification page has no CSRF token: %s", page.Body.String())
	}
	if second := ts.do(t, http.MethodGet, path, nil); second.Code != http.StatusOK {
		t.Fatalf("a link scanner consumed the verification token: second GET status = %d", second.Code)
	}
	verified := ts.do(t, http.MethodPost, path, url.Values{"csrf_token": {csrfMatch[1]}}, page.Result().Cookies()...)
	if verified.Code != http.StatusSeeOther || verified.Header().Get("Location") != "/server/auth/verify/complete" {
		t.Fatalf("verification link POST = %d %s", verified.Code, verified.Body.String())
	}
	receipt := ts.do(t, http.MethodGet, verified.Header().Get("Location"), nil)
	if receipt.Code != http.StatusOK || receipt.Header().Get("Cache-Control") != "no-store" || !strings.Contains(receipt.Body.String(), "Email verified") {
		t.Fatalf("verification receipt = %d headers=%v body=%s", receipt.Code, receipt.Header(), receipt.Body.String())
	}
	if replay := ts.do(t, http.MethodGet, path, nil); replay.Code != http.StatusNotFound {
		t.Fatalf("consumed verification link GET = %d, want 404", replay.Code)
	}
}
