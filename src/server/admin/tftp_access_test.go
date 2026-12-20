package admin

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
)

func TestTFTPAccessAPIReadsValidatesAndAppliesPolicies(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operatorToken
	var activePolicy tftpservice.SourcePolicy
	h.tftpPolicyChanged = func(policy tftpservice.SourcePolicy) { activePolicy = policy }
	api := jsonAPIForTest(h)
	endpoint := h.config.APIBasePath() + h.config.AdminBasePath() + "/tftp/access"
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, endpoint, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+operatorToken)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}

	read := request(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"mode": "private"`) {
		t.Fatalf("GET TFTP access = %d %s", read.Code, read.Body.String())
	}
	updated := request(http.MethodPatch, `{"cidrs":["192.168.4.0/24","2001:db8:1234:5678::/64"]}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"mode": "custom"`) || !activePolicy.Allows(net.ParseIP("192.168.4.7")) || !activePolicy.Allows(net.ParseIP("2001:db8:1234:5678::1")) || activePolicy.Allows(net.ParseIP("8.8.8.8")) || len(h.config.TFTP.AccessCIDRs) != 2 || h.config.TFTP.AccessCIDRs[0] != "192.168.4.0/24" || h.config.TFTP.AccessCIDRs[1] != "2001:db8:1234:5678::/64" {
		t.Fatalf("PATCH custom TFTP access = %d policy=%+v body=%s", updated.Code, activePolicy, updated.Body.String())
	}
	all := request(http.MethodPatch, `{"mode":"all"}`)
	if all.Code != http.StatusOK || !strings.Contains(all.Body.String(), `"mode": "all"`) || !activePolicy.Allows(net.ParseIP("8.8.8.8")) || !activePolicy.Allows(net.ParseIP("2001:4860:4860::8888")) {
		t.Fatalf("PATCH all TFTP access = %d body=%s", all.Code, all.Body.String())
	}
	invalid := request(http.MethodPatch, `{"cidrs":["all","192.168.4.0/24"]}`)
	if invalid.Code != http.StatusUnprocessableEntity || !activePolicy.Allows(net.ParseIP("8.8.8.8")) {
		t.Fatalf("invalid TFTP access = %d body=%s", invalid.Code, invalid.Body.String())
	}
	for _, body := range []string{`{"mode":null}`, `{"mode":"all","cidrs":null}`, `{"cidrs":[]}`} {
		invalidNull := request(http.MethodPatch, body)
		if invalidNull.Code != http.StatusUnprocessableEntity || !activePolicy.Allows(net.ParseIP("8.8.8.8")) {
			t.Errorf("invalid TFTP access body %s = %d body=%s", body, invalidNull.Code, invalidNull.Body.String())
		}
	}
	unknown := request(http.MethodPatch, `{"mode":"private","unexpected":true}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown TFTP access field = %d body=%s", unknown.Code, unknown.Body.String())
	}
}

func TestTFTPAccessAdminPageSavesWithoutJavaScript(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	var livePolicy tftpservice.SourcePolicy
	h.tftpPolicyChanged = func(policy tftpservice.SourcePolicy) { livePolicy = policy }
	web := h.Web()
	base := h.config.AdminBasePath() + "/tftp/access"
	get := httptest.NewRequest(http.MethodGet, base, nil)
	get.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	web.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="mode" value="private"`) || !strings.Contains(page.Body.String(), `name="cidrs"`) || !strings.Contains(page.Body.String(), "HTTP(S)") {
		t.Fatalf("GET TFTP access page = %d body=%s", page.Code, page.Body.String())
	}
	marker := `name="csrf_token" value="`
	start := strings.Index(page.Body.String(), marker)
	if start < 0 {
		t.Fatal("TFTP access form has no CSRF token")
	}
	csrfStart := start + len(marker)
	csrfEnd := strings.Index(page.Body.String()[csrfStart:], `"`)
	if csrfEnd < 0 {
		t.Fatal("TFTP access form has a malformed CSRF token")
	}
	csrf := page.Body.String()[csrfStart : csrfStart+csrfEnd]
	form := url.Values{
		"csrf_token": {csrf},
		"mode":       {"custom"},
		"cidrs":      {"192.168.4.0/24\n2001:db8:1234:5678::/64"},
	}
	post := httptest.NewRequest(http.MethodPost, base, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	post.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	response := httptest.NewRecorder()
	web.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != base+"?result=saved" || len(h.config.TFTP.AccessCIDRs) != 2 || !livePolicy.Allows(net.ParseIP("192.168.4.20")) {
		t.Fatalf("POST TFTP access page = %d location=%q config=%v body=%s", response.Code, response.Header().Get("Location"), h.config.TFTP.AccessCIDRs, response.Body.String())
	}
}
