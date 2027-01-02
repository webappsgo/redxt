package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestAdminDNSRecursionSettingsRenderPersistAndRejectInvalidCIDRs(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	var appliedPolicy bool
	var appliedDnstap config.DNSDnstap
	h.dnsRecursionPolicyChanged = func(policy config.DNSRecursion) {
		appliedPolicy = policy.AllowAny && len(policy.AllowedCIDRs) == 2 && policy.AllowedCIDRs[0] == "10.44.0.0/16" &&
			len(policy.NegativeTrustAnchors) == 1 && policy.NegativeTrustAnchors[0].Zone == "broken.example."
	}
	h.dnsDnstapSettingsChanged = func(settings config.DNSDnstap) { appliedDnstap = settings }
	path := h.config.AdminBasePath() + "/settings"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	h.Web().ServeHTTP(page, request)
	for _, expected := range []string{
		`name="dns_recursion_allowed_cidrs"`,
		`name="dns_recursion_allow_any"`,
		`name="dnssec_negative_trust_anchors"`,
		`name="dns_dnstap_enabled"`,
		`name="dns_dnstap_socket"`,
		"public clients",
		"Source: built-in default",
	} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), expected) {
			t.Fatalf("settings page missing %q: status %d (%s)", expected, page.Code, page.Body.String())
		}
	}

	post := func(values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		h.Web().ServeHTTP(response, request)
		return response
	}
	valid := url.Values{
		"application_name":            {h.config.Server.ApplicationName},
		"application_tagline":         {h.config.Server.ApplicationTagline},
		"pxe_max_upload_bytes":        {h.config.Server.PXE.MaxUploadBytes.String()},
		"dns_recursion_allowed_cidrs": {"10.44.0.0/16\n2001:db8:44::/48"},
		"dns_recursion_allow_any":     {"on"},
		"dns_dnstap_enabled":          {"on"},
		"dns_dnstap_socket":           {"siem.sock"},
	}
	createdAt := time.Now().UTC().Truncate(time.Second)
	valid.Set("dnssec_negative_trust_anchors", "broken.example.|"+createdAt.Format(time.RFC3339)+"|"+
		createdAt.Add(48*time.Hour).Format(time.RFC3339)+"|confirmed DNSSEC signing misconfiguration")
	if response := post(valid); response.Code != http.StatusSeeOther {
		t.Fatalf("save recursion policy status = %d (%s)", response.Code, response.Body.String())
	}
	if !h.config.DNS.Recursion.AllowAny || len(h.config.DNS.Recursion.AllowedCIDRs) != 2 || h.config.DNS.Recursion.AllowedCIDRs[1] != "2001:db8:44::/48" {
		t.Fatalf("saved recursion policy = %+v", h.config.DNS.Recursion)
	}
	if !appliedPolicy {
		t.Fatal("saved recursion policy was not applied to the live DNS handler")
	}
	if want := (config.DNSDnstap{Enabled: true, Socket: "siem.sock"}); h.config.DNS.Dnstap != want || appliedDnstap != want {
		t.Fatalf("saved dnstap settings = %+v, applied = %+v", h.config.DNS.Dnstap, appliedDnstap)
	}
	if anchors := h.config.DNS.Recursion.NegativeTrustAnchors; len(anchors) != 1 || anchors[0].Zone != "broken.example." {
		t.Fatalf("saved DNSSEC negative trust anchors = %+v", anchors)
	}

	invalid := valid
	invalid.Set("dns_recursion_allow_any", "")
	invalid.Set("dns_recursion_allowed_cidrs", "10.44.1.0/16")
	if response := post(invalid); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid CIDR save status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	if !h.config.DNS.Recursion.AllowAny || h.config.DNS.Recursion.AllowedCIDRs[0] != "10.44.0.0/16" {
		t.Fatalf("invalid save changed active recursion policy: %+v", h.config.DNS.Recursion)
	}
}
