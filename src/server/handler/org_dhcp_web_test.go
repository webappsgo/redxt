package handler

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestOrganizationDHCPScopePagesListCreateAndUpdateWithoutJavaScript(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "dhcpwebowner")
	owner, _, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	access, err := ts.svc.AccessBySlug(context.Background(), "dhcpwebowner", owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	addPage := ts.do(t, http.MethodGet, "/orgs/dhcpwebowner/dhcp/scopes/add", nil, cookie)
	if addPage.Code != http.StatusOK || !strings.Contains(addPage.Body.String(), `name="family"`) {
		t.Fatalf("scope add page status/body = %d/%s", addPage.Code, addPage.Body.String())
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(addPage.Body.String())
	if len(csrf) != 2 {
		t.Fatalf("scope form has no CSRF token: %s", addPage.Body.String())
	}
	formCookies := append([]*http.Cookie{cookie}, addPage.Result().Cookies()...)
	created := ts.do(t, http.MethodPost, "/orgs/dhcpwebowner/dhcp/scopes/add", url.Values{
		"csrf_token": {csrf[1]}, "family": {"ipv4"}, "subnet": {"192.0.2.0/24"},
		"pool_start": {"192.0.2.10"}, "pool_end": {"192.0.2.20"},
		"server_assignments": {`[{"node_id":"node-a","site_id":"site-a","interface_name":"eth0","server_address":"192.0.2.2"}]`},
		"relay":              {"{}"}, "client_options": {"{}"}, "dns_update_policy": {"{}"},
	}, formCookies...)
	if created.Code != http.StatusSeeOther || !strings.HasPrefix(created.Header().Get("Location"), "/orgs/dhcpwebowner/dhcp/scopes/") {
		t.Fatalf("create scope status/location = %d/%q: %s", created.Code, created.Header().Get("Location"), created.Body.String())
	}

	list := ts.do(t, http.MethodGet, "/orgs/dhcpwebowner/dhcp", nil, cookie)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "192.0.2.0/24") || !strings.Contains(list.Body.String(), "View leases") {
		t.Fatalf("scope list status/body = %d/%s", list.Code, list.Body.String())
	}

	scopes, total, err := ts.svc.ListOrgDHCPScope(context.Background(), access.Org.ID, owner.ID, 10, 0)
	if err != nil || len(scopes) != 1 || total != 1 {
		t.Fatalf("created scopes = %d (total %d), error %v", len(scopes), total, err)
	}
	detailPath := created.Header().Get("Location")
	detail := ts.do(t, http.MethodGet, detailPath, nil, cookie)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Update scope") || !strings.Contains(detail.Body.String(), `name="csrf_token"`) || !strings.Contains(detail.Body.String(), "node-a") {
		t.Fatalf("scope detail status/body = %d/%s", detail.Code, detail.Body.String())
	}
	detailCSRF := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(detail.Body.String())
	if len(detailCSRF) != 2 {
		t.Fatalf("scope update form has no CSRF token: %s", detail.Body.String())
	}
	detailCookies := append([]*http.Cookie{cookie}, detail.Result().Cookies()...)
	updated := ts.do(t, http.MethodPost, detailPath, url.Values{
		"csrf_token": {detailCSRF[1]}, "family": {"ipv4"}, "subnet": {"192.0.2.0/24"},
		"pool_start": {"192.0.2.11"}, "pool_end": {"192.0.2.20"},
		"server_assignments": {`[{"node_id":"node-a","site_id":"site-a","interface_name":"eth1","server_address":"192.0.2.3"}]`},
		"relay":              {"{}"}, "client_options": {"{}"}, "dns_update_policy": {"{}"},
	}, detailCookies...)
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("update scope status = %d: %s", updated.Code, updated.Body.String())
	}
	if _, err := ts.svc.AllocateOrgDHCPLeaseWithHostname(context.Background(), access.Org.ID, scopes[0].ID, "lease-client", 3600, "active", "lease.example.test"); err != nil {
		t.Fatalf("create test DHCP lease: %v", err)
	}
	leases := ts.do(t, http.MethodGet, "/orgs/dhcpwebowner/dhcp/leases?scope_id="+strings.TrimPrefix(detailPath, "/orgs/dhcpwebowner/dhcp/scopes/"), nil, cookie)
	if leases.Code != http.StatusOK || !strings.Contains(leases.Body.String(), "DHCP leases") || !strings.Contains(leases.Body.String(), `<time datetime="`) {
		t.Fatalf("lease page status/body = %d/%s", leases.Code, leases.Body.String())
	}
}
