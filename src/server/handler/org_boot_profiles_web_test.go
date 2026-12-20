package handler

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/service"
)

func TestOrgBootProfilePageIsScopedToOrganization(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "bootprofilepages")
	var userID int64
	if err := ts.db.QueryRowContext(context.Background(), `SELECT id FROM users WHERE username = ?`, "bootprofilepages").Scan(&userID); err != nil {
		t.Fatalf("read user ID: %v", err)
	}
	org, err := ts.svc.CreateOrg(context.Background(), userID, service.CreateOrgInput{Slug: "boot-profile-pages", Name: "Boot Profile Pages"})
	if err != nil || org.ID < 1 {
		t.Fatalf("CreateOrg: %+v, error = %v", org, err)
	}
	page := ts.do(t, http.MethodGet, "/orgs/boot-profile-pages/boot-profiles", nil, cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "No boot profiles are configured") {
		t.Fatalf("organization boot profile page = %d %s", page.Code, page.Body.String())
	}
	foreign := ts.do(t, http.MethodGet, "/orgs/boot-profile-pages/boot-profiles", nil)
	if foreign.Code != http.StatusSeeOther {
		t.Fatalf("anonymous boot profile page status = %d, want login redirect", foreign.Code)
	}
}
