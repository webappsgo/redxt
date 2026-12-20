package handler

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestOrganizationListUsesRequestLanguage(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.config.Server.I18n.Enabled = true
	cookie := ts.account(t, "localizedorglist")
	page := ts.do(t, http.MethodGet, "/orgs?lang=de", nil, cookie)
	if page.Code != http.StatusOK {
		t.Fatalf("GET German organization list status = %d: %s", page.Code, page.Body.String())
	}
	for _, want := range []string{"Organisationen", "Persönlich", "Organisation erstellen"} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("German organization list omits translated label %q", want)
		}
	}
	if strings.Contains(page.Body.String(), "Organizations") || strings.Contains(page.Body.String(), "Create an organization") {
		t.Fatal("German organization list contains English built-in labels")
	}
	detail := ts.do(t, http.MethodGet, "/orgs/localizedorglist?lang=de", nil, cookie)
	if detail.Code != http.StatusOK {
		t.Fatalf("GET German organization detail status = %d: %s", detail.Code, detail.Body.String())
	}
	for _, want := range []string{"Organisationsavatar", "Bild hochladen", "Avatar hochladen", "Gravatar verwenden"} {
		if !strings.Contains(detail.Body.String(), want) {
			t.Errorf("German organization page omits translated avatar text %q", want)
		}
	}
	created := ts.do(t, http.MethodPost, "/orgs", url.Values{
		"slug": {"localizedorglist-team"}, "name": {"Localized Organization"},
	}, cookie)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("create shared organization status = %d: %s", created.Code, created.Body.String())
	}
	invite := ts.do(t, http.MethodPost, "/orgs/localizedorglist-team/invites", url.Values{"role": {"viewer"}}, cookie)
	if invite.Code != http.StatusOK {
		t.Fatalf("create organization invite status = %d: %s", invite.Code, invite.Body.String())
	}
	detail = ts.do(t, http.MethodGet, "/orgs/localizedorglist-team?lang=de", nil, cookie)
	if detail.Code != http.StatusOK || strings.Count(detail.Body.String(), `<time datetime="`) < 2 {
		t.Fatalf("German organization page should localize member and invite dates: status=%d body=%s", detail.Code, detail.Body.String())
	}
	audit := ts.do(t, http.MethodGet, "/orgs/localizedorglist-team/audit?lang=de", nil, cookie)
	if audit.Code != http.StatusOK || !strings.Contains(audit.Body.String(), `<time datetime="`) {
		t.Fatalf("German organization audit page should localize event dates: status=%d body=%s", audit.Code, audit.Body.String())
	}
}

func TestOrganizationSessionsWebPageAndRevocation(t *testing.T) {
	ts := newTestServer(t)
	ownerCookie := ts.account(t, "orgsessionsowner")
	owner, _, err := ts.svc.ResolveSession(context.Background(), ownerCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	access, err := ts.svc.AccessBySlug(context.Background(), "orgsessionsowner", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	peerCookie := ts.account(t, "orgsessionspeer")
	peer, peerSession, err := ts.svc.ResolveSession(context.Background(), peerCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.db.ExecContext(context.Background(), `INSERT INTO organization_members (org_id, user_id, role) VALUES (?, ?, 'viewer')`, access.Org.ID, peer.ID); err != nil {
		t.Fatalf("add organization member: %v", err)
	}

	pagePath := "/orgs/orgsessionsowner/security/sessions"
	page := ts.do(t, http.MethodGet, pagePath, nil, ownerCookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "orgsessionspeer") || strings.Count(page.Body.String(), `<time datetime="`) < 2 {
		t.Fatalf("organization sessions page status = %d: %s", page.Code, page.Body.String())
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if len(csrf) != 2 {
		t.Fatalf("sessions page has no CSRF token: %s", page.Body.String())
	}
	memberPage := ts.do(t, http.MethodGet, pagePath, nil, peerCookie)
	if memberPage.Code != http.StatusNotFound && memberPage.Code != http.StatusForbidden {
		t.Fatalf("viewer sessions page status = %d, want access denied", memberPage.Code)
	}

	revokePath := pagePath + "/" + peerSession.Hash[:16] + "/revoke"
	postCookies := append([]*http.Cookie{ownerCookie}, page.Result().Cookies()...)
	revoked := ts.do(t, http.MethodPost, revokePath, url.Values{"csrf_token": {csrf[1]}}, postCookies...)
	if revoked.Code != http.StatusSeeOther {
		t.Fatalf("revoke form status = %d, want 303: %s", revoked.Code, revoked.Body.String())
	}
	items, total, err := ts.svc.ListOrgSessions(context.Background(), access.Org.ID, owner.ID, 10, 0)
	if err != nil {
		t.Fatalf("list sessions after revoke: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].UserID != owner.ID {
		t.Fatalf("sessions after revocation = %+v (total %d), want only owner session", items, total)
	}
}
