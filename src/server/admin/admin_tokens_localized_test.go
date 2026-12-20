package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
)

func TestAdminTokensPageUsesLocaleAndUTCDateTimes(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	admin, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatalf("AdminBySession: %v", err)
	}
	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := serverstore.New(svc.store.db).CreateToken(context.Background(), model.Token{
		OwnerType: string(security.OwnerAdmin), OwnerID: admin.ID, Name: "locale-test",
		Hash: security.HashToken(secret), Prefix: security.TokenPrefixDisplay(secret), Last4: security.TokenLast4(secret),
		Scope: string(security.ScopeGlobal),
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	createdAt := "2026-01-05T19:04:07Z"
	expiresAt := "2026-01-12T19:04:07Z"
	if _, err := svc.store.db.Exec(`UPDATE tokens SET created_at = ?, expires_at = ? WHERE id = ?`, createdAt, expiresAt, stored.ID); err != nil {
		t.Fatalf("set token timestamps: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/tokens", nil)
	req.Header.Set("Accept-Language", "de")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	for _, want := range []string{`datetime="2026-01-05T19:04:07Z"`, "05.01.2026 14:04:07 EST", `datetime="2026-01-12T19:04:07Z"`, "12.01.2026 14:04:07 EST"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), want) {
			t.Fatalf("admin token page missing %q: status=%d body=%s", want, response.Code, response.Body.String())
		}
	}
}
