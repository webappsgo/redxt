package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
)

func TestAdminNotificationCenterAndBearerRoutes(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	account, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatalf("CurrentAdmin: %v", err)
	}
	store := serverstore.New(svc.store.db)
	notification, err := store.CreateNotification(context.Background(), serverstore.AccountAdmin, model.Notification{
		OwnerID: account.ID, Level: "error", Title: "Backup failed", Body: "The latest backup could not be written.", Link: h.config.AdminBasePath() + "/backup",
	}, 30)
	if err != nil {
		t.Fatalf("CreateNotification: %v", err)
	}

	webRequest := httptest.NewRequest(http.MethodGet, h.adminNotificationPath(account.Username), nil)
	webRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	webResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(webResponse, webRequest)
	if webResponse.Code != http.StatusOK || !strings.Contains(webResponse.Body.String(), notification.ID) || !strings.Contains(webResponse.Body.String(), "Backup failed") {
		t.Fatalf("admin notification page = %d: %s", webResponse.Code, webResponse.Body.String())
	}
	confirmRequest := httptest.NewRequest(http.MethodGet, h.adminNotificationPath(account.Username)+"/clear", nil)
	confirmRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	confirmResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(confirmResponse, confirmRequest)
	if confirmResponse.Code != http.StatusOK || !strings.Contains(confirmResponse.Body.String(), "Clear all notifications?") || !strings.Contains(confirmResponse.Body.String(), `method="post" action="`+h.adminNotificationPath(account.Username)+`/clear"`) {
		t.Fatalf("admin no-JavaScript clear confirmation = %d: %s", confirmResponse.Code, confirmResponse.Body.String())
	}

	bearer, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, 'notifications-test', ?, ?, ?)`,
		string(security.OwnerAdmin), account.ID, security.HashToken(bearer), security.TokenPrefixDisplay(bearer), string(security.ScopeGlobal)); err != nil {
		t.Fatalf("insert admin token: %v", err)
	}
	api := jsonAPIForTest(h)
	apiBase := h.config.APIBasePath() + h.adminNotificationPath(account.Username)
	call := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		res := httptest.NewRecorder()
		api.ServeHTTP(res, req)
		return res
	}
	listed := call(http.MethodGet, apiBase)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), notification.ID) {
		t.Fatalf("admin notification API = %d: %s", listed.Code, listed.Body.String())
	}
	wrongName := call(http.MethodGet, h.config.APIBasePath()+h.adminNotificationPath("another-admin"))
	if wrongName.Code != http.StatusNotFound {
		t.Fatalf("wrong admin name status = %d, want %d (%s)", wrongName.Code, http.StatusNotFound, wrongName.Body.String())
	}
	marked := call(http.MethodPost, apiBase+"/"+notification.ID+"/read")
	if marked.Code != http.StatusOK {
		t.Fatalf("mark read = %d: %s", marked.Code, marked.Body.String())
	}
	cleared := call(http.MethodDelete, apiBase)
	if cleared.Code != http.StatusOK {
		t.Fatalf("clear notifications = %d: %s", cleared.Code, cleared.Body.String())
	}
	remaining, err := store.ListNotifications(context.Background(), serverstore.AccountAdmin, account.ID, false)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("remaining notifications = %d, %v; want zero", len(remaining), err)
	}
}
