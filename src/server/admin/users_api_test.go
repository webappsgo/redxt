package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

func TestAdminUserAPIRequiresSafeOriginAndCreatesMaskedActivation(t *testing.T) {
	adminService, _ := newTestService(t)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Token = operatorToken
	cfg.Server.Users.Enabled = true
	cfg.Server.Users.Registration.Mode = "open"
	regularUsers, err := service.New(service.Options{Store: serverstore.New(adminService.store.db), Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Service: adminService, Config: cfg, RegularUsers: regularUsers})
	if err != nil {
		t.Fatal(err)
	}
	h.publicURLs = nil
	callBody := func(host, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, cfg.APIBasePath()+cfg.AdminBasePath()+"/users", strings.NewReader(body))
		r.Host = host
		r.Header.Set("Authorization", "Bearer "+operatorToken)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.API(nil).ServeHTTP(w, r)
		return w
	}
	call := func(host string) *httptest.ResponseRecorder {
		return callBody(host, `{"username":"activation-user","email":"activation@example.test"}`)
	}
	if response := call("attacker.example"); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing origin status = %d, want 503: %s", response.Code, response.Body.String())
	}
	count, err := regularUsers.Store().CountUsers(context.Background())
	if err != nil || count != 0 {
		t.Fatalf("user count after missing-origin failure = %d, %v; want 0", count, err)
	}
	cfg.Server.PublicOrigin = "https://app.example.test"
	response := call("attacker.example")
	if response.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data createUserActivationResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	result := envelope.Data
	if result.Status != "pending_activation" || result.Delivery != "unavailable" || result.ActivationURL == nil {
		t.Fatalf("create result = %+v", result)
	}
	if !strings.HasPrefix(*result.ActivationURL, "https://app.example.test/") || strings.Contains(*result.ActivationURL, "attacker.example") {
		t.Fatalf("activation URL = %q, must use only the configured public origin", *result.ActivationURL)
	}
	if result.Email != "a********@example.test" {
		t.Fatalf("masked email = %q", result.Email)
	}
	listRequest := httptest.NewRequest(http.MethodGet, cfg.APIBasePath()+cfg.AdminBasePath()+"/users?page=1&limit=10", nil)
	listRequest.Header.Set("Authorization", "Bearer "+operatorToken)
	listResponse := httptest.NewRecorder()
	h.API(nil).ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), "a********@example.test") || strings.Contains(listResponse.Body.String(), "activation@example.test") || !strings.Contains(listResponse.Body.String(), `"pagination": {`) || !strings.Contains(listResponse.Body.String(), `"page": 1`) || !strings.Contains(listResponse.Body.String(), `"limit": 10`) || !strings.Contains(listResponse.Body.String(), `"total": 1`) || !strings.Contains(listResponse.Body.String(), `"pages": 1`) {
		t.Fatalf("user list response = %d: %s", listResponse.Code, listResponse.Body.String())
	}
	for _, invalidQuery := range []string{"?page=0", "?limit=251", "?page=1&page=2", "?page=999999999999999999999999999999999"} {
		invalidRequest := httptest.NewRequest(http.MethodGet, cfg.APIBasePath()+cfg.AdminBasePath()+"/users"+invalidQuery, nil)
		invalidRequest.Header.Set("Authorization", "Bearer "+operatorToken)
		invalidResponse := httptest.NewRecorder()
		h.API(nil).ServeHTTP(invalidResponse, invalidRequest)
		if invalidResponse.Code != http.StatusBadRequest {
			t.Errorf("invalid user page query %q status = %d: %s", invalidQuery, invalidResponse.Code, invalidResponse.Body.String())
		}
	}
	errorCode := func(response *httptest.ResponseRecorder) string {
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode API error response: %v", err)
		}
		return body.Error
	}
	if duplicate := call("attacker.example"); duplicate.Code != http.StatusConflict || errorCode(duplicate) != "CONFLICT" {
		t.Fatalf("duplicate account response = %d: %s", duplicate.Code, duplicate.Body.String())
	}
	if malformed := callBody("attacker.example", `{"username":"bad","email":"bad@example.test","unexpected":true}`); malformed.Code != http.StatusBadRequest || errorCode(malformed) != "BAD_REQUEST" {
		t.Fatalf("malformed create response = %d: %s", malformed.Code, malformed.Body.String())
	}
	if invalidRole := callBody("attacker.example", `{"username":"bad-role","email":"bad-role@example.test","role":"owner"}`); invalidRole.Code != http.StatusUnprocessableEntity || errorCode(invalidRole) != "VALIDATION_FAILED" {
		t.Fatalf("invalid role response = %d: %s", invalidRole.Code, invalidRole.Body.String())
	}
	cfg.Server.Users.Registration.Mode = "disabled"
	if disabled := callBody("attacker.example", `{"username":"disabled","email":"disabled@example.test"}`); disabled.Code != http.StatusForbidden || errorCode(disabled) != "FORBIDDEN" {
		t.Fatalf("disabled creation response = %d: %s", disabled.Code, disabled.Body.String())
	}
}

func TestAdminCustomDomainAPIRoutesAndTypedDeletion(t *testing.T) {
	adminService, _ := newTestService(t)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Token = operatorToken
	cfg.Server.Users.Enabled = true
	cfg.Server.Orgs.Enabled = true
	regularUsers, err := service.New(service.Options{Store: serverstore.New(adminService.store.db), Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	user, err := regularUsers.Store().CreateUser(ctx, model.User{
		Username: "domain-owner", Email: "domain-owner@example.test", Role: "user",
		Visibility: model.VisibilityPublic, Status: model.StatusActive,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	org, err := regularUsers.Store().CreateOrg(ctx, model.Org{
		Slug: "domain-owner-org", Name: "Domain Owner", OwnerID: user.ID,
		Visibility: model.VisibilityPublic, Status: model.StatusActive,
	})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	domain, err := regularUsers.Store().CreateDomain(ctx, model.Domain{
		OwnerType: "user", OwnerID: user.ID, OrgID: org.ID,
		Name: "admin-domain.example.test", Purpose: model.PurposeUI,
		VerificationToken: "never-return-this-token",
	})
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if err = regularUsers.Store().RecordDomainAudit(ctx, model.AuditEntry{
		SubjectID: domain.ID, Event: "domain.added", ActorType: "system",
	}); err != nil {
		t.Fatalf("RecordDomainAudit: %v", err)
	}
	h, err := New(Options{Service: adminService, Config: cfg, RegularUsers: regularUsers})
	if err != nil {
		t.Fatal(err)
	}
	base := cfg.APIBasePath() + cfg.AdminBasePath()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+operatorToken)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		h.API(nil).ServeHTTP(response, req)
		return response
	}
	list := call(http.MethodGet, base+"/domains?page=1&limit=1", "")
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), "never-return-this-token") || !strings.Contains(list.Body.String(), domain.Name) || !strings.Contains(list.Body.String(), `"pagination": {`) || !strings.Contains(list.Body.String(), `"page": 1`) || !strings.Contains(list.Body.String(), `"limit": 1`) || !strings.Contains(list.Body.String(), `"total": 1`) || !strings.Contains(list.Body.String(), `"pages": 1`) {
		t.Fatalf("domain list response = %d: %s", list.Code, list.Body.String())
	}
	invalidList := call(http.MethodGet, base+"/domains?limit=251", "")
	if invalidList.Code != http.StatusBadRequest {
		t.Fatalf("oversized domain page = %d: %s", invalidList.Code, invalidList.Body.String())
	}
	detail := call(http.MethodGet, base+"/domains/"+domain.Name, "")
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), `"id"`) || !strings.Contains(detail.Body.String(), `"domain_id"`) || strings.Contains(detail.Body.String(), "verification_token") || strings.Contains(detail.Body.String(), "SubjectID") {
		t.Fatalf("domain detail response = %d: %s", detail.Code, detail.Body.String())
	}
	if response := call(http.MethodDelete, base+"/domains/"+domain.Name, `{}`); response.Code != http.StatusBadRequest {
		t.Fatalf("delete without typed confirmation = %d: %s", response.Code, response.Body.String())
	}
	deleted := call(http.MethodDelete, base+"/domains/"+domain.Name, `{"confirm":"`+domain.Name+`"}`)
	if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"removed": true`) {
		t.Fatalf("confirmed delete = %d: %s", deleted.Code, deleted.Body.String())
	}
	var domainID any
	var snapshot string
	if err = adminService.store.db.QueryRowContext(ctx,
		`SELECT domain_id, domain_name FROM custom_domain_audit_history WHERE action = ? ORDER BY id DESC LIMIT 1`,
		"domain.deleted").Scan(&domainID, &snapshot); err != nil {
		t.Fatalf("read retained audit snapshot: %v", err)
	}
	if domainID != nil || snapshot != domain.Name {
		t.Fatalf("deleted-domain audit = (%v, %q), want NULL and %q", domainID, snapshot, domain.Name)
	}
}
