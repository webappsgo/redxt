package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestSetupAPIAccountAndTokenStepsKeepAdminPending(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	base := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/")
	api := h.API(nil)

	request := func(method, path, body string, credential string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if credential != "" {
			req.Header.Set("Authorization", "Bearer "+credential)
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}

	if got := request(http.MethodGet, base+"/setup", "", ""); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated setup status = %d, want %d", got.Code, http.StatusUnauthorized)
	}
	verified := request(http.MethodPost, base+"/setup/verify", "", setupToken)
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), `"account": "pending"`) {
		t.Fatalf("verify setup response = %d %s", verified.Code, verified.Body.String())
	}

	created := request(http.MethodPost, base+"/setup/account",
		`{"username":"pending-admin","email":"admin@example.test","password":"Correct Horse 123!"}`, setupToken)
	if created.Code != http.StatusCreated {
		t.Fatalf("create setup admin response = %d %s", created.Code, created.Body.String())
	}
	account, err := svc.store.AdminByUsername(context.Background(), "pending-admin")
	if err != nil || !account.Disabled {
		t.Fatalf("setup admin = %+v, error = %v; want persisted disabled account", account, err)
	}
	if _, _, err := svc.Login(context.Background(), account.Username, "Correct Horse 123!", "127.0.0.1", "test"); !errors.Is(err, ErrAccountDisabled) {
		t.Fatalf("pending admin login error = %v, want ErrAccountDisabled", err)
	}

	issued := request(http.MethodPost, base+"/setup/token", "{}", setupToken)
	if issued.Code != http.StatusOK {
		t.Fatalf("issue setup token response = %d %s", issued.Code, issued.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &envelope); err != nil || !envelope.OK {
		t.Fatalf("decode setup token response: %v, body %s", err, issued.Body.String())
	}
	if _, err := security.ParseToken(envelope.Data.Token); err != nil {
		t.Fatalf("setup API token is invalid: %v", err)
	}
	progress, err := svc.SetupProgress(context.Background())
	if err != nil || progress.Account != "done" || progress.Token != "done" || !progress.TokenAcknowledged || progress.Complete {
		t.Fatalf("setup progress = %+v, error = %v", progress, err)
	}
	if !strings.Contains(issued.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("token response Cache-Control = %q, want no-store", issued.Header().Get("Cache-Control"))
	}
}

func TestSetupAPISecurityAndTOTPRequireRecoveryAcknowledgement(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Security.EncryptionKey = key
	cipher, err := security.NewCipher(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSecurityCipher(cipher)
	base := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/")
	api := h.API(nil)
	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+setupToken)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	account := post("/setup/account", `{"username":"pending-admin","email":"admin@example.test","password":"Correct Horse 123!"}`)
	if account.Code != http.StatusCreated {
		t.Fatalf("create setup admin response = %d %s", account.Code, account.Body.String())
	}
	if token := post("/setup/token", "{}"); token.Code != http.StatusOK {
		t.Fatalf("issue setup API token response = %d %s", token.Code, token.Body.String())
	}
	if configResponse := post("/setup/config", `{"application_name":"DNS Service","public_origin":"https://dns.example.com","mode":"production"}`); configResponse.Code != http.StatusOK {
		t.Fatalf("save setup config response = %d %s", configResponse.Code, configResponse.Body.String())
	}
	securityResponse := post("/setup/security", `{"backup_password":"backup-secret","two_factor":true}`)
	if securityResponse.Code != http.StatusOK {
		t.Fatalf("save setup security response = %d %s", securityResponse.Code, securityResponse.Body.String())
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(h.config.Path()), "secrets.yml")); err != nil {
		t.Fatalf("backup password was not persisted to secrets.yml: %v", err)
	}
	progress, err := svc.SetupProgress(context.Background())
	if err != nil || progress.Security != "pending" || !progress.TwoFactorRequired {
		t.Fatalf("security progress before TOTP acknowledgement = %+v, error = %v", progress, err)
	}
	if got := h.setupProgressPageData(progress, setupToken).Step; got != "totp_setup" {
		t.Fatalf("resumed TOTP setup step = %q, want totp_setup", got)
	}
	started := post("/setup/totp/setup", "{}")
	if started.Code != http.StatusOK {
		t.Fatalf("start setup TOTP response = %d %s", started.Code, started.Body.String())
	}
	var setupEnvelope struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(started.Body.Bytes(), &setupEnvelope); err != nil || setupEnvelope.Data.Secret == "" {
		t.Fatalf("decode setup TOTP secret: %v, body %s", err, started.Body.String())
	}
	firstSecret := setupEnvelope.Data.Secret
	code, err := security.TOTPCode(setupEnvelope.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verified := post("/setup/totp/verify", `{"code":"`+code+`"}`)
	if verified.Code != http.StatusOK {
		t.Fatalf("verify setup TOTP response = %d %s", verified.Code, verified.Body.String())
	}
	var recoveryEnvelope struct {
		Data AdminTOTPRecoveryResult `json:"data"`
	}
	if err := json.Unmarshal(verified.Body.Bytes(), &recoveryEnvelope); err != nil || recoveryEnvelope.Data.AcknowledgementID == "" || len(recoveryEnvelope.Data.RecoveryKeys) == 0 {
		t.Fatalf("decode one-time recovery response: %v, body %s", err, verified.Body.String())
	}
	if progress, err := svc.SetupProgress(context.Background()); err != nil || progress.Security != "pending" {
		t.Fatalf("security progress before recovery acknowledgement = %+v, error = %v", progress, err)
	}
	firstAcknowledgementID := recoveryEnvelope.Data.AcknowledgementID
	restarted := post("/setup/totp/setup", "{}")
	if restarted.Code != http.StatusOK {
		t.Fatalf("restart unacknowledged setup TOTP response = %d %s", restarted.Code, restarted.Body.String())
	}
	if err := json.Unmarshal(restarted.Body.Bytes(), &setupEnvelope); err != nil || setupEnvelope.Data.Secret == "" || setupEnvelope.Data.Secret == firstSecret {
		t.Fatalf("decode replacement TOTP secret: %v, body %s", err, restarted.Body.String())
	}
	code, err = security.TOTPCode(setupEnvelope.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verified = post("/setup/totp/verify", `{"code":"`+code+`"}`)
	if verified.Code != http.StatusOK {
		t.Fatalf("verify replacement setup TOTP response = %d %s", verified.Code, verified.Body.String())
	}
	if err := json.Unmarshal(verified.Body.Bytes(), &recoveryEnvelope); err != nil || recoveryEnvelope.Data.AcknowledgementID == "" || len(recoveryEnvelope.Data.RecoveryKeys) == 0 {
		t.Fatalf("decode replacement recovery response: %v, body %s", err, verified.Body.String())
	}
	if err := svc.AcknowledgeSetupAdminRecoveryKeys(context.Background(), setupToken, firstAcknowledgementID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old recovery acknowledgement after restarting TOTP = %v, want ErrNotFound", err)
	}
	ackBody, err := json.Marshal(map[string]string{"acknowledgement_id": recoveryEnvelope.Data.AcknowledgementID})
	if err != nil {
		t.Fatal(err)
	}
	acknowledged := post("/setup/totp/recovery-keys/ack", string(ackBody))
	if acknowledged.Code != http.StatusOK {
		t.Fatalf("acknowledge recovery keys response = %d %s", acknowledged.Code, acknowledged.Body.String())
	}
	if progress, err := svc.SetupProgress(context.Background()); err != nil || progress.Security != "done" {
		t.Fatalf("security progress after recovery acknowledgement = %+v, error = %v", progress, err)
	}
	services := post("/setup/services", `{"https_enabled":false,"enable_multi_user":false}`)
	if services.Code != http.StatusOK {
		t.Fatalf("save setup services response = %d %s", services.Code, services.Body.String())
	}
	completed := post("/setup/complete", "{}")
	if completed.Code != http.StatusOK {
		t.Fatalf("complete setup response = %d %s", completed.Code, completed.Body.String())
	}
	if _, err := svc.VerifySetupToken(context.Background(), setupToken); !errors.Is(err, ErrInvalidSetupToken) {
		t.Fatalf("setup token after completion = %v, want invalid", err)
	}
	adminAccount, err := svc.store.AdminByUsername(context.Background(), "pending-admin")
	if err != nil || adminAccount.Disabled {
		t.Fatalf("activated setup admin = %+v, error = %v", adminAccount, err)
	}
	var activeTokens int
	if err := database.QueryRowContext(context.Background(), svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&activeTokens) }, `SELECT COUNT(*) FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = 'setup' AND revoked_at IS NULL`, adminAccount.ID); err != nil || activeTokens != 1 {
		t.Fatalf("setup API token count = %d, error = %v; want one active token", activeTokens, err)
	}
}

func TestSetupAPIConfigStepValidatesAndPersists(t *testing.T) {
	h, _, setupToken := newTestHandler(t, nil)
	base := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/")
	api := h.API(nil)
	request := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+setupToken)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	if got := request("/setup/config", `{"application_name":"DNS Service","public_origin":"https://dns.example.com","mode":"development"}`); got.Code != http.StatusConflict {
		t.Fatalf("config before account/token response = %d %s; want step-order conflict", got.Code, got.Body.String())
	}
	accountReq := httptest.NewRequest(http.MethodPost, base+"/setup/account", strings.NewReader(
		`{"username":"pending-admin","email":"admin@example.test","password":"Correct Horse 123!"}`))
	accountReq.Header.Set("Content-Type", "application/json")
	accountReq.Header.Set("Authorization", "Bearer "+setupToken)
	accountResponse := httptest.NewRecorder()
	api.ServeHTTP(accountResponse, accountReq)
	if accountResponse.Code != http.StatusCreated {
		t.Fatalf("create setup admin response = %d %s", accountResponse.Code, accountResponse.Body.String())
	}
	tokenReq := httptest.NewRequest(http.MethodPost, base+"/setup/token", strings.NewReader("{}"))
	tokenReq.Header.Set("Content-Type", "application/json")
	tokenReq.Header.Set("Authorization", "Bearer "+setupToken)
	tokenResponse := httptest.NewRecorder()
	api.ServeHTTP(tokenResponse, tokenReq)
	if tokenResponse.Code != http.StatusOK {
		t.Fatalf("issue setup token response = %d %s", tokenResponse.Code, tokenResponse.Body.String())
	}
	if got := request("/setup/config", `{"application_name":"DNS Service","public_origin":"https://dns.example.com","mode":"debug","forwarders":{"primary":{"profile":"cloudflare-standard","transport":"tls"},"secondary":{"profile":"google","transport":"https"}}}`); got.Code != http.StatusOK {
		t.Fatalf("save config response = %d %s", got.Code, got.Body.String())
	}
	if h.config.Server.ApplicationName != "DNS Service" || h.config.Branding.Title != "DNS Service" || h.config.Server.PublicOrigin != "https://dns.example.com" || h.config.Server.Mode != "debug" {
		t.Fatalf("saved configuration = %+v", h.config.Server)
	}
	if h.config.DNS.Forwarders.Primary.Profile != "cloudflare-standard" || h.config.DNS.Forwarders.Primary.Transport != "tls" ||
		h.config.DNS.Forwarders.Secondary.Profile != "google" || h.config.DNS.Forwarders.Secondary.Transport != "https" {
		t.Fatalf("saved DNS forwarder pair = %+v", h.config.DNS.Forwarders)
	}
	contents, err := os.ReadFile(h.config.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"title: DNS Service", "public_origin: https://dns.example.com", "mode: debug"} {
		if !strings.Contains(string(contents), want) {
			t.Errorf("saved config missing %q:\n%s", want, contents)
		}
	}
	progress, err := h.svc.SetupProgress(context.Background())
	if err != nil || progress.Config != "done" {
		t.Fatalf("setup progress = %+v, error = %v", progress, err)
	}
	if got := request("/setup/config", `{"application_name":"DNS Service","public_origin":"invalid","mode":"production"}`); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid public origin response = %d %s; want validation failure", got.Code, got.Body.String())
	}
	if got := request("/setup/config", `{"application_name":"DNS Service","public_origin":"https://dns.example.com","mode":"staging"}`); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid mode response = %d %s; want validation failure", got.Code, got.Body.String())
	}
}

func TestSetupAPITokenReplacementDoesNotRepeatSecret(t *testing.T) {
	h, _, setupToken := newTestHandler(t, nil)
	base := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/")
	api := h.API(nil)
	req := httptest.NewRequest(http.MethodPost, base+"/setup/account", strings.NewReader(
		`{"username":"pending-admin","email":"admin@example.test","password":"Correct Horse 123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+setupToken)
	created := httptest.NewRecorder()
	api.ServeHTTP(created, req)
	if created.Code != http.StatusCreated {
		t.Fatalf("create setup admin response = %d %s", created.Code, created.Body.String())
	}
	issue := func() string {
		req := httptest.NewRequest(http.MethodPost, base+"/setup/token", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+setupToken)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		if response.Code != http.StatusOK {
			t.Fatalf("issue setup token response = %d %s", response.Code, response.Body.String())
		}
		var envelope struct {
			Data struct {
				Token string `json:"token"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("decode setup token response: %v", err)
		}
		return envelope.Data.Token
	}
	first, second := issue(), issue()
	if first == "" || second == "" || first == second {
		t.Fatalf("replacement tokens = %q and %q, want distinct one-time secrets", first, second)
	}
}
