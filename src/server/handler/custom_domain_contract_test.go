package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/ssl"
)

type customDomainTXTResolver map[string][]string

func (r customDomainTXTResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return r[name], nil
}

func TestCustomDomainVerificationAndSSLResponseContracts(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.account(t, "domaincontract")
	domainPath := ts.base + "/users/domains"
	created := doUserDomainJSON(t, ts, owner, http.MethodPost, domainPath, `{"domain":"api.example.test"}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create custom domain = %d: %s", created.Code, created.Body.String())
	}
	var createdEnvelope struct {
		Data struct {
			VerificationToken string `json:"verification_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdEnvelope); err != nil {
		t.Fatal(err)
	}
	if createdEnvelope.Data.VerificationToken == "" {
		t.Fatal("create response omitted the verification token")
	}
	verifyPath := domainPath + "/api.example.test/verify"
	ts.svc.SetResolver(customDomainTXTResolver{})
	failed := doUserDomainJSON(t, ts, owner, http.MethodPost, verifyPath, "{}")
	var failure struct {
		OK      bool              `json:"ok"`
		Error   string            `json:"error"`
		Details map[string]string `json:"details"`
	}
	if err := json.Unmarshal(failed.Body.Bytes(), &failure); err != nil {
		t.Fatal(err)
	}
	if failed.Code != http.StatusUnprocessableEntity || failure.OK || failure.Error != "VALIDATION_FAILED" ||
		failure.Details["code"] != "TXT_RECORD_MISSING" || failure.Details["domain"] != "_verify.api.example.test" {
		t.Fatalf("missing TXT verification response = %d %+v: %s", failed.Code, failure, failed.Body.String())
	}

	ts.svc.SetResolver(customDomainTXTResolver{"_verify.api.example.test": {createdEnvelope.Data.VerificationToken}})
	verified := doUserDomainJSON(t, ts, owner, http.MethodPost, verifyPath, "{}")
	var success struct {
		OK   bool `json:"ok"`
		Data struct {
			Domain             string `json:"domain"`
			VerificationStatus string `json:"verification_status"`
			VerifiedAt         string `json:"verified_at"`
			Status             string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(verified.Body.Bytes(), &success); err != nil {
		t.Fatal(err)
	}
	if verified.Code != http.StatusOK || !success.OK || success.Data.Domain != "api.example.test" ||
		success.Data.VerificationStatus != "verified" || success.Data.VerifiedAt == "" || success.Data.Status != "active" ||
		containsJSONField(verified.Body.Bytes(), "verification_token") {
		t.Fatalf("successful verification response = %d %+v: %s", verified.Code, success, verified.Body.String())
	}

	sslPath := domainPath + "/api.example.test/ssl"
	status := doUserDomainJSON(t, ts, owner, http.MethodGet, sslPath, "")
	var statusEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Domain      string `json:"domain"`
			Enabled     bool   `json:"ssl_enabled"`
			Status      string `json:"ssl_status"`
			Challenge   string `json:"ssl_challenge"`
			Credentials string `json:"credentials"`
			PrivateKey  string `json:"ssl_key_pem"`
			Certificate string `json:"ssl_cert_pem"`
		} `json:"data"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatal(err)
	}
	if status.Code != http.StatusOK || !statusEnvelope.OK || statusEnvelope.Data.Domain != "api.example.test" ||
		statusEnvelope.Data.Status != "none" || statusEnvelope.Data.Challenge != "" || !statusEnvelope.Data.Enabled || statusEnvelope.Data.Credentials != "" ||
		statusEnvelope.Data.PrivateKey != "" || statusEnvelope.Data.Certificate != "" {
		t.Fatalf("initial SSL status response = %d %+v: %s", status.Code, statusEnvelope, status.Body.String())
	}
	for _, secretField := range []string{"credentials", "ssl_credentials", "ssl_key_pem", "ssl_cert_pem"} {
		if containsJSONField(status.Body.Bytes(), secretField) {
			t.Fatalf("SSL status response exposed %q: %s", secretField, status.Body.String())
		}
	}

	ts.handler.config.Server.SSL.LetsEncrypt.Enabled = true
	certManager, err := ssl.New(ts.handler.config.Server.SSL, t.TempDir(), "app.example.com")
	if err != nil {
		t.Fatalf("create local ACME manager: %v", err)
	}
	ts.svc.SetCertManager(certManager)
	configured := doUserDomainJSON(t, ts, owner, http.MethodPost, sslPath, `{"challenge":"tls-alpn-01"}`)
	if configured.Code != http.StatusInternalServerError || !containsJSONStringValue(configured.Body.Bytes(), "SERVER_ERROR") {
		t.Fatalf("invalid public-certificate issuance response = %d: %s", configured.Code, configured.Body.String())
	}
	status = doUserDomainJSON(t, ts, owner, http.MethodGet, sslPath, "")
	if err := json.Unmarshal(status.Body.Bytes(), &statusEnvelope); err != nil {
		t.Fatal(err)
	}
	if status.Code != http.StatusOK || statusEnvelope.Data.Status != "error" || statusEnvelope.Data.Challenge != "tls-alpn-01" ||
		containsJSONField(status.Body.Bytes(), "ssl_credentials") || containsJSONField(status.Body.Bytes(), "ssl_key_pem") ||
		containsJSONField(status.Body.Bytes(), "ssl_cert_pem") {
		t.Fatalf("failed TLS-ALPN status response = %d %+v: %s", status.Code, statusEnvelope.Data, status.Body.String())
	}
}

func containsJSONField(data []byte, field string) bool {
	var value any
	if json.Unmarshal(data, &value) != nil {
		return false
	}
	return jsonValueContains(value, field)
}

func containsJSONStringValue(data []byte, target string) bool {
	var value any
	if json.Unmarshal(data, &value) != nil {
		return false
	}
	return jsonValueContainsString(value, target)
}

func jsonValueContainsString(value any, target string) bool {
	switch value := value.(type) {
	case string:
		return value == target
	case map[string]any:
		for _, nested := range value {
			if jsonValueContainsString(nested, target) {
				return true
			}
		}
	case []any:
		for _, nested := range value {
			if jsonValueContainsString(nested, target) {
				return true
			}
		}
	}
	return false
}

func jsonValueContains(value any, target string) bool {
	switch value := value.(type) {
	case map[string]any:
		for key, nested := range value {
			if key == target || jsonValueContains(nested, target) {
				return true
			}
		}
	case []any:
		for _, nested := range value {
			if jsonValueContains(nested, target) {
				return true
			}
		}
	}
	return false
}
