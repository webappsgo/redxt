package handler

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestSIG0IdentityAPILifecycleIsOrganizationScoped(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "sig0api")
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyRR := fmt.Sprintf("client.example.test. 0 IN KEY 0 3 %d %s", mdns.ED25519, base64.StdEncoding.EncodeToString(publicKey))
	create := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/sig0api/keys/sig0", strings.NewReader(
		`{"key_rr":"`+keyRR+`","grants":[{"zone":"example.test.","actions":["update"]}]}`))
	create.Header.Set("Content-Type", "application/json")
	create.AddCookie(cookie)
	createdResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(createdResponse, create)
	if createdResponse.Code != http.StatusOK {
		t.Fatalf("create SIG(0) identity status = %d: %s", createdResponse.Code, createdResponse.Body.String())
	}
	var created struct {
		Data struct {
			ID         int64  `json:"id"`
			SignerName string `json:"signer_name"`
			Enabled    bool   `json:"enabled"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createdResponse.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.ID == 0 || !created.Data.Enabled || created.Data.SignerName != "client.example.test." {
		t.Fatalf("create response omitted SIG(0) identity metadata: %s", createdResponse.Body.String())
	}
	identityURL := fmt.Sprintf("%s/orgs/sig0api/keys/sig0/%d", ts.base, created.Data.ID)
	read := httptest.NewRequest(http.MethodGet, identityURL, nil)
	read.AddCookie(cookie)
	readResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(readResponse, read)
	if readResponse.Code != http.StatusOK || !strings.Contains(readResponse.Body.String(), created.Data.SignerName) {
		t.Fatalf("read SIG(0) identity status = %d: %s", readResponse.Code, readResponse.Body.String())
	}
	otherCookie := ts.account(t, "sig0other")
	foreignRead := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("%s/orgs/sig0other/keys/sig0/%d", ts.base, created.Data.ID), nil)
	foreignRead.AddCookie(otherCookie)
	foreignResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(foreignResponse, foreignRead)
	if foreignResponse.Code != http.StatusNotFound {
		t.Fatalf("cross-organization SIG(0) identity read status = %d, want %d: %s", foreignResponse.Code, http.StatusNotFound, foreignResponse.Body.String())
	}
	list := httptest.NewRequest(http.MethodGet, ts.base+"/orgs/sig0api/keys/sig0?page=1&limit=1", nil)
	list.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(listResponse, list)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), created.Data.SignerName) ||
		!strings.Contains(listResponse.Body.String(), `"page": 1`) || !strings.Contains(listResponse.Body.String(), `"limit": 1`) ||
		!strings.Contains(listResponse.Body.String(), `"total": 1`) || !strings.Contains(listResponse.Body.String(), `"pages": 1`) {
		t.Fatalf("list SIG(0) identities status = %d: %s", listResponse.Code, listResponse.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, identityURL, strings.NewReader(`{"enabled":false,"expires_at":null}`))
	patch.Header.Set("Content-Type", "application/json")
	patch.AddCookie(cookie)
	patchResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(patchResponse, patch)
	if patchResponse.Code != http.StatusOK || strings.Contains(patchResponse.Body.String(), `"enabled":true`) {
		t.Fatalf("disable SIG(0) identity status = %d: %s", patchResponse.Code, patchResponse.Body.String())
	}
	remove := httptest.NewRequest(http.MethodDelete, identityURL, nil)
	remove.AddCookie(cookie)
	removeResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(removeResponse, remove)
	if removeResponse.Code != http.StatusOK || !strings.Contains(removeResponse.Body.String(), `"revoked": true`) {
		t.Fatalf("revoke SIG(0) identity status = %d: %s", removeResponse.Code, removeResponse.Body.String())
	}
}

func TestSIG0APIRejectsNonUpdateGrant(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "sig0grant")
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyRR := fmt.Sprintf("client.example.test. 0 IN KEY 0 3 %d %s", mdns.ED25519, base64.StdEncoding.EncodeToString(publicKey))
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/sig0grant/keys/sig0", strings.NewReader(
		`{"key_rr":"`+keyRR+`","grants":[{"zone":"example.test.","actions":["transfer"]}]}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("non-update SIG(0) grant status = %d, want %d: %s", response.Code, http.StatusUnprocessableEntity, response.Body.String())
	}
}
