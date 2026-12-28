package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGSSTSIGAPILifecycleIsOrganizationScoped(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "gsstsigapi")
	create := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/gsstsigapi/keys/gss-tsig", strings.NewReader(
		`{"principal":"host/dns01.example.test@EXAMPLE.TEST","realm":"EXAMPLE.TEST","grants":[{"zone":"example.test.","actions":["update"]}]}`))
	create.Header.Set("Content-Type", "application/json")
	create.AddCookie(cookie)
	createdResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(createdResponse, create)
	if createdResponse.Code != http.StatusOK {
		t.Fatalf("create GSS-TSIG identity status = %d: %s", createdResponse.Code, createdResponse.Body.String())
	}
	var created struct {
		Data struct {
			ID        int64  `json:"id"`
			Principal string `json:"principal"`
			Enabled   bool   `json:"enabled"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createdResponse.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.ID == 0 || !created.Data.Enabled || created.Data.Principal != "host/dns01.example.test@EXAMPLE.TEST" {
		t.Fatalf("create response omitted identity metadata: %s", createdResponse.Body.String())
	}
	identityURL := fmt.Sprintf("%s/orgs/gsstsigapi/keys/gss-tsig/%d", ts.base, created.Data.ID)
	read := httptest.NewRequest(http.MethodGet, identityURL, nil)
	read.AddCookie(cookie)
	readResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(readResponse, read)
	if readResponse.Code != http.StatusOK || !strings.Contains(readResponse.Body.String(), created.Data.Principal) {
		t.Fatalf("read GSS-TSIG identity status = %d: %s", readResponse.Code, readResponse.Body.String())
	}
	otherCookie := ts.account(t, "gsstsigother")
	foreignRead := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("%s/orgs/gsstsigother/keys/gss-tsig/%d", ts.base, created.Data.ID), nil)
	foreignRead.AddCookie(otherCookie)
	foreignResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(foreignResponse, foreignRead)
	if foreignResponse.Code != http.StatusNotFound {
		t.Fatalf("cross-organization identity read status = %d, want %d: %s", foreignResponse.Code, http.StatusNotFound, foreignResponse.Body.String())
	}

	list := httptest.NewRequest(http.MethodGet, ts.base+"/orgs/gsstsigapi/keys/gss-tsig?page=1&limit=1", nil)
	list.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(listResponse, list)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), created.Data.Principal) ||
		!strings.Contains(listResponse.Body.String(), `"page": 1`) || !strings.Contains(listResponse.Body.String(), `"limit": 1`) ||
		!strings.Contains(listResponse.Body.String(), `"total": 1`) || !strings.Contains(listResponse.Body.String(), `"pages": 1`) {
		t.Fatalf("list GSS-TSIG identities status = %d: %s", listResponse.Code, listResponse.Body.String())
	}

	patch := httptest.NewRequest(http.MethodPatch, identityURL, strings.NewReader(`{"enabled":false}`))
	patch.Header.Set("Content-Type", "application/json")
	patch.AddCookie(cookie)
	patchResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(patchResponse, patch)
	if patchResponse.Code != http.StatusOK || strings.Contains(patchResponse.Body.String(), `"enabled":true`) {
		t.Fatalf("disable GSS-TSIG identity status = %d: %s", patchResponse.Code, patchResponse.Body.String())
	}

	remove := httptest.NewRequest(http.MethodDelete, identityURL, nil)
	remove.AddCookie(cookie)
	removeResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(removeResponse, remove)
	if removeResponse.Code != http.StatusOK || !strings.Contains(removeResponse.Body.String(), `"revoked": true`) {
		t.Fatalf("revoke GSS-TSIG identity status = %d: %s", removeResponse.Code, removeResponse.Body.String())
	}
}

func TestGSSTSIGAPIRejectsNonUpdateGrant(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "gsstsiggrant")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/gsstsiggrant/keys/gss-tsig", strings.NewReader(
		`{"principal":"host/dns01.example.test@EXAMPLE.TEST","grants":[{"zone":"example.test.","actions":["transfer"]}]}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("non-update GSS-TSIG grant status = %d, want %d: %s", response.Code, http.StatusUnprocessableEntity, response.Body.String())
	}
}
