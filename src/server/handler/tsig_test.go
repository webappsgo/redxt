package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTSIGAPICreatesOneTimeSecretAndListsSafeMetadata(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "tsigapi")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/tsigapi/keys/tsig", strings.NewReader(
		`{"name":"acme","grants":[{"zone":"example.test.","actions":["update"],"names":["_acme-challenge.example.test."],"types":["TXT"]}],"acme_only":true}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("create TSIG key status = %d: %s", response.Code, response.Body.String())
	}
	var created struct {
		Data struct {
			Key struct {
				ID int64 `json:"id"`
			} `json:"key"`
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.Key.ID == 0 || created.Data.Secret == "" {
		t.Fatalf("creation response omitted key ID or one-time secret: %s", response.Body.String())
	}
	listRequest := httptest.NewRequest(http.MethodGet, ts.base+"/orgs/tsigapi/keys/tsig?page=1&limit=1", nil)
	listRequest.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), `"page": 1`) ||
		!strings.Contains(listResponse.Body.String(), `"limit": 1`) || !strings.Contains(listResponse.Body.String(), `"total": 1`) ||
		!strings.Contains(listResponse.Body.String(), `"pages": 1`) || strings.Contains(listResponse.Body.String(), created.Data.Secret) {
		t.Fatalf("list TSIG keys status/body = %d/%s", listResponse.Code, listResponse.Body.String())
	}
	readRequest := httptest.NewRequest(http.MethodGet, fmt.Sprintf("%s/orgs/tsigapi/keys/tsig/%d", ts.base, created.Data.Key.ID), nil)
	readRequest.AddCookie(cookie)
	readResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(readResponse, readRequest)
	if readResponse.Code != http.StatusOK {
		t.Fatalf("read TSIG key status = %d: %s", readResponse.Code, readResponse.Body.String())
	}
	if strings.Contains(readResponse.Body.String(), created.Data.Secret) || strings.Contains(readResponse.Body.String(), "secret_encrypted") || strings.Contains(readResponse.Body.String(), "v1:") {
		t.Fatalf("metadata read exposed TSIG secret material: %s", readResponse.Body.String())
	}
}
