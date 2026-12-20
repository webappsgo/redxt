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
