package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fixedTXTResolver map[string][]string

func (f fixedTXTResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return f[name], nil
}

func TestDNSSECAPIKeyLifecycleAndDSMetadata(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "dnssecowner")
	create := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/dnssecowner/zones", strings.NewReader(`{"name":"signed.example.test"}`))
	create.Header.Set("Content-Type", "application/json")
	create.AddCookie(cookie)
	created := httptest.NewRecorder()
	ts.mux.ServeHTTP(created, create)
	if created.Code != http.StatusOK {
		t.Fatalf("create zone status = %d: %s", created.Code, created.Body.String())
	}
	var zoneResult struct {
		Data struct {
			Zone struct {
				ID int64 `json:"id"`
			} `json:"zone"`
			Verification struct {
				Value string `json:"value"`
			} `json:"verification"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &zoneResult); err != nil {
		t.Fatal(err)
	}
	ts.svc.SetResolver(fixedTXTResolver{"_verify.signed.example.test.": {zoneResult.Data.Verification.Value}})
	verify := httptest.NewRequest(http.MethodPost, fmt.Sprintf("%s/orgs/dnssecowner/zones/%d/verification", ts.base, zoneResult.Data.Zone.ID), nil)
	verify.AddCookie(cookie)
	verified := httptest.NewRecorder()
	ts.mux.ServeHTTP(verified, verify)
	if verified.Code != http.StatusOK {
		t.Fatalf("verify zone status = %d: %s", verified.Code, verified.Body.String())
	}

	keyRequest := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/orgs/dnssecowner/zones/%d/dnssec/keys", ts.base, zoneResult.Data.Zone.ID),
		strings.NewReader(`{"role":"ksk","algorithm":15}`))
	keyRequest.Header.Set("Content-Type", "application/json")
	keyRequest.AddCookie(cookie)
	keyResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(keyResponse, keyRequest)
	if keyResponse.Code != http.StatusOK {
		t.Fatalf("generate key status = %d: %s", keyResponse.Code, keyResponse.Body.String())
	}
	if strings.Contains(keyResponse.Body.String(), "private_key") || strings.Contains(keyResponse.Body.String(), "v1:") {
		t.Fatalf("key response exposed encrypted private material: %s", keyResponse.Body.String())
	}

	statusRequest := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("%s/orgs/dnssecowner/zones/%d/dnssec", ts.base, zoneResult.Data.Zone.ID), nil)
	statusRequest.AddCookie(cookie)
	status := httptest.NewRecorder()
	ts.mux.ServeHTTP(status, statusRequest)
	if status.Code != http.StatusOK {
		t.Fatalf("DNSSEC status = %d: %s", status.Code, status.Body.String())
	}
	var statusResult struct {
		Data struct {
			Keys      []json.RawMessage `json:"keys"`
			DSRecords []string          `json:"ds_records"`
		} `json:"data"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &statusResult); err != nil {
		t.Fatal(err)
	}
	dsFields := []string(nil)
	if len(statusResult.Data.DSRecords) == 1 {
		dsFields = strings.Fields(statusResult.Data.DSRecords[0])
	}
	if len(statusResult.Data.Keys) != 1 || len(dsFields) < 5 || dsFields[2] != "IN" || dsFields[3] != "DS" {
		t.Fatalf("DNSSEC status data = %+v, want one public key and its DS record", statusResult.Data)
	}
	if strings.Contains(status.Body.String(), "private_key") || strings.Contains(status.Body.String(), "v1:") {
		t.Fatalf("DNSSEC status exposed private material: %s", status.Body.String())
	}
}
