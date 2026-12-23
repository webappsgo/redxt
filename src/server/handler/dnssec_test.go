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
	var keyResult struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(keyResponse.Body.Bytes(), &keyResult); err != nil {
		t.Fatal(err)
	}
	rotateRequest := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/orgs/dnssecowner/zones/%d/dnssec/keys/%d/rotate", ts.base, zoneResult.Data.Zone.ID, keyResult.Data.ID), nil)
	rotateRequest.AddCookie(cookie)
	rotated := httptest.NewRecorder()
	ts.mux.ServeHTTP(rotated, rotateRequest)
	if rotated.Code != http.StatusOK {
		t.Fatalf("rotate key status = %d: %s", rotated.Code, rotated.Body.String())
	}
	var rotationResult struct {
		Data struct {
			PreviousKeyID int64  `json:"previous_key_id"`
			Status        string `json:"status"`
			DSRecord      string `json:"ds_record"`
			Key           struct {
				ID    int64  `json:"id"`
				State string `json:"state"`
			} `json:"key"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &rotationResult); err != nil {
		t.Fatal(err)
	}
	if rotationResult.Data.PreviousKeyID != keyResult.Data.ID || rotationResult.Data.Key.ID == keyResult.Data.ID ||
		rotationResult.Data.Status != "pending" || rotationResult.Data.Key.State != "published" || rotationResult.Data.DSRecord == "" {
		t.Fatalf("rotation response = %+v", rotationResult.Data)
	}
	if strings.Contains(rotated.Body.String(), "private_key") || strings.Contains(rotated.Body.String(), "v1:") {
		t.Fatalf("rotation response exposed private material: %s", rotated.Body.String())
	}

	zskRequest := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/orgs/dnssecowner/zones/%d/dnssec/keys", ts.base, zoneResult.Data.Zone.ID),
		strings.NewReader(`{"role":"zsk","algorithm":15}`))
	zskRequest.Header.Set("Content-Type", "application/json")
	zskRequest.AddCookie(cookie)
	zskResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(zskResponse, zskRequest)
	if zskResponse.Code != http.StatusOK {
		t.Fatalf("generate ZSK status = %d: %s", zskResponse.Code, zskResponse.Body.String())
	}
	var zskResult struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(zskResponse.Body.Bytes(), &zskResult); err != nil {
		t.Fatal(err)
	}
	keyList := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("%s/orgs/dnssecowner/zones/%d/dnssec/keys?page=1&limit=1", ts.base, zoneResult.Data.Zone.ID), nil)
	keyList.AddCookie(cookie)
	keyListResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(keyListResponse, keyList)
	var keyListResult struct {
		Data []struct {
			ID int64 `json:"id"`
		} `json:"data"`
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(keyListResponse.Body.Bytes(), &keyListResult); err != nil {
		t.Fatalf("decode DNSSEC key list: %v", err)
	}
	if keyListResponse.Code != http.StatusOK || len(keyListResult.Data) != 1 ||
		keyListResult.Pagination.Page != 1 || keyListResult.Pagination.Limit != 1 ||
		keyListResult.Pagination.Total != 4 || keyListResult.Pagination.Pages != 4 {
		t.Fatalf("DNSSEC key list status/body = %d/%s", keyListResponse.Code, keyListResponse.Body.String())
	}

	missingID := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/orgs/dnssecowner/zones/%d/dnssec/rollovers", ts.base, zoneResult.Data.Zone.ID), strings.NewReader(`{}`))
	missingID.Header.Set("Content-Type", "application/json")
	missingID.AddCookie(cookie)
	missingIDResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(missingIDResponse, missingID)
	if missingIDResponse.Code != http.StatusBadRequest {
		t.Fatalf("rollover without key_id status = %d, want %d: %s", missingIDResponse.Code, http.StatusBadRequest, missingIDResponse.Body.String())
	}

	rolloverRequest := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/orgs/dnssecowner/zones/%d/dnssec/rollovers", ts.base, zoneResult.Data.Zone.ID),
		strings.NewReader(fmt.Sprintf(`{"key_id":%d}`, zskResult.Data.ID)))
	rolloverRequest.Header.Set("Content-Type", "application/json")
	rolloverRequest.AddCookie(cookie)
	rolloverResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(rolloverResponse, rolloverRequest)
	if rolloverResponse.Code != http.StatusOK {
		t.Fatalf("schedule rollover status = %d: %s", rolloverResponse.Code, rolloverResponse.Body.String())
	}
	var rolloverResult struct {
		Data struct {
			PreviousKeyID int64  `json:"previous_key_id"`
			Status        string `json:"status"`
			DSRecord      string `json:"ds_record"`
			Key           struct {
				ID    int64  `json:"id"`
				State string `json:"state"`
			} `json:"key"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rolloverResponse.Body.Bytes(), &rolloverResult); err != nil {
		t.Fatal(err)
	}
	if rolloverResult.Data.PreviousKeyID != zskResult.Data.ID || rolloverResult.Data.Key.ID == zskResult.Data.ID ||
		rolloverResult.Data.Status != "pending" || rolloverResult.Data.Key.State != "published" || rolloverResult.Data.DSRecord != "" {
		t.Fatalf("rollover response = %+v, want pending prepublished ZSK rollover without a DS record", rolloverResult.Data)
	}
	if strings.Contains(rolloverResponse.Body.String(), "private_key") || strings.Contains(rolloverResponse.Body.String(), "v1:") {
		t.Fatalf("rollover response exposed private material: %s", rolloverResponse.Body.String())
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
			Keys []struct {
				Role   string `json:"role"`
				KeyTag uint16 `json:"key_tag"`
			} `json:"keys"`
			DSRecords []string `json:"ds_records"`
		} `json:"data"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &statusResult); err != nil {
		t.Fatal(err)
	}
	expectedDSTags := make(map[string]int)
	expectedDSCount := 0
	for _, key := range statusResult.Data.Keys {
		if strings.EqualFold(key.Role, "ksk") || strings.EqualFold(key.Role, "csk") {
			expectedDSTags[fmt.Sprint(key.KeyTag)]++
			expectedDSCount++
		}
	}
	if len(statusResult.Data.DSRecords) != expectedDSCount {
		t.Fatalf("DNSSEC status returned %d DS records for %d KSK/CSK keys: %v", len(statusResult.Data.DSRecords), expectedDSCount, statusResult.Data.DSRecords)
	}
	for _, record := range statusResult.Data.DSRecords {
		fields := strings.Fields(record)
		if len(fields) < 7 || fields[2] != "IN" || fields[3] != "DS" || fields[6] != "2" || expectedDSTags[fields[4]] == 0 {
			t.Fatalf("DNSSEC status DS record = %q, want SHA-256 DS for a KSK/CSK", record)
		}
		expectedDSTags[fields[4]]--
	}
	for keyTag, count := range expectedDSTags {
		if count != 0 {
			t.Fatalf("DNSSEC status omitted DS for KSK/CSK key tag %s", keyTag)
		}
	}
	if strings.Contains(status.Body.String(), "private_key") || strings.Contains(status.Body.String(), "v1:") {
		t.Fatalf("DNSSEC status exposed private material: %s", status.Body.String())
	}
}
