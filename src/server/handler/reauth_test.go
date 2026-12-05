package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestReauthenticateAPIIssuesProofForCurrentSession(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "reauth-api")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/users/reauthenticate",
		strings.NewReader(`{"password":"Correct-Horse9-Battery"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("reauthentication response = %d %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Verified bool   `json:"verified"`
			Expires  string `json:"expires_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || !body.OK || !body.Data.Verified || body.Data.Expires == "" {
		t.Fatalf("reauthentication response body = %+v, error = %v", body, err)
	}
	account, session, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatalf("resolve session: %v", err)
	}
	consumed, err := ts.svc.Store().ConsumeReauthProof(context.Background(), account.ID,
		"session:"+strconv.FormatInt(session.ID, 10), time.Now().UTC())
	if err != nil || !consumed {
		t.Fatalf("proof was not bound to the authenticated session: consumed=%t error=%v", consumed, err)
	}
}

func TestReauthenticateAPIFailsWithStableCode(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "reauth-api-invalid")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/users/reauthenticate",
		strings.NewReader(`{"password":"wrong-password"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), `"error": "REAUTHENTICATION_REQUIRED"`) {
		t.Fatalf("invalid reauthentication response = %d %s", response.Code, response.Body.String())
	}
}
