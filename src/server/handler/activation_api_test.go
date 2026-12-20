package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUserActivationAPIValidatesCompletesAndRejectsReplay(t *testing.T) {
	ts := newTestServer(t)
	issued, err := ts.svc.CreateUserForAdminActivation(context.Background(), "api-activation", "api@example.test", "user")
	if err != nil {
		t.Fatal(err)
	}
	path := ts.base + "/server/auth/activate/" + issued.Token
	valid := ts.do(t, http.MethodGet, path, nil)
	var validResponse struct {
		Data struct {
			Valid bool `json:"valid"`
		} `json:"data"`
	}
	if err := json.Unmarshal(valid.Body.Bytes(), &validResponse); err != nil {
		t.Fatal(err)
	}
	if valid.Code != http.StatusOK || !validResponse.Data.Valid {
		t.Fatalf("activation validation = %d: %s", valid.Code, valid.Body.String())
	}
	completed := ts.doJSON(t, http.MethodPost, path, `{"password":"CorrectHorse42!"}`)
	var completedResponse struct {
		Data struct {
			Activated bool `json:"activated"`
		} `json:"data"`
	}
	if err := json.Unmarshal(completed.Body.Bytes(), &completedResponse); err != nil {
		t.Fatal(err)
	}
	if completed.Code != http.StatusOK || !completedResponse.Data.Activated {
		t.Fatalf("activation completion = %d: %s", completed.Code, completed.Body.String())
	}
	replayed := ts.do(t, http.MethodGet, path, nil)
	var response struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(replayed.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if replayed.Code != http.StatusNotFound || response.Error != "INVALID_ACTIVATION" {
		t.Fatalf("activation replay = %d %q, want generic INVALID_ACTIVATION: %s", replayed.Code, response.Error, replayed.Body.String())
	}
	if session := ts.login(t, "api-activation", "CorrectHorse42!"); session == nil {
		t.Fatal("API-activated user could not sign in")
	}
	for _, token := range []string{"invalid-activation-token", issued.Token} {
		invalid := ts.do(t, http.MethodGet, ts.base+"/server/auth/activate/"+token, nil)
		if err := json.Unmarshal(invalid.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if invalid.Code != http.StatusNotFound || response.Error != "INVALID_ACTIVATION" {
			t.Fatalf("invalid or replayed activation = %d %q: %s", invalid.Code, response.Error, invalid.Body.String())
		}
		invalidPost := ts.doJSON(t, http.MethodPost, ts.base+"/server/auth/activate/"+token, `{"password":"CorrectHorse42!"}`)
		if err := json.Unmarshal(invalidPost.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if invalidPost.Code != http.StatusNotFound || response.Error != "INVALID_ACTIVATION" {
			t.Fatalf("invalid or replayed activation POST = %d %q: %s", invalidPost.Code, response.Error, invalidPost.Body.String())
		}
	}
	expired, err := ts.svc.CreateUserForAdminActivation(context.Background(), "api-expired", "expired@example.test", "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.svc.Store().DB().ExecContext(context.Background(), `UPDATE user_activations SET expires_at = '2000-01-01 00:00:00' WHERE user_id = ?`, expired.User.ID); err != nil {
		t.Fatal(err)
	}
	expiredPath := ts.base + "/server/auth/activate/" + expired.Token
	expiredResponse := ts.do(t, http.MethodGet, expiredPath, nil)
	if err := json.Unmarshal(expiredResponse.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if expiredResponse.Code != http.StatusNotFound || response.Error != "INVALID_ACTIVATION" {
		t.Fatalf("expired activation = %d %q: %s", expiredResponse.Code, response.Error, expiredResponse.Body.String())
	}
	expiredPost := ts.doJSON(t, http.MethodPost, expiredPath, `{"password":"CorrectHorse42!"}`)
	if err := json.Unmarshal(expiredPost.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if expiredPost.Code != http.StatusNotFound || response.Error != "INVALID_ACTIVATION" {
		t.Fatalf("expired activation POST = %d %q: %s", expiredPost.Code, response.Error, expiredPost.Body.String())
	}
}

func (ts *testServer) doJSON(t *testing.T, method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, req)
	return response
}
