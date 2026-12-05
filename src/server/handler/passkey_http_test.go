package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestPasskeySecurityPageAndRegistrationStart(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "passkey-http")

	page := ts.do(t, http.MethodGet, "/users/security", nil, session)
	if page.Code != http.StatusOK {
		t.Fatalf("security page status = %d: %s", page.Code, page.Body.String())
	}
	for _, want := range []string{
		`id="passkey-registration"`,
		`action="/users/security/passkeys/registration/start"`,
		`data-complete="/users/security/passkeys/registration/complete"`,
		`/users/passkeys.js`,
	} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("security page is missing passkey flow markup %q", want)
		}
	}

	started := ts.do(t, http.MethodPost, ts.base+"/users/security/passkeys/registration/start", url.Values{
		"password": {"Correct-Horse9-Battery"},
	}, session)
	if started.Code != http.StatusOK {
		t.Fatalf("registration start status = %d: %s", started.Code, started.Body.String())
	}
	if started.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("registration start cache policy = %q, want no-store", started.Header().Get("Cache-Control"))
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			ChallengeID string `json:"challenge_id"`
			Options     struct {
				PublicKey struct {
					RP struct {
						ID string `json:"id"`
					} `json:"rp"`
				} `json:"publicKey"`
			} `json:"options"`
		} `json:"data"`
	}
	if err := json.Unmarshal(started.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode registration start: %v", err)
	}
	if !response.OK || response.Data.ChallengeID == "" || response.Data.Options.PublicKey.RP.ID != "example.test" {
		t.Fatalf("registration options were not bound to trusted origin: %s", started.Body.String())
	}

	listed := ts.do(t, http.MethodGet, ts.base+"/users/security/passkeys", nil, session)
	var listResponse struct {
		OK   bool              `json:"ok"`
		Data []json.RawMessage `json:"data"`
	}
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &listResponse) != nil || !listResponse.OK || len(listResponse.Data) != 0 {
		t.Fatalf("passkey list response = %d %s", listed.Code, listed.Body.String())
	}
}

func TestPasskeyRevokeReturnsNoContentAndEnforcesOwnership(t *testing.T) {
	ts := newTestServer(t)
	ownerSession := ts.account(t, "passkey-revoke-owner")
	ownerID, ownerUserID := createActiveTestPasskey(t, ts, "passkey-revoke-owner")
	_ = ts.account(t, "passkey-revoke-other")
	otherID, _ := createActiveTestPasskey(t, ts, "passkey-revoke-other")

	deletePasskey := func(id int64) *httptest.ResponseRecorder {
		body := strings.NewReader(`{"current_password":"Correct-Horse9-Battery"}`)
		req := httptest.NewRequest(http.MethodDelete, ts.base+"/users/security/passkeys/"+strconv.FormatInt(id, 10), body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.AddCookie(ownerSession)
		rec := httptest.NewRecorder()
		ts.mux.ServeHTTP(rec, req)
		return rec
	}
	foreign := deletePasskey(otherID)
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("foreign passkey revoke status = %d, want 404: %s", foreign.Code, foreign.Body.String())
	}

	revoked := deletePasskey(ownerID)
	if revoked.Code != http.StatusNoContent || revoked.Body.Len() != 0 {
		t.Fatalf("own passkey revoke = %d %q, want empty 204", revoked.Code, revoked.Body.String())
	}

	remaining, err := ts.svc.ListPasskeys(t.Context(), ownerUserID)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("owner passkeys after revoke = %v, err = %v", remaining, err)
	}
}

func createActiveTestPasskey(t *testing.T, ts *testServer, username string) (int64, int64) {
	t.Helper()
	var userID int64
	if err := ts.db.QueryRow(`SELECT id FROM users WHERE username = ?`, username).Scan(&userID); err != nil {
		t.Fatalf("find user %q: %v", username, err)
	}
	_, hashes, err := security.GenerateRecoveryKeys()
	if err != nil {
		t.Fatalf("GenerateRecoveryKeys: %v", err)
	}
	encoded, err := json.Marshal(hashes)
	if err != nil {
		t.Fatalf("marshal recovery hashes: %v", err)
	}
	acknowledgementID := "test-passkey-ack-" + username
	if err := store.New(ts.db).SavePendingPasskey(t.Context(), store.Passkey{
		UserID: userID, CredentialID: "credential-" + username, PublicKey: "cHVibGlj",
		Name: "Test authenticator", SetupVerified: true, PendingExpires: time.Now().Add(time.Minute),
		AckHash: security.HashToken(acknowledgementID), RecoveryDigest: security.HashToken(strings.Join(hashes, "\n")),
		RecoveryCodes: string(encoded),
	}); err != nil {
		t.Fatalf("SavePendingPasskey: %v", err)
	}
	if err := ts.svc.AcknowledgeTwoFactor(t.Context(), userID, acknowledgementID); err != nil {
		t.Fatalf("AcknowledgeTwoFactor: %v", err)
	}
	keys, err := ts.svc.ListPasskeys(t.Context(), userID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("ListPasskeys = %v, err = %v", keys, err)
	}
	return keys[0].ID, userID
}
