package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/security"
)

func TestSecurityPageAndAPIExposeMFAState(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "mfa-http")

	page := ts.do(t, http.MethodGet, "/users/security", nil, session)
	if page.Code != http.StatusOK {
		t.Fatalf("security page status = %d, want %d (%s)", page.Code, http.StatusOK, page.Body.String())
	}
	for _, want := range []string{
		`action="/users/security/2fa/start"`,
		`name="current_password"`,
		`autocomplete="current-password"`,
	} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("security page is missing MFA enrollment markup %q", want)
		}
	}

	api := ts.do(t, http.MethodGet, ts.base+"/users/security", nil, session)
	if api.Code != http.StatusOK {
		t.Fatalf("security API status = %d, want %d (%s)", api.Code, http.StatusOK, api.Body.String())
	}
	var status struct {
		OK   bool `json:"ok"`
		Data struct {
			TwoFactorEnabled bool `json:"two_factor_enabled"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode security API state: %v", err)
	}
	if !status.OK || status.Data.TwoFactorEnabled {
		t.Fatal("new account reports two-factor authentication enabled")
	}
	if strings.Contains(api.Body.String(), "recovery_keys") || strings.Contains(api.Body.String(), `"secret"`) {
		t.Fatalf("security status exposes one-time MFA material: %s", api.Body.String())
	}

	started := ts.do(t, http.MethodPost, ts.base+"/users/security/2fa/start", url.Values{
		"password": {"Correct-Horse9-Battery"},
	}, session)
	var enrollment struct {
		OK   bool `json:"ok"`
		Data struct {
			Secret string `json:"secret"`
			URI    string `json:"uri"`
		} `json:"data"`
	}
	if started.Code != http.StatusOK || json.Unmarshal(started.Body.Bytes(), &enrollment) != nil || !enrollment.OK || enrollment.Data.Secret == "" || !strings.HasPrefix(enrollment.Data.URI, "otpauth://totp/") {
		t.Fatalf("start MFA enrollment = %d, body=%s", started.Code, started.Body.String())
	}
	code, err := security.TOTPCode(enrollment.Data.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate enrollment code: %v", err)
	}
	confirmed := ts.do(t, http.MethodPost, ts.base+"/users/security/2fa/verify", url.Values{
		"code": {code},
	}, session)
	var recovery struct {
		OK   bool `json:"ok"`
		Data struct {
			TwoFactorEnabled  bool     `json:"two_factor_enabled"`
			Pending           bool     `json:"pending"`
			RecoveryKeys      []string `json:"recovery_keys"`
			AcknowledgementID string   `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if confirmed.Code != http.StatusOK || json.Unmarshal(confirmed.Body.Bytes(), &recovery) != nil || !recovery.OK || recovery.Data.TwoFactorEnabled || !recovery.Data.Pending || len(recovery.Data.RecoveryKeys) != security.RecoveryKeyCount || recovery.Data.AcknowledgementID == "" {
		t.Fatalf("confirm MFA enrollment = %d, body=%s", confirmed.Code, confirmed.Body.String())
	}
	acknowledged := ts.do(t, http.MethodPost, ts.base+"/users/security/recovery-keys/ack", url.Values{
		"acknowledgement_id": {recovery.Data.AcknowledgementID},
		"acknowledged":       {"true"},
	}, session)
	if acknowledged.Code != http.StatusOK {
		t.Fatalf("acknowledge recovery keys = %d, body=%s", acknowledged.Code, acknowledged.Body.String())
	}
	enabled := ts.do(t, http.MethodGet, ts.base+"/users/security", nil, session)
	status = struct {
		OK   bool `json:"ok"`
		Data struct {
			TwoFactorEnabled bool `json:"two_factor_enabled"`
		} `json:"data"`
	}{}
	if err := json.Unmarshal(enabled.Body.Bytes(), &status); err != nil || !status.OK || !status.Data.TwoFactorEnabled {
		t.Fatalf("security API did not activate acknowledged MFA: %s", enabled.Body.String())
	}
	enabledPage := ts.do(t, http.MethodGet, "/users/security", nil, session)
	if !strings.Contains(enabledPage.Body.String(), `action="/users/security/recovery/regenerate"`) || !strings.Contains(enabledPage.Body.String(), `name="totp_code"`) {
		t.Fatalf("enabled security page is missing recovery-key regeneration form: %s", enabledPage.Body.String())
	}
	code, err = security.TOTPCode(enrollment.Data.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate recovery rotation code: %v", err)
	}
	rotated := ts.do(t, http.MethodPost, ts.base+"/users/security/recovery/regenerate", url.Values{
		"current_password": {"Correct-Horse9-Battery"},
		"totp_code":        {code},
	}, session)
	var rotatedKeys struct {
		OK   bool `json:"ok"`
		Data struct {
			RecoveryKeys []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if rotated.Code != http.StatusOK || json.Unmarshal(rotated.Body.Bytes(), &rotatedKeys) != nil || !rotatedKeys.OK || len(rotatedKeys.Data.RecoveryKeys) != security.RecoveryKeyCount {
		t.Fatalf("API recovery-key regeneration = %d, body=%s", rotated.Code, rotated.Body.String())
	}
	if rotated.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("API recovery-key cache control = %q, want no-store", rotated.Header().Get("Cache-Control"))
	}
	code, err = security.TOTPCode(enrollment.Data.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate web recovery rotation code: %v", err)
	}
	webRotated := ts.do(t, http.MethodPost, "/users/security/recovery/regenerate", url.Values{
		"current_password": {"Correct-Horse9-Battery"},
		"totp_code":        {code},
	}, session)
	if webRotated.Code != http.StatusOK || webRotated.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("web recovery-key regeneration = %d, cache-control=%q, body=%s", webRotated.Code, webRotated.Header().Get("Cache-Control"), webRotated.Body.String())
	}
	for _, key := range rotatedKeys.Data.RecoveryKeys {
		if strings.Contains(webRotated.Body.String(), key) {
			t.Fatalf("web regeneration reused a key from the previous set: %q", key)
		}
	}
	disabled := ts.do(t, http.MethodPost, ts.base+"/users/security/2fa/disable", url.Values{
		"password": {"Correct-Horse9-Battery"},
	}, session)
	if disabled.Code != http.StatusOK {
		t.Fatalf("disable MFA = %d, body=%s", disabled.Code, disabled.Body.String())
	}
}

func TestSharedSignInOffersPrimaryPasskeyFlow(t *testing.T) {
	ts := newTestServer(t)
	page := ts.do(t, http.MethodGet, "/server/auth/login", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("sign-in page status = %d, want %d", page.Code, http.StatusOK)
	}
	for _, want := range []string{
		`id="primary-passkey-login"`,
		`action="/server/auth/passkey/primary/challenge"`,
		`/server/auth/primary-passkey.js`,
		`Sign in with a passkey`,
	} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("sign-in page is missing primary passkey markup %q", want)
		}
	}
	script := ts.do(t, http.MethodGet, "/server/auth/primary-passkey.js", nil)
	if script.Code != http.StatusOK || !strings.Contains(script.Body.String(), "navigator.credentials.get") {
		t.Fatalf("primary passkey script response = %d %s", script.Code, script.Body.String())
	}
}

func TestAPILoginUsesOneTimeChallengesAndBearerTokens(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "mfa-api-login")
	started := ts.do(t, http.MethodPost, ts.base+"/users/security/2fa/start", url.Values{
		"password": {"Correct-Horse9-Battery"},
	}, session)
	var setup struct {
		OK   bool `json:"ok"`
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if started.Code != http.StatusOK || json.Unmarshal(started.Body.Bytes(), &setup) != nil || !setup.OK {
		t.Fatalf("start MFA: %d %s", started.Code, started.Body.String())
	}
	code, err := security.TOTPCode(setup.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	confirmed := ts.do(t, http.MethodPost, ts.base+"/users/security/2fa/verify", url.Values{"code": {code}}, session)
	var enrollment struct {
		Data struct {
			RecoveryKeys      []string `json:"recovery_keys"`
			AcknowledgementID string   `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if confirmed.Code != http.StatusOK || json.Unmarshal(confirmed.Body.Bytes(), &enrollment) != nil || len(enrollment.Data.RecoveryKeys) != security.RecoveryKeyCount || enrollment.Data.AcknowledgementID == "" {
		t.Fatalf("confirm MFA: %d %s", confirmed.Code, confirmed.Body.String())
	}
	if ack := ts.do(t, http.MethodPost, ts.base+"/users/security/recovery-keys/ack", url.Values{
		"acknowledgement_id": {enrollment.Data.AcknowledgementID},
		"acknowledged":       {"true"},
	}, session); ack.Code != http.StatusOK {
		t.Fatalf("acknowledge recovery keys: %d %s", ack.Code, ack.Body.String())
	}

	login := func() (map[string]any, *httptest.ResponseRecorder) {
		request := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/login", strings.NewReader(`{"identifier":"mfa-api-login","password":"Correct-Horse9-Battery"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		ts.mux.ServeHTTP(response, request)
		var envelope struct {
			OK   bool           `json:"ok"`
			Data map[string]any `json:"data"`
		}
		if json.Unmarshal(response.Body.Bytes(), &envelope) != nil || !envelope.OK {
			t.Fatalf("API login response: %d %s", response.Code, response.Body.String())
		}
		return envelope.Data, response
	}
	challenge, response := login()
	partial, ok := challenge["partial_token"].(string)
	if response.Code != http.StatusOK || !ok || partial == "" || challenge["requires_2fa"] != true || challenge["token"] != nil || len(response.Result().Cookies()) != 0 {
		t.Fatalf("MFA API login leaked a session or missed its challenge: %d %s", response.Code, response.Body.String())
	}
	code, err = security.TOTPCode(setup.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	challengeBody, _ := json.Marshal(map[string]string{"partial_token": partial, "code": code})
	challengeReq := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/2fa", strings.NewReader(string(challengeBody)))
	challengeReq.Header.Set("Content-Type", "application/json")
	challengeReq.Header.Set("Accept", "application/json")
	challengeResp := httptest.NewRecorder()
	ts.mux.ServeHTTP(challengeResp, challengeReq)
	var completed struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if challengeResp.Code != http.StatusOK || json.Unmarshal(challengeResp.Body.Bytes(), &completed) != nil || !completed.OK || !strings.HasPrefix(completed.Data.Token, "usr_") || len(challengeResp.Result().Cookies()) != 0 {
		t.Fatalf("complete API MFA login: %d %s", challengeResp.Code, challengeResp.Body.String())
	}

	challenge, _ = login()
	partial = challenge["partial_token"].(string)
	recoveryBody, _ := json.Marshal(map[string]string{"partial_token": partial, "recovery_key": enrollment.Data.RecoveryKeys[0]})
	recoveryReq := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/recovery/use", strings.NewReader(string(recoveryBody)))
	recoveryReq.Header.Set("Content-Type", "application/json")
	recoveryReq.Header.Set("Accept", "application/json")
	recoveryResp := httptest.NewRecorder()
	ts.mux.ServeHTTP(recoveryResp, recoveryReq)
	var recovered struct {
		OK   bool `json:"ok"`
		Data struct {
			Token        string `json:"token"`
			RemainingKey int    `json:"remaining_keys"`
			SecurityURL  string `json:"security_url"`
		} `json:"data"`
	}
	if recoveryResp.Code != http.StatusOK || json.Unmarshal(recoveryResp.Body.Bytes(), &recovered) != nil || !recovered.OK || !strings.HasPrefix(recovered.Data.Token, "usr_") || recovered.Data.RemainingKey != security.RecoveryKeyCount-1 || recovered.Data.SecurityURL != "/users/security" {
		t.Fatalf("complete API recovery login: %d %s", recoveryResp.Code, recoveryResp.Body.String())
	}
	createActiveTestPasskey(t, ts, "mfa-api-login")
	challenge, _ = login()
	partial = challenge["partial_token"].(string)
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/auth/2fa", nil)
	pageRequest.AddCookie(&http.Cookie{Name: partialSessionCookieName, Value: partial})
	pageResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(pageResponse, pageRequest)
	for _, want := range []string{
		`id="passkey-login"`,
		`action="/server/auth/passkey/challenge"`,
		`data-verify="/server/auth/passkey/verify"`,
		`/server/auth/passkey.js`,
	} {
		if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), want) {
			t.Fatalf("2FA page is missing passkey markup %q: %d %s", want, pageResponse.Code, pageResponse.Body.String())
		}
	}
	startBody, _ := json.Marshal(map[string]string{"partial_token": partial})
	startRequest := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/passkey/challenge", strings.NewReader(string(startBody)))
	startRequest.Header.Set("Content-Type", "application/json")
	startRequest.Header.Set("Accept", "application/json")
	startResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(startResponse, startRequest)
	var passkeyChallenge struct {
		OK   bool `json:"ok"`
		Data struct {
			ChallengeID string `json:"challenge_id"`
			Options     struct {
				PublicKey struct {
					Challenge string `json:"challenge"`
				} `json:"publicKey"`
			} `json:"options"`
		} `json:"data"`
	}
	if startResponse.Code != http.StatusOK || json.Unmarshal(startResponse.Body.Bytes(), &passkeyChallenge) != nil || !passkeyChallenge.OK || passkeyChallenge.Data.ChallengeID == "" || passkeyChallenge.Data.Options.PublicKey.Challenge == "" {
		t.Fatalf("start passkey login challenge: %d %s", startResponse.Code, startResponse.Body.String())
	}
}
