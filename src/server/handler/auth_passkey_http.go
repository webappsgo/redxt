package handler

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/service"
)

func (h *Handler) adminMFAMethodAllowed(method string) bool {
	policy := h.config.Server.Security.MFA
	if !policy.Enabled {
		return true
	}
	for _, allowed := range policy.Methods {
		if allowed == method {
			return true
		}
	}
	return false
}

func (h *Handler) adminHasAllowedMFAMethod(ctx context.Context, adminID int64) (bool, error) {
	if h.admin == nil || !h.config.Server.Security.MFA.Enabled {
		return true, nil
	}
	status, err := h.admin.AdminMFA(ctx, adminID)
	if err != nil {
		return false, err
	}
	allowed := false
	for _, method := range h.config.Server.Security.MFA.Methods {
		switch method {
		case "totp":
			allowed = allowed || status.TOTPEnabled
		case "passkey":
			allowed = allowed || status.PasskeyCount > 0
		}
	}
	return allowed, nil
}

func (h *Handler) adminMFAMethodMayCompleteForEnrollment(ctx context.Context, adminID int64, method string) (bool, error) {
	if h.adminMFAMethodAllowed(method) || !h.config.Server.Security.MFA.Enabled {
		return true, nil
	}
	allowed, err := h.adminHasAllowedMFAMethod(ctx, adminID)
	return !allowed, err
}

//go:embed passkey_login.js
var passkeyLoginJavaScript []byte

//go:embed primary_passkey_login.js
var primaryPasskeyLoginJavaScript []byte

func (h *Handler) webPasskeyLoginScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(passkeyLoginJavaScript)
}

func (h *Handler) webPrimaryPasskeyLoginScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(primaryPasskeyLoginJavaScript)
}

func (h *Handler) apiStartPartialPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PartialToken string `json:"partial_token"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.PartialToken = formValue(r, "partial_token")
	}
	partial, pendingErr := h.svc.PendingLoginChallenge(r.Context(), body.PartialToken)
	if pendingErr != nil {
		sendErr(w, pendingErr)
		return
	}
	origin := h.webAuthnOrigin(r)
	if origin == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	var started any
	if partial.AccountType == "admin" {
		if h.admin == nil {
			sendErr(w, service.ErrInvalidCredentials)
			return
		}
		if !h.adminMFAMethodAllowed("passkey") {
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		started, err = h.admin.BeginAdminPartialPasskeyLogin(r.Context(), body.PartialToken, origin)
	} else {
		started, err = h.svc.BeginPartialPasskeyLogin(r.Context(), body.PartialToken, origin)
	}
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, started)
}

func (h *Handler) apiCompletePartialPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PartialToken string          `json:"partial_token"`
		ChallengeID  string          `json:"challenge_id"`
		Credential   json.RawMessage `json:"credential"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.PartialToken = formValue(r, "partial_token")
		body.ChallengeID = formValue(r, "challenge_id")
		body.Credential = json.RawMessage(r.PostFormValue("credential"))
	}
	if strings.TrimSpace(body.PartialToken) == "" || strings.TrimSpace(body.ChallengeID) == "" || len(body.Credential) == 0 {
		badRequest(w)
		return
	}
	partial, pendingErr := h.svc.PendingLoginChallenge(r.Context(), body.PartialToken)
	if pendingErr != nil {
		sendErr(w, pendingErr)
		return
	}
	if partial.AccountType == "admin" {
		if h.admin == nil {
			sendErr(w, service.ErrInvalidCredentials)
			return
		}
		if !h.adminMFAMethodAllowed("passkey") {
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		token, account, err := h.admin.CompleteAdminPartialPasskeyLogin(r.Context(), body.PartialToken, body.ChallengeID, body.Credential, true)
		if err != nil {
			sendErr(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		sendOK(w, map[string]any{"token": token, "admin": map[string]any{"id": account.ID, "username": account.Username}, "requires_2fa": false})
		return
	}
	_, account, err := h.svc.CompletePartialPasskeyLogin(r.Context(), body.PartialToken, body.ChallengeID, body.Credential)
	if err != nil {
		sendErr(w, err)
		return
	}
	issued, err := h.svc.IssueLoginToken(r.Context(), account.ID)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{
		"token": issued.Secret, "user": newUserView(account), "requires_2fa": false,
	})
}

func (h *Handler) webStartPartialPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(r); err != nil {
		badRequest(w)
		return
	}
	origin := h.webAuthnOrigin(r)
	if origin == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	partial, pendingErr := h.pendingLoginChallenge(r)
	if pendingErr != nil {
		sendErr(w, pendingErr)
		return
	}
	var started any
	var err error
	if partial.AccountType == "admin" {
		if h.admin == nil {
			sendErr(w, service.ErrInvalidCredentials)
			return
		}
		started, err = h.admin.BeginAdminPartialPasskeyLogin(r.Context(), partialToken(r), origin)
	} else {
		started, err = h.svc.BeginPartialPasskeyLogin(r.Context(), partialToken(r), origin)
	}
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, started)
}

func (h *Handler) webCompletePartialPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(r); err != nil {
		badRequest(w)
		return
	}
	partial := partialToken(r)
	var credential json.RawMessage
	if err := json.Unmarshal([]byte(r.PostFormValue("credential")), &credential); err != nil {
		badRequest(w)
		return
	}
	pending, pendingErr := h.pendingLoginChallenge(r)
	if pendingErr != nil {
		sendErr(w, pendingErr)
		return
	}
	if pending.AccountType == "admin" {
		if h.admin == nil {
			sendErr(w, service.ErrInvalidCredentials)
			return
		}
		mayComplete, policyErr := h.adminMFAMethodMayCompleteForEnrollment(r.Context(), pending.AccountID, "passkey")
		if policyErr != nil {
			h.renderErr(w, r, "twofactor", "Two-factor code", nil, policyErr)
			return
		}
		if !mayComplete {
			h.renderErr(w, r, "twofactor", "Two-factor code", nil, service.ErrInvalidCredentials)
			return
		}
		token, _, completeErr := h.admin.CompleteAdminPartialPasskeyLogin(r.Context(), partial, formValue(r, "challenge_id"), credential, false)
		if completeErr != nil {
			sendErr(w, completeErr)
			return
		}
		admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
		h.clearPartialSession(w, r)
		h.rotateCSRFCookie(w, r)
		w.Header().Set("Cache-Control", "no-store")
		sendOK(w, map[string]string{"redirect_url": h.config.AdminBasePath() + "/"})
		return
	}
	claimed, _, err := h.svc.CompletePartialPasskeyLogin(r.Context(), partial, formValue(r, "challenge_id"), credential)
	if err != nil {
		sendErr(w, err)
		return
	}
	token, err := h.svc.OpenSessionAfterPartialTwoFactor(r.Context(), claimed)
	if err != nil {
		sendErr(w, err)
		return
	}
	h.setSession(w, r, token)
	h.clearPartialSession(w, r)
	h.rotateCSRFCookie(w, r)
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]string{"redirect_url": "/users"})
}

func (h *Handler) apiStartPrimaryPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if h.admin == nil {
		sendErr(w, service.ErrInvalidCredentials)
		return
	}
	if !h.adminMFAMethodAllowed("passkey") {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	origin := h.webAuthnOrigin(r)
	if origin == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	started, err := h.admin.BeginAdminPrimaryPasskeyLogin(r.Context(), origin)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, started)
}

func (h *Handler) apiCompletePrimaryPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if h.admin == nil {
		sendErr(w, service.ErrInvalidCredentials)
		return
	}
	if !h.adminMFAMethodAllowed("passkey") {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	var body struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.ChallengeID = formValue(r, "challenge_id")
		body.Credential = json.RawMessage(r.PostFormValue("credential"))
	}
	if strings.TrimSpace(body.ChallengeID) == "" || len(body.Credential) == 0 {
		badRequest(w)
		return
	}
	token, account, err := h.admin.CompleteAdminPrimaryPasskeyLogin(r.Context(), body.ChallengeID, body.Credential, true, h.clientIP(r), r.UserAgent())
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{"token": token, "admin": map[string]any{"id": account.ID, "username": account.Username}, "requires_2fa": false})
}

func (h *Handler) webStartPrimaryPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(r); err != nil {
		badRequest(w)
		return
	}
	if h.admin == nil {
		sendErr(w, service.ErrInvalidCredentials)
		return
	}
	origin := h.webAuthnOrigin(r)
	if origin == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	started, err := h.admin.BeginAdminPrimaryPasskeyLogin(r.Context(), origin)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, started)
}

func (h *Handler) webCompletePrimaryPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(r); err != nil {
		badRequest(w)
		return
	}
	if h.admin == nil {
		sendErr(w, service.ErrInvalidCredentials)
		return
	}
	var credential json.RawMessage
	if err := json.Unmarshal([]byte(r.PostFormValue("credential")), &credential); err != nil {
		badRequest(w)
		return
	}
	token, account, err := h.admin.CompleteAdminPrimaryPasskeyLogin(r.Context(), formValue(r, "challenge_id"), credential, false, h.clientIP(r), r.UserAgent())
	if err != nil {
		sendErr(w, err)
		return
	}
	mayComplete, policyErr := h.adminMFAMethodMayCompleteForEnrollment(r.Context(), account.ID, "passkey")
	if policyErr != nil {
		_ = h.admin.RevokeAdminSession(r.Context(), token)
		sendErr(w, policyErr)
		return
	}
	if !mayComplete {
		_ = h.admin.RevokeAdminSession(r.Context(), token)
		sendErr(w, service.ErrInvalidCredentials)
		return
	}
	admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
	h.rotateCSRFCookie(w, r)
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]string{"redirect_url": h.config.AdminBasePath() + "/"})
}
