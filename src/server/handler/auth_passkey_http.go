package handler

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/service"
)

//go:embed passkey_login.js
var passkeyLoginJavaScript []byte

func (h *Handler) webPasskeyLoginScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(passkeyLoginJavaScript)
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
