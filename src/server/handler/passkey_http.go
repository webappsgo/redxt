package handler

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

//go:embed passkey.js
var passkeyJavaScript []byte

func (h *Handler) webPasskeyScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(passkeyJavaScript)
}

// apiListPasskeys returns only the caller's safe management fields.
func (h *Handler) apiListPasskeys(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	keys, total, err := h.svc.ListPasskeysPage(r.Context(), c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	if keys == nil {
		keys = []service.PasskeyInfo{}
	}
	_ = apierror.SendOKWithPagination(w, keys, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

// apiCompletePasskeyRegistration verifies and stores the attestation as a
// pending credential, then returns recovery keys once for acknowledgment.
func (h *Handler) apiCompletePasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	var body struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
		Name        string          `json:"name"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.ChallengeID = r.PostFormValue("challenge_id")
		body.Credential = json.RawMessage(r.PostFormValue("credential"))
		body.Name = r.PostFormValue("name")
	}
	if strings.TrimSpace(body.ChallengeID) == "" || len(body.Credential) == 0 || strings.TrimSpace(body.Name) == "" {
		badRequest(w)
		return
	}
	confirmation, err := h.svc.CompletePasskeyRegistration(r.Context(), c.UserID, body.ChallengeID, body.Credential, body.Name)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{
		"two_factor_enabled": confirmation.TwoFactorEnabled,
		"pending":            true,
		"recovery_keys":      confirmation.RecoveryKeys,
		"acknowledgement_id": confirmation.AcknowledgementID,
	})
}

// apiStartPasskeyRegistration returns server-generated creation options and
// an opaque ID for the one-use server-side challenge.
func (h *Handler) apiStartPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Password = r.PostFormValue("password")
	}
	if strings.TrimSpace(body.Password) == "" {
		badRequest(w)
		return
	}
	origin := h.webAuthnOrigin(r)
	if origin == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	started, err := h.svc.BeginPasskeyRegistration(r.Context(), c.UserID, body.Password, origin)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, started)
}

// apiDeletePasskey removes only one of the caller's own active passkeys.
func (h *Handler) apiDeletePasskey(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	passkeyID, err := strconv.ParseInt(r.PathValue("passkey_id"), 10, 64)
	if err != nil || passkeyID < 1 {
		badRequest(w)
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.CurrentPassword = r.PostFormValue("current_password")
	}
	if strings.TrimSpace(body.CurrentPassword) == "" {
		badRequest(w)
		return
	}
	if err := h.svc.RevokePasskey(r.Context(), c.UserID, passkeyID, body.CurrentPassword); err != nil {
		sendErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) webAuthnOrigin(r *http.Request) string {
	if h.resolveOrigin == nil {
		return ""
	}
	scheme, origin := h.resolveOrigin(r)
	if origin == "" || (scheme != "https" && scheme != "http") {
		return ""
	}
	return scheme + "://" + strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
}

func (h *Handler) webStartPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		badRequest(w)
		return
	}
	origin := h.webAuthnOrigin(r)
	if origin == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	started, err := h.svc.BeginPasskeyRegistration(r.Context(), c.UserID, formValue(r, "current_password"), origin)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, started)
}

func (h *Handler) webCompletePasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	c, ok := h.webUser(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		badRequest(w)
		return
	}
	var credential json.RawMessage
	if err := json.Unmarshal([]byte(r.PostFormValue("credential")), &credential); err != nil {
		badRequest(w)
		return
	}
	confirmation, err := h.svc.CompletePasskeyRegistration(
		r.Context(), c.UserID, formValue(r, "challenge_id"), credential, formValue(r, "name"))
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{
		"two_factor_enabled": confirmation.TwoFactorEnabled,
		"pending":            true,
		"recovery_keys":      confirmation.RecoveryKeys,
		"acknowledgement_id": confirmation.AcknowledgementID,
	})
}
