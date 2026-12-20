package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
)

type agentSigningKeyProof struct {
	CurrentPassword string          `json:"current_password"`
	TOTPCode        string          `json:"totp_code"`
	ChallengeID     string          `json:"challenge_id"`
	Credential      json.RawMessage `json:"credential"`
}

func (h *Handler) apiRotateAgentSigningKey(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	_, account, ok := h.authorizeAgentSigningKeyAction(w, r, operatorTokenHash)
	if !ok {
		return
	}
	var proof agentSigningKeyProof
	if !decodeAgentJSON(w, r, &proof) {
		return
	}
	if !h.verifyAgentSigningKeyProof(r.Context(), account, proof) {
		_ = apierror.SendErrorCode(w, apierror.CodeReauthenticationRequired)
		return
	}
	if h.rotateAgentSigningKey == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	kid, previousKID, count, err := h.rotateAgentSigningKey(r.Context(), account.Username)
	if err != nil {
		h.auditAPI(r.Context(), "agent.signing_key_rotated", account.Username, map[string]any{"operation": "rotation"}, false)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	details := map[string]any{"kid": kid, "previous_kid": previousKID, "agents": count}
	h.auditAPI(r.Context(), "agent.signing_key_rotated", account.Username, details, true)
	_ = apierror.SendOK(w, details)
}

func (h *Handler) apiRevokeAgentSigningKey(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	_, account, ok := h.authorizeAgentSigningKeyAction(w, r, operatorTokenHash)
	if !ok {
		return
	}
	var input struct {
		Kid             string          `json:"kid"`
		CurrentPassword string          `json:"current_password"`
		TOTPCode        string          `json:"totp_code"`
		ChallengeID     string          `json:"challenge_id"`
		Credential      json.RawMessage `json:"credential"`
	}
	if !decodeAgentJSON(w, r, &input) {
		return
	}
	if !h.verifyAgentSigningKeyProof(r.Context(), account, agentSigningKeyProof{
		CurrentPassword: input.CurrentPassword, TOTPCode: input.TOTPCode,
		ChallengeID: input.ChallengeID, Credential: input.Credential,
	}) {
		_ = apierror.SendErrorCode(w, apierror.CodeReauthenticationRequired)
		return
	}
	if !agentSigningKeyIDPattern.MatchString(input.Kid) {
		sendAgentSigningKeyValidationError(w)
		return
	}
	_, currentKID, err := security.AgentSigningPublicKey(h.config.Server.Agents.SigningKey)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if input.Kid == currentKID {
		sendAgentSigningKeyValidationError(w)
		return
	}
	if h.revokeAgentSigningKey == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	count, err := h.revokeAgentSigningKey(r.Context(), account.Username, input.Kid)
	if err != nil {
		h.auditAPI(r.Context(), "agent.signing_key_revoked", account.Username, map[string]any{"kid": input.Kid}, false)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	details := map[string]any{"kid": input.Kid, "agents": count}
	h.auditAPI(r.Context(), "agent.signing_key_revoked", account.Username, details, true)
	_ = apierror.SendOK(w, details)
}

func (h *Handler) authorizeAgentSigningKeyAction(w http.ResponseWriter, r *http.Request, operatorTokenHash string) (apiTokenAuth, Admin, bool) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok {
		return apiTokenAuth{}, Admin{}, false
	}
	if auth.operator || auth.adminID < 1 {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return apiTokenAuth{}, Admin{}, false
	}
	account, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
	if err != nil || account.Disabled {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return apiTokenAuth{}, Admin{}, false
	}
	return auth, account, true
}

func (h *Handler) verifyAgentSigningKeyProof(ctx context.Context, account Admin, proof agentSigningKeyProof) bool {
	if strings.TrimSpace(proof.CurrentPassword) == "" {
		return false
	}
	valid, err := security.VerifyPassword(proof.CurrentPassword, account.PasswordHash)
	if err != nil || !valid {
		return false
	}
	status, err := h.svc.AdminMFA(ctx, account.ID)
	if err != nil {
		return false
	}
	if !status.TOTPEnabled && status.PasskeyCount == 0 {
		return true
	}
	if strings.TrimSpace(proof.TOTPCode) != "" && h.svc.VerifyAdminSecondFactor(ctx, account.ID, proof.TOTPCode) == nil {
		return true
	}
	return status.PasskeyCount > 0 && proof.ChallengeID != "" && len(proof.Credential) > 0 &&
		h.svc.VerifyAdminPasskeyReauthentication(ctx, account.ID, proof.ChallengeID, proof.Credential) == nil
}

func sendAgentSigningKeyValidationError(w http.ResponseWriter) {
	err := apierror.New(apierror.CodeValidationFailed)
	err.HTTPStatusCode = http.StatusUnprocessableEntity
	_ = apierror.SendError(w, err)
}

func (h *Handler) rotateAgentSigningKeyPage(w http.ResponseWriter, r *http.Request) {
	h.runAgentSigningKeyPageAction(w, r, "rotate")
}

func (h *Handler) revokeAgentSigningKeyPage(w http.ResponseWriter, r *http.Request) {
	h.runAgentSigningKeyPageAction(w, r, "revoke")
}

func (h *Handler) runAgentSigningKeyPageAction(w http.ResponseWriter, r *http.Request, action string) {
	account, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.redirectAgentSigningKeyResult(w, r, "invalid_request", nil)
		return
	}
	proof := agentSigningKeyProof{
		CurrentPassword: r.PostFormValue("current_password"), TOTPCode: r.PostFormValue("totp_code"),
		ChallengeID: r.PostFormValue("challenge_id"), Credential: json.RawMessage(r.PostFormValue("credential")),
	}
	if !h.verifyAgentSigningKeyProof(r.Context(), account, proof) {
		h.redirectAgentSigningKeyResult(w, r, "reauthentication_failed", nil)
		return
	}
	if action == "rotate" {
		if h.rotateAgentSigningKey == nil {
			h.redirectAgentSigningKeyResult(w, r, "operation_failed", nil)
			return
		}
		kid, previousKID, count, err := h.rotateAgentSigningKey(r.Context(), account.Username)
		if err != nil {
			h.audit("agent.signing_key_rotated", account.Username, map[string]any{"operation": "rotation"}, false)
			h.redirectAgentSigningKeyResult(w, r, "operation_failed", nil)
			return
		}
		details := map[string]any{"kid": kid, "previous_kid": previousKID, "agents": count}
		h.audit("agent.signing_key_rotated", account.Username, details, true)
		h.redirectAgentSigningKeyResult(w, r, "rotated", details)
		return
	}
	kid := strings.TrimSpace(r.PostFormValue("kid"))
	_, currentKID, err := security.AgentSigningPublicKey(h.config.Server.Agents.SigningKey)
	if err != nil || !agentSigningKeyIDPattern.MatchString(kid) || kid == currentKID {
		h.redirectAgentSigningKeyResult(w, r, "invalid_key", nil)
		return
	}
	if h.revokeAgentSigningKey == nil {
		h.redirectAgentSigningKeyResult(w, r, "operation_failed", nil)
		return
	}
	count, err := h.revokeAgentSigningKey(r.Context(), account.Username, kid)
	if err != nil {
		h.audit("agent.signing_key_revoked", account.Username, map[string]any{"kid": kid}, false)
		h.redirectAgentSigningKeyResult(w, r, "operation_failed", nil)
		return
	}
	details := map[string]any{"kid": kid, "agents": count}
	h.audit("agent.signing_key_revoked", account.Username, details, true)
	h.redirectAgentSigningKeyResult(w, r, "revoked", details)
}

func (h *Handler) redirectAgentSigningKeyResult(w http.ResponseWriter, r *http.Request, result string, details map[string]any) {
	query := url.Values{"result": []string{result}}
	for key, value := range details {
		if text, ok := value.(string); ok {
			query.Set(key, text)
		} else if number, ok := value.(int); ok {
			query.Set(key, strconv.Itoa(number))
		}
	}
	redirect(w, r, h.config.AdminBasePath()+"/agents?"+query.Encode())
}
