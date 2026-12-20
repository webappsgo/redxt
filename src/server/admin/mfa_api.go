package admin

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
)

type adminMFAView struct {
	TOTPEnabled       bool               `json:"totp_enabled"`
	PasskeyCount      int                `json:"passkey_count"`
	RecoveryKeysCount int                `json:"recovery_keys_remaining"`
	Passkeys          []AdminPasskeyView `json:"passkeys"`
}

func (h *Handler) apiProfileMFA(w http.ResponseWriter, r *http.Request, operatorTokenHash string) {
	auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
	if !ok {
		return
	}
	account, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
	if auth.operator || err != nil || account.Username != r.PathValue("admin_username") {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if r.Method != http.MethodGet && auth.scope == string(security.ScopeRead) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	base := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/") + "/" + account.Username + "/profile/security"
	action := strings.TrimPrefix(r.URL.Path, base)
	switch {
	case action == "" && r.Method == http.MethodGet:
		status, err := h.svc.AdminMFA(r.Context(), account.ID)
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		passkeys, err := h.svc.store.AdminPasskeys(r.Context(), account.ID)
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		views := make([]AdminPasskeyView, 0, len(passkeys))
		for _, key := range passkeys {
			views = append(views, AdminPasskeyView{ID: key.PublicID, Name: key.Name, CreatedAt: key.CreatedAt, LastUsedAt: key.LastUsedAt})
		}
		_ = apierror.SendOK(w, adminMFAView{TOTPEnabled: status.TOTPEnabled, PasskeyCount: status.PasskeyCount,
			RecoveryKeysCount: status.RecoveryKeysCount, Passkeys: views})
	case action == "/totp/setup" && r.Method == http.MethodPost:
		var input struct {
			CurrentPassword string `json:"current_password"`
		}
		if !decodeAdminMFAJSON(w, r, &input) || strings.TrimSpace(input.CurrentPassword) == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		setup, err := h.svc.StartAdminTOTP(r.Context(), account.ID, input.CurrentPassword)
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		h.recordAdminMFAEvent(r, account.Username, "admin.mfa_setup_started", "TOTP")
		_ = apierror.SendOK(w, map[string]string{"secret": setup.Secret, "qr_payload": setup.URI})
	case action == "/passkey/setup" && r.Method == http.MethodPost:
		var input struct {
			CurrentPassword string `json:"current_password"`
			Name            string `json:"name"`
		}
		if !decodeAdminMFAJSON(w, r, &input) || strings.TrimSpace(input.CurrentPassword) == "" || strings.TrimSpace(input.Name) == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		origin := h.adminWebAuthnOrigin(r)
		if origin == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
			return
		}
		started, err := h.svc.BeginAdminPasskeyRegistration(r.Context(), account.ID, input.CurrentPassword, input.Name, origin, h.config.Server.ApplicationName)
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		h.recordAdminMFAEvent(r, account.Username, "admin.passkey_registration_started", "passkey")
		_ = apierror.SendOK(w, started)
	case action == "/passkey/reauth/challenge" && r.Method == http.MethodPost:
		origin := h.adminWebAuthnOrigin(r)
		if origin == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
			return
		}
		started, err := h.svc.BeginAdminPasskeyReauthentication(r.Context(), account.ID, origin)
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, started)
	case action == "/passkey/register" && r.Method == http.MethodPost:
		var input struct {
			ChallengeID string          `json:"challenge_id"`
			Credential  json.RawMessage `json:"credential"`
		}
		if !decodeAdminMFAJSON(w, r, &input) || strings.TrimSpace(input.ChallengeID) == "" || len(input.Credential) == 0 {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		registered, err := h.svc.CompleteAdminPasskeyRegistration(r.Context(), account.ID, input.ChallengeID, input.Credential)
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		h.recordAdminMFAEvent(r, account.Username, "admin.passkey_recovery_keys_generated", "passkey")
		_ = apierror.SendOK(w, registered)
	case strings.HasPrefix(action, "/passkey/") && r.Method == http.MethodPatch:
		publicID := strings.TrimPrefix(action, "/passkey/")
		if publicID == "" || strings.Contains(publicID, "/") {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		var input struct {
			Name string `json:"name"`
		}
		if !decodeAdminMFAJSON(w, r, &input) {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		updated, err := h.svc.RenameAdminPasskey(r.Context(), account.ID, publicID, input.Name)
		if err != nil {
			if errors.Is(err, ErrInvalidPasskeyName) {
				_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeValidationFailed, Message: "Passkey name must be 1–64 characters without control characters.", HTTPStatusCode: http.StatusUnprocessableEntity})
				return
			}
			adminMFAAPIError(w, err)
			return
		}
		h.recordAdminPasskeyRename(r, account.Username, updated)
		_ = apierror.SendOK(w, updated)
	case strings.HasPrefix(action, "/passkey/") && r.Method == http.MethodDelete:
		publicID := strings.TrimPrefix(action, "/passkey/")
		if publicID == "" || strings.Contains(publicID, "/") {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		if err := h.svc.RevokeAdminPasskey(r.Context(), account.ID, publicID); err != nil {
			adminMFAAPIError(w, err)
			return
		}
		h.recordAdminPasskeyEvent(r, account.Username, "admin.passkey_revoked", publicID)
		w.WriteHeader(http.StatusNoContent)
	case action == "/totp/verify" && r.Method == http.MethodPost:
		var input struct {
			Code string `json:"code"`
		}
		if !decodeAdminMFAJSON(w, r, &input) || strings.TrimSpace(input.Code) == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		result, err := h.svc.ConfirmAdminTOTP(r.Context(), account.ID, input.Code)
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		h.recordAdminMFAEvent(r, account.Username, "admin.mfa_recovery_keys_generated", "TOTP")
		_ = apierror.SendOK(w, map[string]any{"totp_enabled": false, "pending": true, "recovery_keys": result.RecoveryKeys, "acknowledgement_id": result.AcknowledgementID})
	case action == "/recovery-keys/ack" && r.Method == http.MethodPost:
		var input struct {
			AcknowledgementID string `json:"acknowledgement_id"`
			Acknowledged      bool   `json:"acknowledged"`
		}
		if !decodeAdminMFAJSON(w, r, &input) || !input.Acknowledged || strings.TrimSpace(input.AcknowledgementID) == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		var err error
		method := "TOTP"
		if input.AcknowledgementID != "" {
			method = "passkey"
			err = h.svc.AcknowledgeAdminPasskey(r.Context(), account.ID, input.AcknowledgementID)
		} else {
			err = h.svc.AcknowledgeAdminRecoveryKeys(r.Context(), account.ID, input.AcknowledgementID)
		}
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		h.recordAdminMFAEvent(r, account.Username, "admin.mfa_enabled", method)
		_ = apierror.SendOK(w, map[string]bool{"mfa_enabled": true})
	case action == "/totp/disable" && r.Method == http.MethodPost:
		var input struct {
			CurrentPassword string `json:"current_password"`
			TOTPCode        string `json:"totp_code"`
			RecoveryKey     string `json:"recovery_key"`
		}
		if !decodeAdminMFAJSON(w, r, &input) || strings.TrimSpace(input.CurrentPassword) == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		totpCode, recoveryKey := strings.TrimSpace(input.TOTPCode), strings.TrimSpace(input.RecoveryKey)
		if (totpCode == "") == (recoveryKey == "") {
			_ = apierror.SendError(w, &apierror.Error{
				Code: apierror.CodeValidationFailed, Message: "Provide exactly one TOTP code or recovery key.",
				HTTPStatusCode: http.StatusUnprocessableEntity,
			})
			return
		}
		valid, err := security.VerifyPassword(input.CurrentPassword, account.PasswordHash)
		if err != nil || !valid {
			adminMFAAPIError(w, ErrInvalidCredentials)
			return
		}
		factor := totpCode
		if factor == "" {
			factor = recoveryKey
		}
		if err := h.svc.DisableAdminTOTP(r.Context(), account.ID, factor); err != nil {
			adminMFAAPIError(w, err)
			return
		}
		h.recordAdminMFAEvent(r, account.Username, "admin.mfa_disabled", "TOTP")
		_ = apierror.SendOK(w, map[string]bool{"totp_enabled": false})
	case action == "/totp/recovery-keys" && r.Method == http.MethodPost:
		var input struct {
			CurrentPassword string          `json:"current_password"`
			TOTPCode        string          `json:"totp_code"`
			ChallengeID     string          `json:"challenge_id"`
			Credential      json.RawMessage `json:"credential"`
		}
		if !decodeAdminMFAJSON(w, r, &input) || strings.TrimSpace(input.CurrentPassword) == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		valid, err := security.VerifyPassword(input.CurrentPassword, account.PasswordHash)
		if err != nil || !valid {
			adminMFAAPIError(w, ErrInvalidCredentials)
			return
		}
		status, err := h.svc.AdminMFA(r.Context(), account.ID)
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		var keys []string
		method := "password"
		if status.TOTPEnabled {
			if strings.TrimSpace(input.TOTPCode) == "" {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			method = "TOTP"
			keys, err = h.svc.RegenerateAdminRecoveryKeys(r.Context(), account.ID, input.TOTPCode)
		} else if status.PasskeyCount > 0 {
			if strings.TrimSpace(input.ChallengeID) == "" || len(input.Credential) == 0 {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			method = "passkey"
			keys, err = h.svc.RegenerateAdminRecoveryKeysWithPasskey(r.Context(), account.ID, input.ChallengeID, input.Credential)
		} else {
			keys, err = h.svc.RegenerateAdminRecoveryKeys(r.Context(), account.ID, "")
		}
		if err != nil {
			adminMFAAPIError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		h.recordAdminMFAEvent(r, account.Username, "admin.mfa_recovery_keys_regenerated", method)
		_ = apierror.SendOK(w, map[string][]string{"recovery_keys": keys})
	default:
		w.Header().Set("Allow", "GET, POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) adminWebAuthnOrigin(r *http.Request) string {
	if h.resolveOrigin == nil {
		return ""
	}
	scheme, origin := h.resolveOrigin(r)
	if origin == "" || (scheme != "https" && scheme != "http") {
		return ""
	}
	return scheme + "://" + strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
}

func decodeAdminMFAJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil {
		return false
	}
	return errors.Is(decoder.Decode(new(any)), io.EOF)
}

func adminMFAAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
	case errors.Is(err, ErrNotFound):
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
	case errors.Is(err, ErrConflict):
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
	default:
		slog.Error("admin MFA operation failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
	}
}

func (h *Handler) recordAdminMFAEvent(r *http.Request, username, event, method string) {
	if h.audit == nil {
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	h.audit(event, username, map[string]any{"method": method, "ip": ip}, true)
}

func (h *Handler) recordAdminPasskeyRename(r *http.Request, username string, passkey AdminPasskeyView) {
	if h.audit == nil {
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	h.audit("admin.passkey_renamed", username, map[string]any{
		"passkey_id": passkey.ID, "old_name": passkey.OldName, "new_name": passkey.Name,
		"actor": username, "ip": ip,
	}, true)
}

func (h *Handler) recordAdminPasskeyEvent(r *http.Request, username, event, publicID string) {
	if h.audit == nil {
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	h.audit(event, username, map[string]any{"passkey_id": publicID, "actor": username, "ip": ip}, true)
}
