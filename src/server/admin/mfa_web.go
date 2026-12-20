package admin

import (
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
)

//go:embed admin_passkey.js
var adminPasskeyJavaScript []byte

type adminMFAPageData struct {
	Username          string
	Status            AdminMFAStatus
	Secret            string
	QRPayload         string
	QRImage           string
	RecoveryKeys      []string
	AcknowledgementID string
	Passkeys          []adminMFAPasskeyPageRow
	Pending           bool
}

type adminMFAPasskeyPageRow struct {
	Passkey       AdminPasskey
	CreatedAt     adminAgentTimeView
	LastUsedAt    adminAgentTimeView
	HasLastUsedAt bool
}

func (h *Handler) profileSecurityPage(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	data, err := h.adminMFAPageData(w, r, account.ID)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminmfasecurity", h.translate(w, r, "admin_profile.mfa.title"), adminMFAPageData{Username: account.Username}, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	data.RecoveryKeys = h.takeAdminRecoveryView(w, r, account.ID)
	h.render(w, r, http.StatusOK, "adminmfasecurity", h.translate(w, r, "admin_profile.mfa.title"), data)
}

func (h *Handler) profilePasskeyScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(adminPasskeyJavaScript)
}

func (h *Handler) profilePasskeySetup(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	origin := h.adminWebAuthnOrigin(r)
	if origin == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	started, err := h.svc.BeginAdminPasskeyRegistration(r.Context(), account.ID,
		formValue(r, "current_password"), formValue(r, "name"), origin, h.config.Server.ApplicationName)
	if err != nil {
		adminMFAAPIError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = apierror.SendOK(w, started)
}

func (h *Handler) profilePasskeyReauthChallenge(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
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
}

func (h *Handler) profilePasskeyRegister(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var credential json.RawMessage
	if err := json.Unmarshal([]byte(r.PostFormValue("credential")), &credential); err != nil || len(credential) == 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	registered, err := h.svc.CompleteAdminPasskeyRegistration(r.Context(), account.ID,
		formValue(r, "challenge_id"), credential)
	if err != nil {
		adminMFAAPIError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.recordAdminMFAEvent(r, account.Username, "admin.passkey_recovery_keys_generated", "passkey")
	_ = apierror.SendOK(w, registered)
}

func (h *Handler) profilePasskeyRename(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusBadRequest, h.translate(w, r, "admin_security.invalid_form"))
		return
	}
	view, err := h.svc.RenameAdminPasskey(r.Context(), account.ID, r.PathValue("passkey_id"), formValue(r, "name"))
	if err != nil {
		status, message := http.StatusInternalServerError, h.translate(w, r, "admin_panel.server_error")
		if errors.Is(err, ErrNotFound) {
			status, message = http.StatusNotFound, h.translate(w, r, "admin_profile.mfa.passkey_not_found")
		}
		if errors.Is(err, ErrInvalidPasskeyName) {
			status, message = http.StatusUnprocessableEntity, h.translate(w, r, "admin_profile.mfa.passkey_name_invalid")
		}
		h.renderAdminMFAError(w, r, account, status, message)
		return
	}
	h.recordAdminPasskeyRename(r, account.Username, view)
	redirect(w, r, h.config.AdminBasePath()+"/"+account.Username+"/profile/security?saved=passkey-renamed")
}

func (h *Handler) profilePasskeyRevoke(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusBadRequest, h.translate(w, r, "admin_security.invalid_form"))
		return
	}
	valid, err := security.VerifyPassword(r.PostFormValue("current_password"), account.PasswordHash)
	if err != nil || !valid {
		h.renderAdminMFAError(w, r, account, http.StatusUnauthorized, h.translate(w, r, "admin_profile.current_password_error"))
		return
	}
	publicID := r.PathValue("passkey_id")
	if err := h.svc.RevokeAdminPasskey(r.Context(), account.ID, publicID); err != nil {
		status, message := http.StatusInternalServerError, h.translate(w, r, "admin_panel.server_error")
		if errors.Is(err, ErrNotFound) {
			status, message = http.StatusNotFound, h.translate(w, r, "admin_profile.mfa.passkey_not_found")
		}
		h.renderAdminMFAError(w, r, account, status, message)
		return
	}
	h.recordAdminPasskeyEvent(r, account.Username, "admin.passkey_revoked", publicID)
	redirect(w, r, h.config.AdminBasePath()+"/"+account.Username+"/profile/security?saved=passkey-revoked")
}

func (h *Handler) profileTOTPSetup(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusBadRequest, h.translate(w, r, "admin_security.invalid_form"))
		return
	}
	setup, err := h.svc.StartAdminTOTP(r.Context(), account.ID, r.PostFormValue("current_password"))
	if err != nil {
		status := http.StatusInternalServerError
		message := h.translate(w, r, "admin_panel.server_error")
		if errors.Is(err, ErrInvalidCredentials) {
			status, message = http.StatusUnauthorized, h.translate(w, r, "admin_profile.current_password_error")
		} else if errors.Is(err, ErrConflict) {
			status, message = http.StatusConflict, h.translate(w, r, "admin_profile.mfa.totp_already_enabled")
		}
		h.renderAdminMFAError(w, r, account, status, message)
		return
	}
	qrImage, err := adminMFAQRCode(setup.URI)
	if err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusInternalServerError, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	data, err := h.adminMFAPageData(w, r, account.ID)
	if err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusInternalServerError, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	data.Secret, data.QRPayload, data.QRImage = setup.Secret, setup.URI, qrImage
	h.recordAdminMFAEvent(r, account.Username, "admin.mfa_setup_started", "TOTP")
	h.render(w, r, http.StatusOK, "adminmfasecurity", h.translate(w, r, "admin_profile.mfa.setup_authenticator"), data)
}

func (h *Handler) profileTOTPEnable(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusBadRequest, h.translate(w, r, "admin_security.invalid_form"))
		return
	}
	result, err := h.svc.ConfirmAdminTOTP(r.Context(), account.ID, formValue(r, "code"))
	if err != nil {
		status := http.StatusInternalServerError
		message := h.translate(w, r, "admin_panel.server_error")
		if errors.Is(err, ErrInvalidCredentials) {
			status, message = http.StatusUnauthorized, h.translate(w, r, "admin_profile.mfa.code_expired")
		}
		h.renderAdminMFAError(w, r, account, status, message)
		return
	}
	data, err := h.adminMFAPageData(w, r, account.ID)
	if err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusInternalServerError, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	data.RecoveryKeys, data.AcknowledgementID, data.Pending = result.RecoveryKeys, result.AcknowledgementID, true
	w.Header().Set("Cache-Control", "no-store")
	h.recordAdminMFAEvent(r, account.Username, "admin.mfa_recovery_keys_generated", "TOTP")
	h.render(w, r, http.StatusOK, "adminmfasecurity", h.translate(w, r, "admin_profile.mfa.save_keys"), data)
}

func (h *Handler) profileMFAAcknowledge(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || formValue(r, "acknowledged") != "1" {
		h.renderAdminMFAError(w, r, account, http.StatusBadRequest, h.translate(w, r, "admin_profile.mfa.acknowledgement_required"))
		return
	}
	acknowledgementID := formValue(r, "acknowledgement_id")
	var err error
	method := "TOTP"
	if acknowledgementID != "" {
		method = "passkey"
		err = h.svc.AcknowledgeAdminPasskey(r.Context(), account.ID, acknowledgementID)
	} else {
		err = h.svc.AcknowledgeAdminRecoveryKeys(r.Context(), account.ID, acknowledgementID)
	}
	if err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusConflict, h.translate(w, r, "admin_profile.mfa.setup_expired"))
		return
	}
	h.recordAdminMFAEvent(r, account.Username, "admin.mfa_enabled", method)
	redirect(w, r, h.config.AdminBasePath()+"/"+account.Username+"/profile/security")
}

func (h *Handler) profileTOTPDisable(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusBadRequest, h.translate(w, r, "admin_security.invalid_form"))
		return
	}
	valid, verifyErr := security.VerifyPassword(formValue(r, "current_password"), account.PasswordHash)
	if verifyErr != nil || !valid {
		h.renderAdminMFAError(w, r, account, http.StatusUnauthorized, h.translate(w, r, "admin_profile.current_password_error"))
		return
	}
	totpCode, recoveryKey := strings.TrimSpace(formValue(r, "totp_code")), strings.TrimSpace(formValue(r, "recovery_key"))
	if (totpCode == "") == (recoveryKey == "") {
		h.renderAdminMFAError(w, r, account, http.StatusUnprocessableEntity, h.translate(w, r, "admin_profile.mfa.code_or_recovery_invalid"))
		return
	}
	factor := totpCode
	if factor == "" {
		factor = recoveryKey
	}
	if err := h.svc.DisableAdminTOTP(r.Context(), account.ID, factor); err != nil {
		status := http.StatusUnauthorized
		message := h.translate(w, r, "admin_profile.mfa.code_or_recovery_invalid")
		if !errors.Is(err, ErrInvalidCredentials) {
			status, message = http.StatusInternalServerError, h.translate(w, r, "admin_panel.server_error")
		}
		h.renderAdminMFAError(w, r, account, status, message)
		return
	}
	h.recordAdminMFAEvent(r, account.Username, "admin.mfa_disabled", "TOTP")
	redirect(w, r, h.config.AdminBasePath()+"/"+account.Username+"/profile/security?saved=disabled")
}

func (h *Handler) profileTOTPRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusBadRequest, h.translate(w, r, "admin_security.invalid_form"))
		return
	}
	valid, verifyErr := security.VerifyPassword(formValue(r, "current_password"), account.PasswordHash)
	if verifyErr != nil || !valid {
		h.renderAdminMFAError(w, r, account, http.StatusUnauthorized, h.translate(w, r, "admin_profile.current_password_error"))
		return
	}
	status, err := h.svc.AdminMFA(r.Context(), account.ID)
	if err != nil {
		h.renderAdminMFAError(w, r, account, http.StatusInternalServerError, h.translate(w, r, "admin_panel.server_error"))
		return
	}
	var keys []string
	if status.PasskeyCount > 0 && !status.TOTPEnabled {
		var credential json.RawMessage
		if err := json.Unmarshal([]byte(formValue(r, "credential")), &credential); err != nil || len(credential) == 0 || formValue(r, "challenge_id") == "" {
			h.renderAdminMFAError(w, r, account, http.StatusBadRequest, h.translate(w, r, "admin_profile.mfa.passkey_verification_required"))
			return
		}
		keys, err = h.svc.RegenerateAdminRecoveryKeysWithPasskey(r.Context(), account.ID, formValue(r, "challenge_id"), credential)
	} else {
		keys, err = h.svc.RegenerateAdminRecoveryKeys(r.Context(), account.ID, formValue(r, "totp_code"))
	}
	if err != nil {
		status := http.StatusUnauthorized
		message := h.translate(w, r, "admin_profile.mfa.second_factor_invalid")
		if !errors.Is(err, ErrInvalidCredentials) {
			status, message = http.StatusInternalServerError, h.translate(w, r, "admin_panel.server_error")
		}
		h.renderAdminMFAError(w, r, account, status, message)
		return
	}
	h.setAdminRecoveryView(w, r, account.ID, keys)
	method := "password"
	if status.TOTPEnabled {
		method = "TOTP"
	} else if status.PasskeyCount > 0 {
		method = "passkey"
	}
	h.recordAdminMFAEvent(r, account.Username, "admin.mfa_recovery_keys_regenerated", method)
	redirect(w, r, h.config.AdminBasePath()+"/"+account.Username+"/profile/security")
}

func (h *Handler) adminMFAPageData(w http.ResponseWriter, r *http.Request, adminID int64) (adminMFAPageData, error) {
	account, err := h.svc.store.AdminByID(r.Context(), adminID)
	if err != nil {
		return adminMFAPageData{}, err
	}
	status, err := h.svc.AdminMFA(r.Context(), adminID)
	if err != nil {
		return adminMFAPageData{}, err
	}
	passkeys, err := h.svc.store.AdminPasskeys(r.Context(), adminID)
	if err != nil {
		return adminMFAPageData{}, err
	}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, adminID)
	passkeyRows := make([]adminMFAPasskeyPageRow, 0, len(passkeys))
	for _, passkey := range passkeys {
		passkeyRows = append(passkeyRows, adminMFAPasskeyPageRow{
			Passkey:       passkey,
			CreatedAt:     formatAdminAgentTime(passkey.CreatedAt, lang, zone, dateFormat, timeFormat),
			LastUsedAt:    formatAdminAgentTime(passkey.LastUsedAt, lang, zone, dateFormat, timeFormat),
			HasLastUsedAt: !passkey.LastUsedAt.IsZero(),
		})
	}
	return adminMFAPageData{Username: account.Username, Status: status, Passkeys: passkeyRows}, nil
}

func (h *Handler) renderAdminMFAError(w http.ResponseWriter, r *http.Request, account Admin, status int, message string) {
	data, err := h.adminMFAPageData(w, r, account.ID)
	if err != nil {
		data = adminMFAPageData{Username: account.Username}
	}
	h.renderErr(w, r, status, "adminmfasecurity", h.translate(w, r, "admin_profile.mfa.title"), data, message)
}
