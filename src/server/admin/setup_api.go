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
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/user"
)

func (h *Handler) apiSetup(w http.ResponseWriter, r *http.Request) {
	setupBase := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/") + "/setup"
	action := strings.Trim(strings.TrimPrefix(r.URL.Path, setupBase), "/")
	if action == "" {
		action = "setup"
	}
	token := setupBearerToken(r)
	if token == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="setup"`)
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}

	switch action {
	case "setup":
		if r.Method != http.MethodGet {
			setupMethodNotAllowed(w, http.MethodGet)
			return
		}
		progress, err := h.svc.VerifySetupToken(r.Context(), token)
		if err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, progress)
	case "verify":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		progress, err := h.svc.VerifySetupToken(r.Context(), token)
		if err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, progress)
	case "account":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		var input struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if !decodeSetupJSON(w, r, &input) {
			return
		}
		account, err := h.svc.CreateSetupAdmin(r.Context(), token, input.Username, input.Email, input.Password)
		if err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusCreated)
		_ = apierror.WriteJSON(w, apierror.Response{OK: true, Data: map[string]any{"id": account.ID, "username": account.Username}})
	case "token":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		secret, err := h.svc.IssueSetupAPIToken(r.Context(), token)
		if err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, map[string]string{"token": secret})
	case "config":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		var input struct {
			ApplicationName string                   `json:"application_name"`
			PublicOrigin    string                   `json:"public_origin"`
			Mode            string                   `json:"mode"`
			Forwarders      *config.DNSForwarderPair `json:"forwarders"`
		}
		if !decodeSetupJSON(w, r, &input) {
			return
		}
		forwarders := h.config.DNS.Forwarders
		if input.Forwarders != nil {
			forwarders = *input.Forwarders
		}
		if err := h.svc.SaveSetupConfig(r.Context(), token, h.config, input.ApplicationName, input.PublicOrigin, input.Mode, forwarders); err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		_ = apierror.SendOK(w, map[string]bool{"saved": true})
	case "security":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		var input struct {
			BackupPassword string `json:"backup_password"`
			TwoFactor      *bool  `json:"two_factor"`
		}
		if !decodeSetupJSON(w, r, &input) {
			return
		}
		if input.TwoFactor == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		if err := h.svc.SaveSetupSecurity(r.Context(), token, h.config, input.BackupPassword, *input.TwoFactor); err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		_ = apierror.SendOK(w, map[string]bool{"saved": true})
	case "services":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		var input struct {
			HTTPSEnabled     *bool `json:"https_enabled"`
			MultiUserEnabled *bool `json:"enable_multi_user"`
		}
		if !decodeSetupJSON(w, r, &input) {
			return
		}
		if input.HTTPSEnabled == nil || input.MultiUserEnabled == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		if err := h.svc.SaveSetupServices(r.Context(), token, h.config, *input.HTTPSEnabled, *input.MultiUserEnabled); err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		_ = apierror.SendOK(w, map[string]bool{"saved": true})
	case "complete":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		account, err := h.svc.CompleteSetupWizard(r.Context(), token)
		if err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		_ = apierror.SendOK(w, map[string]any{"complete": true, "admin": map[string]any{"id": account.ID, "username": account.Username}})
	case "totp/setup":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		setup, err := h.svc.StartSetupAdminTOTP(r.Context(), token)
		if err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, map[string]string{"secret": setup.Secret, "qr_payload": setup.URI})
	case "totp/verify":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		var input struct {
			Code string `json:"code"`
		}
		if !decodeSetupJSON(w, r, &input) {
			return
		}
		result, err := h.svc.ConfirmSetupAdminTOTP(r.Context(), token, input.Code)
		if err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, result)
	case "totp/recovery-keys/ack":
		if r.Method != http.MethodPost {
			setupMethodNotAllowed(w, http.MethodPost)
			return
		}
		var input struct {
			AcknowledgementID string `json:"acknowledgement_id"`
		}
		if !decodeSetupJSON(w, r, &input) {
			return
		}
		if err := h.svc.AcknowledgeSetupAdminRecoveryKeys(r.Context(), token, input.AcknowledgementID); err != nil {
			h.sendSetupError(w, r, err)
			return
		}
		_ = apierror.SendOK(w, map[string]bool{"acknowledged": true})
	default:
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
	}
}

func setupBearerToken(r *http.Request) string {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}

func decodeSetupJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return false
	}
	return true
}

func (h *Handler) sendSetupError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidSetupToken):
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
	case errors.Is(err, ErrSetupStepOrder):
		progress, stateErr := h.svc.SetupProgress(r.Context())
		if stateErr != nil {
			slog.Error("read setup progress after step-order error", "error", stateErr)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		e := apierror.New(apierror.CodeSetupStepOrder).WithDetails(map[string]any{"pending": progress.Pending})
		_ = apierror.SendError(w, e)
	case errors.Is(err, ErrConflict), errors.Is(err, user.ErrEmailFormat), errors.Is(err, user.ErrEmailLength),
		errors.Is(err, ErrSetupConfigInvalid), errors.Is(err, ErrInvalidCredentials),
		errors.Is(err, user.ErrNameFormat), errors.Is(err, user.ErrNameLength), errors.Is(err, user.ErrNameReserved),
		errors.Is(err, user.ErrPasswordLength), errors.Is(err, user.ErrPasswordComposition), errors.Is(err, user.ErrPasswordWhitespace):
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
	default:
		slog.Error("setup API operation failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
	}
}

func setupMethodNotAllowed(w http.ResponseWriter, method string) {
	w.Header().Set("Allow", method)
	_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
}
