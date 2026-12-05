package admin

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/user"
)

func (h *Handler) securityPGPProfilePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "adminsecuritypgpprofile", "Security notification key", map[string]string{"PublicKey": admin.PGPPublicKey})
}

func (h *Handler) profilePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{
		"Username": admin.Username, "MinLength": h.config.Server.Security.Password.MinLength,
	})
}

func (h *Handler) changePasswordPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{"Username": admin.Username, "MinLength": h.config.Server.Security.Password.MinLength}, h.translate(w, r, "admin_profile.form_error"))
		return
	}
	err := h.svc.ChangePassword(r.Context(), admin.ID, r.PostFormValue("current_password"), r.PostFormValue("new_password"))
	if err != nil {
		status, message := http.StatusInternalServerError, h.translate(w, r, "admin_profile.save_error")
		switch {
		case errors.Is(err, ErrInvalidCredentials):
			status, message = http.StatusUnauthorized, h.translate(w, r, "admin_profile.current_password_error")
		case errors.Is(err, user.ErrPasswordLength), errors.Is(err, user.ErrPasswordComposition), errors.Is(err, user.ErrPasswordWhitespace):
			status, message = http.StatusBadRequest, h.translate(w, r, "admin_profile.policy_error")
		}
		h.renderErr(w, r, status, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{"Username": admin.Username, "MinLength": h.config.Server.Security.Password.MinLength}, message)
		return
	}
	if h.audit != nil {
		ip := r.RemoteAddr
		if h.clientIP != nil {
			ip = h.clientIP(r)
		}
		h.audit("admin.password_changed", admin.Username, map[string]any{"ip": ip}, true)
	}
	ClearSessionCookie(w, r, h.config, h.isHTTPS)
	redirect(w, r, "/server/auth/login")
}

func (h *Handler) saveSecurityPGPProfile(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}
	publicKey := strings.TrimSpace(r.PostFormValue("pgp_public_key"))
	if len(publicKey) > 16<<10 || !utf8.ValidString(publicKey) || strings.ContainsRune(publicKey, '\x00') {
		http.Error(w, "Invalid OpenPGP public key", http.StatusBadRequest)
		return
	}
	if publicKey != "" {
		if err := security.ValidatePGPPublicKey(publicKey); err != nil {
			http.Error(w, "Invalid OpenPGP public key", http.StatusBadRequest)
			return
		}
	}
	if err := h.svc.store.UpdatePGPPublicKey(r.Context(), admin.ID, publicKey); err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecuritypgpprofile", "Security notification key", map[string]string{"PublicKey": publicKey}, "Could not save security notification key")
		return
	}
	if h.audit != nil {
		h.audit("security.admin_pgp_key_updated", admin.Username, map[string]any{"configured": publicKey != ""}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/"+admin.Username+"/profile/security/pgp?saved=1")
}
