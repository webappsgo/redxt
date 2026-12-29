package admin

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

const (
	adminProfileTokenViewCookie = "redxt_admin_profile_token_view"
	adminProfileTokenViewTTL    = 2 * time.Minute
)

type adminProfileTokenView struct {
	token     string
	name      string
	expiresAt time.Time
}

func (h *Handler) setAdminProfileTokenView(w http.ResponseWriter, r *http.Request, adminID int64, token, name string) {
	expiresAt := time.Now().Add(adminProfileTokenViewTTL)
	h.profileTokenViewsMu.Lock()
	for id, view := range h.profileTokenViews {
		if !time.Now().Before(view.expiresAt) {
			delete(h.profileTokenViews, id)
		}
	}
	h.profileTokenViews[adminID] = adminProfileTokenView{token: token, name: name, expiresAt: expiresAt}
	h.profileTokenViewsMu.Unlock()
	time.AfterFunc(adminProfileTokenViewTTL, func() {
		h.profileTokenViewsMu.Lock()
		if view, ok := h.profileTokenViews[adminID]; ok && view.expiresAt.Equal(expiresAt) {
			delete(h.profileTokenViews, adminID)
		}
		h.profileTokenViewsMu.Unlock()
	})
	http.SetCookie(w, &http.Cookie{Name: adminProfileTokenViewCookie, Value: strconv.FormatInt(adminID, 10), Path: h.config.AdminBasePath(), Expires: expiresAt, MaxAge: int(adminProfileTokenViewTTL.Seconds()), HttpOnly: true, Secure: h.adminRecoveryCookieSecure(r), SameSite: http.SameSiteStrictMode})
}

func (h *Handler) takeAdminProfileTokenView(w http.ResponseWriter, r *http.Request, adminID int64) adminProfileTokenView {
	cookie, err := r.Cookie(adminProfileTokenViewCookie)
	if err != nil {
		return adminProfileTokenView{}
	}
	w.Header().Set("Cache-Control", "no-store")
	cookieAdminID, err := strconv.ParseInt(cookie.Value, 10, 64)
	if err != nil || cookieAdminID != adminID {
		if r.Method != http.MethodHead {
			h.clearAdminProfileTokenViewCookie(w, r)
		}
		return adminProfileTokenView{}
	}
	h.profileTokenViewsMu.Lock()
	defer h.profileTokenViewsMu.Unlock()
	view, ok := h.profileTokenViews[adminID]
	if !ok || !time.Now().Before(view.expiresAt) {
		if r.Method != http.MethodHead {
			h.clearAdminProfileTokenViewCookie(w, r)
		}
		return adminProfileTokenView{}
	}
	if r.Method != http.MethodHead {
		h.clearAdminProfileTokenViewCookie(w, r)
		delete(h.profileTokenViews, adminID)
	}
	return view
}

func (h *Handler) clearAdminProfileTokenViewCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: adminProfileTokenViewCookie, Value: "", Path: h.config.AdminBasePath(), MaxAge: -1, HttpOnly: true, Secure: h.adminRecoveryCookieSecure(r), SameSite: http.SameSiteStrictMode})
}

func (h *Handler) securityPGPProfilePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "adminsecuritypgpprofile", h.translate(w, r, "admin_profile.pgp_title"), map[string]string{"PublicKey": admin.PGPPublicKey})
}

func (h *Handler) profilePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	var prefix, last4, scope string
	var expires any
	err := database.QueryRowContext(r.Context(), h.svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&prefix, &last4, &scope, &expires) },
		`SELECT token_prefix, token_last4, scope, expires_at FROM tokens WHERE owner_type = ? AND owner_id = ? AND name = 'profile' AND revoked_at IS NULL`, string(security.OwnerAdmin), admin.ID)
	token := map[string]any{"Exists": err == nil, "Prefix": prefix, "Last4": last4, "ScopeLabel": h.adminProfileTokenScopeLabel(w, r, scope)}
	if err == nil && expires != nil {
		token["ExpiresAt"] = expires
	}
	view := h.takeAdminProfileTokenView(w, r, admin.ID)
	h.render(w, r, http.StatusOK, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{
		"Username": admin.Username, "Email": admin.Email, "EmailVerified": admin.EmailVerified,
		"NotificationEmail": admin.NotificationEmail, "NotificationEmailVerified": admin.NotificationEmailVerified,
		"EmailVerificationPending": r.URL.Query().Get("verification_pending") == "1",
		"ProfileSaved":             r.URL.Query().Get("saved") == "1", "MinLength": h.config.Server.Security.Password.MinLength,
		"ProfileToken": token, "CreatedToken": view.token,
	})
}

func (h *Handler) adminProfileTokenScopeLabel(w http.ResponseWriter, r *http.Request, scope string) string {
	key := "admin_profile.token.scope_unknown"
	switch security.Scope(scope) {
	case security.ScopeGlobal:
		key = "admin_profile.token.scope_global"
	case security.ScopeReadWrite:
		key = "admin_profile.token.scope_read_write"
	case security.ScopeRead:
		key = "admin_profile.token.scope_read"
	case security.ScopeAgent:
		key = "admin_profile.token.scope_agent"
	}
	return h.translate(w, r, key)
}

func (h *Handler) issueProfileTokenPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	admin, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || !h.verifyProfileTokenProof(r.Context(), admin, r.PostFormValue("current_password"), r.PostFormValue("totp_code")) {
		h.renderErr(w, r, http.StatusUnauthorized, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{"Username": admin.Username, "MinLength": h.config.Server.Security.Password.MinLength}, h.translate(w, r, "admin_profile.token.auth_error"))
		return
	}
	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{"Username": admin.Username, "MinLength": h.config.Server.Security.Password.MinLength}, h.translate(w, r, "admin_profile.token.generate_error"))
		return
	}
	// Preserve the dedicated token's permissions and lifetime across rotations.
	err = database.WithTransaction(r.Context(), h.svc.store.db, func(tx *sql.Tx) error {
		var scope string
		var expires any
		lookupErr := tx.QueryRowContext(r.Context(), `SELECT scope, expires_at FROM tokens WHERE owner_type = ? AND owner_id = ? AND name = 'profile'`, string(security.OwnerAdmin), admin.ID).Scan(&scope, &expires)
		if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
			return lookupErr
		}
		if errors.Is(lookupErr, sql.ErrNoRows) {
			scope = string(security.ScopeGlobal)
			if d := h.config.Server.Security.Tokens.DefaultExpiry.Duration(); d > 0 {
				expires = time.Now().Add(d)
			}
			_, lookupErr = tx.ExecContext(r.Context(), `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, created_at) VALUES (?, ?, 'profile', ?, ?, ?, ?, ?, ?)`, string(security.OwnerAdmin), admin.ID, security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret), scope, expires, database.FormatTime(time.Now()))
			return lookupErr
		}
		_, lookupErr = tx.ExecContext(r.Context(), `UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, scope = ?, expires_at = ?, last_used_at = NULL, revoked_at = NULL, created_at = ? WHERE owner_type = ? AND owner_id = ? AND name = 'profile'`, security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret), scope, expires, database.FormatTime(time.Now()), string(security.OwnerAdmin), admin.ID)
		return lookupErr
	})
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminprofile", h.translate(w, r, "admin_profile.title"), nil, h.translate(w, r, "admin_profile.token.save_error"))
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	h.svc.notifyAdminWebhook(r.Context(), "token_regenerated", "Admin API token regenerated", "An administrator regenerated an API token.", "warning", "")
	h.svc.notifyAdminEvent(r.Context(), admin.ID, "token_regenerated", h.translate(w, r, "admin_profile.token.notification_title"), h.translate(w, r, "admin_profile.token.notification_body"), "/profile", "token_regenerated", map[string]string{
		"token_name": "profile", "ip": ip, "timestamp": time.Now().UTC().Format(time.RFC1123),
	})
	h.setAdminProfileTokenView(w, r, admin.ID, secret, "profile")
	redirect(w, r, h.config.AdminBasePath()+"/"+admin.Username+"/profile?token_issued=1")
}

func (h *Handler) adoptProfileTokenPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	admin, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil || !h.verifyProfileTokenProof(r.Context(), admin, r.PostFormValue("current_password"), r.PostFormValue("totp_code")) {
		h.profileTokenAdoptionError(w, r, admin)
		return
	}
	presented := strings.TrimSpace(r.PostFormValue("existing_token"))
	info, parseErr := security.ParseToken(presented)
	if parseErr != nil || info.OwnerType != security.OwnerAdmin || (h.config.Server.Token != "" && security.VerifyTokenHash(presented, security.HashToken(h.config.Server.Token))) {
		if err := h.svc.recordAdminFactorFailure(r.Context(), admin.ID); err != nil {
			slog.Error("admin profile token adoption failure counter update failed", "error", err)
		}
		h.profileTokenAdoptionError(w, r, admin)
		return
	}
	store := serverstore.New(h.svc.store.db)
	token, err := store.TokenByHash(r.Context(), security.HashToken(presented))
	if err != nil || !security.VerifyTokenHash(presented, token.Hash) || token.OwnerType != string(security.OwnerAdmin) || token.OwnerID != admin.ID || token.Scope == string(security.ScopeAgent) || !token.RevokedAt.IsZero() || (!token.ExpiresAt.IsZero() && !time.Now().Before(token.ExpiresAt)) {
		if failureErr := h.svc.recordAdminFactorFailure(r.Context(), admin.ID); failureErr != nil {
			slog.Error("admin profile token adoption failure counter update failed", "error", failureErr)
		}
		h.profileTokenAdoptionError(w, r, admin)
		return
	}
	var replacedTokenID int64
	if token.Name != "profile" {
		err = database.WithTransaction(r.Context(), h.svc.store.db, func(tx *sql.Tx) error {
			lookupErr := tx.QueryRowContext(r.Context(), `SELECT id FROM tokens WHERE owner_type = ? AND owner_id = ? AND name = 'profile' AND id <> ? AND revoked_at IS NULL`, string(security.OwnerAdmin), admin.ID, token.ID).Scan(&replacedTokenID)
			if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
				return lookupErr
			}
			if replacedTokenID > 0 {
				_, err := tx.ExecContext(r.Context(), `UPDATE tokens SET revoked_at = ?, name = ? WHERE id = ?`, database.FormatTime(time.Now()), "revoked-profile-"+strconv.FormatInt(replacedTokenID, 10), replacedTokenID)
				if err != nil {
					return err
				}
			}
			_, err = tx.ExecContext(r.Context(), `UPDATE tokens SET name = 'profile' WHERE id = ? AND owner_type = ? AND owner_id = ?`, token.ID, string(security.OwnerAdmin), admin.ID)
			return err
		})
		if err != nil {
			h.profileTokenAdoptionError(w, r, admin)
			return
		}
	}
	if h.audit != nil {
		var replaced any
		if replacedTokenID > 0 {
			replaced = replacedTokenID
		}
		h.audit("admin.profile_token_adopted", admin.Username, map[string]any{"token_id": token.ID, "replaced_token_id": replaced}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/"+admin.Username+"/profile?token_adopted=1")
}

func (h *Handler) verifyProfileTokenProof(ctx context.Context, admin Admin, password, secondFactor string) bool {
	valid, err := security.VerifyPassword(password, admin.PasswordHash)
	if err != nil || !valid {
		return false
	}
	enabled, err := h.svc.TwoFactorEnabled(ctx, admin.ID)
	if err != nil {
		return false
	}
	return !enabled || h.svc.VerifyAdminSecondFactor(ctx, admin.ID, secondFactor) == nil
}

func (h *Handler) profileTokenAdoptionError(w http.ResponseWriter, r *http.Request, admin Admin) {
	h.renderErr(w, r, http.StatusBadRequest, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{"Username": admin.Username, "MinLength": h.config.Server.Security.Password.MinLength, "ProfileToken": map[string]any{}}, h.translate(w, r, "admin_profile.token.adopt_error"))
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
	keepSessionHash := ""
	if cookie, err := r.Cookie(SessionCookieName(h.config)); err == nil && cookie.Value != "" {
		keepSessionHash = security.HashToken(cookie.Value)
	}
	err := h.svc.ChangePassword(r.Context(), admin.ID, r.PostFormValue("current_password"), r.PostFormValue("new_password"), keepSessionHash)
	if err != nil {
		status, message := http.StatusInternalServerError, h.translate(w, r, "admin_profile.save_error")
		switch {
		case errors.Is(err, ErrInvalidCredentials):
			status, message = http.StatusUnauthorized, h.translate(w, r, "admin_profile.current_password_error")
		case errors.Is(err, user.ErrPasswordRecentlyUsed):
			status, message = http.StatusBadRequest, h.translate(w, r, "admin_profile.password_recently_used")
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
	redirect(w, r, h.config.AdminBasePath()+"/"+admin.Username+"/profile")
}

func (h *Handler) saveSecurityPGPProfile(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		http.Error(w, h.translate(w, r, "admin_profile.pgp_invalid_form"), http.StatusBadRequest)
		return
	}
	publicKey := strings.TrimSpace(r.PostFormValue("pgp_public_key"))
	if len(publicKey) > 16<<10 || !utf8.ValidString(publicKey) || strings.ContainsRune(publicKey, '\x00') {
		http.Error(w, h.translate(w, r, "admin_profile.pgp_invalid_key"), http.StatusBadRequest)
		return
	}
	if publicKey != "" {
		if err := security.ValidatePGPPublicKey(publicKey); err != nil {
			http.Error(w, h.translate(w, r, "admin_profile.pgp_invalid_key"), http.StatusBadRequest)
			return
		}
	}
	if err := h.svc.store.UpdatePGPPublicKey(r.Context(), admin.ID, publicKey); err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminsecuritypgpprofile", h.translate(w, r, "admin_profile.pgp_title"), map[string]string{"PublicKey": publicKey}, h.translate(w, r, "admin_profile.pgp_save_error"))
		return
	}
	if h.audit != nil {
		h.audit("security.admin_pgp_key_updated", admin.Username, map[string]any{"configured": publicKey != ""}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/"+admin.Username+"/profile/security/pgp?saved=1")
}
