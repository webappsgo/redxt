package handler

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"html"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

type externalLoginProviderLink struct {
	Name        string
	DisplayName string
	Path        string
}

type pendingExternalIdentity struct {
	Kind         string   `json:"kind"`
	AccountType  string   `json:"account_type"`
	Provider     string   `json:"provider"`
	ExternalID   string   `json:"external_id"`
	Username     string   `json:"username"`
	Email        string   `json:"email"`
	DisplayName  string   `json:"display_name"`
	Groups       []string `json:"groups"`
	Role         string   `json:"role"`
	IDPSID       string   `json:"idp_sid"`
	APIStateHash string   `json:"api_state_hash,omitempty"`
}

type externalUsernamePage struct {
	CSRF     string
	Username string
	Editable bool
	Admin    bool
	Error    string
}

func (h *Handler) oidcProvider(name string) (map[string]any, bool) {
	family := h.config.Server.Auth.OIDC
	if !family.Enabled || name == "" {
		return nil, false
	}
	for _, provider := range family.Providers {
		providerName, _ := provider["name"].(string)
		enabled, configured := provider["enabled"].(bool)
		if providerName == name && (!configured || enabled) && oidcProviderReady(provider) {
			return provider, true
		}
	}
	return nil, false
}

func oidcProviderReady(provider map[string]any) bool {
	return externalProviderString(provider["issuer"]) != "" && externalProviderString(provider["client_id"]) != "" && externalProviderString(provider["client_secret"]) != ""
}

func externalProviderString(value any) string {
	text, _ := value.(string)
	return strings.TrimSpace(text)
}

func (h *Handler) initializeOIDCProviders() {
	if h == nil || h.config == nil || !h.config.Server.Auth.OIDC.Enabled {
		return
	}
	for _, provider := range h.config.Server.Auth.OIDC.Providers {
		enabled, configured := provider["enabled"].(bool)
		if (configured && !enabled) || oidcProviderReady(provider) {
			continue
		}
		name := externalProviderString(provider["name"])
		if name == "" {
			name = "<unnamed>"
		}
		reason := "issuer, client_id, and client_secret are required"
		log.Printf("WARNING: OIDC provider %q is disabled: %s", name, reason)
		if h.admin != nil {
			h.admin.NotifySecurityAlert(context.Background(), "external_auth_provider_unavailable", map[string]any{"provider": name, "kind": "OIDC", "reason": reason})
		}
	}
}

func (h *Handler) samlProvider(name string) (map[string]any, bool) {
	family := h.config.Server.Auth.SAML
	if !family.Enabled || name == "" {
		return nil, false
	}
	for _, provider := range family.Providers {
		providerName, _ := provider["name"].(string)
		enabled, configured := provider["enabled"].(bool)
		if providerName == name && (!configured || enabled) {
			if _, err := h.cachedSAMLClient(context.Background(), provider); err != nil {
				return nil, false
			}
			return provider, true
		}
	}
	return nil, false
}

func (h *Handler) ldapProvider(name string) (map[string]any, bool) {
	family := h.config.Server.Auth.LDAP
	if !family.Enabled || name == "" {
		return nil, false
	}
	for _, provider := range family.Providers {
		providerName, _ := provider["name"].(string)
		enabled, configured := provider["enabled"].(bool)
		if providerName == name && (!configured || enabled) {
			if _, err := h.ldapClient(provider); err != nil {
				return nil, false
			}
			return provider, true
		}
	}
	return nil, false
}

func (h *Handler) externalProvider(kind, name string) (map[string]any, bool) {
	switch kind {
	case "oidc":
		return h.oidcProvider(name)
	case "saml":
		return h.samlProvider(name)
	case "ldap":
		return h.ldapProvider(name)
	default:
		return nil, false
	}
}

func externalIdentitySource(kind, name string) string { return kind + ":" + name }

func (h *Handler) ExternalAuthProviderCondition(condition string) bool {
	if h == nil || h.config == nil {
		return false
	}
	var family config.AuthProviderFamily
	var kind string
	switch condition {
	case "auth.oidc.has_enabled_provider":
		family, kind = h.config.Server.Auth.OIDC, "oidc"
	case "auth.ldap.has_enabled_provider":
		family, kind = h.config.Server.Auth.LDAP, "ldap"
	case "auth.saml.has_enabled_provider":
		family, kind = h.config.Server.Auth.SAML, "saml"
	default:
		return false
	}
	if !family.Enabled {
		return false
	}
	for _, provider := range family.Providers {
		name := externalProviderString(provider["name"])
		var active bool
		switch kind {
		case "oidc":
			_, active = h.oidcProvider(name)
		case "ldap":
			_, active = h.ldapProvider(name)
		case "saml":
			_, active = h.samlProvider(name)
		}
		if active {
			return true
		}
	}
	return false
}

func (h *Handler) externalLoginProviders() []externalLoginProviderLink {
	family := h.config.Server.Auth.OIDC
	providers := make([]externalLoginProviderLink, 0, len(family.Providers)+2)
	if family.Enabled {
		for _, provider := range family.Providers {
			name, _ := provider["name"].(string)
			displayName, _ := provider["display_name"].(string)
			enabled, configured := provider["enabled"].(bool)
			if name != "" && (!configured || enabled) && oidcProviderReady(provider) {
				if displayName == "" {
					displayName = "OIDC: " + name
				}
				providers = append(providers, externalLoginProviderLink{Name: name, DisplayName: displayName, Path: "/server/auth/oidc/" + url.PathEscape(name)})
			}
		}
	}
	if h.config.Server.Auth.LDAP.Enabled {
		if len(h.enabledLDAPProviders()) > 0 {
			providers = append(providers, externalLoginProviderLink{DisplayName: "LDAP", Path: "/server/auth/ldap"})
		}
	}
	if h.config.Server.Auth.SAML.Enabled {
		for _, provider := range h.config.Server.Auth.SAML.Providers {
			name, _ := provider["name"].(string)
			if _, enabled := h.samlProvider(name); enabled {
				providers = append(providers, externalLoginProviderLink{DisplayName: "SAML", Path: "/server/auth/saml"})
				break
			}
		}
	}
	return providers
}

func (h *Handler) enabledLDAPProviders() []externalLoginProviderLink {
	providers := make([]externalLoginProviderLink, 0, len(h.config.Server.Auth.LDAP.Providers))
	if !h.config.Server.Auth.LDAP.Enabled {
		return providers
	}
	for _, provider := range h.config.Server.Auth.LDAP.Providers {
		name, _ := provider["name"].(string)
		displayName, _ := provider["display_name"].(string)
		if _, enabled := h.ldapProvider(name); !enabled {
			continue
		}
		if displayName == "" {
			displayName = name
		}
		providers = append(providers, externalLoginProviderLink{Name: name, DisplayName: displayName, Path: "/server/auth/ldap/" + url.PathEscape(name)})
	}
	return providers
}

func (h *Handler) oidcStart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.oidcProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	callbackPath := "/server/auth/oidc/" + url.PathEscape(name) + "/callback"
	callbackURL := h.publicURLs.BuildURL(r, callbackPath)
	if callbackURL == "" {
		h.externalAuthFailure(w, r, "oidc", name, "callback origin unavailable")
		return
	}
	client, err := externalauth.NewOIDCClient(r.Context(), provider, callbackURL)
	if err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "provider unavailable")
		return
	}
	state, err := security.GenerateOneShotToken()
	if err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "transaction creation failed")
		return
	}
	nonce, err := security.GenerateOneShotToken()
	if err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "transaction creation failed")
		return
	}
	verifier, err := security.RandomString(64)
	if err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "transaction creation failed")
		return
	}
	db := h.externalAuthDatabase()
	if db == nil || (r.Method != http.MethodHead && externalauth.SaveTransaction(r.Context(), db, "oidc", name, state, nonce, verifier, 5*time.Minute) != nil) {
		h.externalAuthFailure(w, r, "oidc", name, "transaction creation failed")
		return
	}
	http.Redirect(w, r, client.AuthorizationURL(state, nonce, verifier), http.StatusFound)
}

func (h *Handler) beginExternalUsername(w http.ResponseWriter, r *http.Request, identity pendingExternalIdentity) bool {
	cookie, err := security.GenerateOneShotToken()
	if err != nil {
		h.externalAuthFailure(w, r, identity.Kind, identity.Provider, "onboarding unavailable")
		return false
	}
	payload, err := json.Marshal(identity)
	if err != nil || externalauth.SavePending(r.Context(), h.externalAuthDatabase(), cookie, payload, 5*time.Minute) != nil {
		h.externalAuthFailure(w, r, identity.Kind, identity.Provider, "onboarding unavailable")
		return false
	}
	h.setExternalPreauthCookie(w, r, cookie)
	redirect(w, r, "/server/auth/external/username")
	return true
}

func (h *Handler) setExternalPreauthCookie(w http.ResponseWriter, r *http.Request, cookie string) {
	http.SetCookie(w, &http.Cookie{
		Name: "external_auth_pre", Value: cookie, Path: "/server/auth/external/username",
		MaxAge: int((5 * time.Minute).Seconds()), HttpOnly: true,
		Secure: h.cookieSecure(h.config.Server.Session.Secure, r), SameSite: sameSite(h.config.Server.Session.SameSite),
	})
}

func (h *Handler) apiOIDCStart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.oidcProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	callbackURL := h.publicURLs.BuildURL(r, "/server/auth/oidc/"+url.PathEscape(name)+"/callback")
	if callbackURL == "" {
		_ = apierror.SendErrorCode(w, apierror.CodePublicOriginRequired)
		return
	}
	client, err := externalauth.NewOIDCClient(r.Context(), provider, callbackURL)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	state, err := security.GenerateOneShotToken()
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	nonce, err := security.GenerateOneShotToken()
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	verifier, err := security.RandomString(64)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	requestID, err := security.GenerateOneShotToken()
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if err := externalauth.SaveAPITransaction(r.Context(), h.externalAuthDatabase(), name, state, nonce, verifier, requestID, 5*time.Minute); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	sendOK(w, map[string]string{"redirect_url": client.AuthorizationURL(state, nonce, verifier), "request_id": requestID})
}

func (h *Handler) apiOIDCCallbackExchange(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	if _, enabled := h.oidcProvider(name); !enabled {
		http.NotFound(w, r)
		return
	}
	var body struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
	}
	if _, err := bind(r, &body); err != nil || body.RequestID == "" {
		writeInvalidOIDCRequest(w)
		return
	}
	result, pending, err := externalauth.PollAPITransaction(r.Context(), h.externalAuthDatabase(), name, body.RequestID, body.Code)
	if err != nil {
		writeInvalidOIDCRequest(w)
		return
	}
	if pending {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]string{"status": "pending"}})
		return
	}
	cipher, err := security.NewCipher(h.config.Server.Security.EncryptionKey, h.config.Server.Security.EncryptionKeyVersion)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	plaintext, err := cipher.Decrypt(result)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	var response any
	if json.Unmarshal(plaintext, &response) != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	sendOK(w, response)
}

func writeInvalidOIDCRequest(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": "The login request is invalid or expired."})
}

func (h *Handler) completeOIDCAPI(w http.ResponseWriter, r *http.Request, stateHash string, payload any) bool {
	return h.completeExternalAPI(w, r, "oidc", r.PathValue("provider"), stateHash, payload)
}

func (h *Handler) completeExternalAPI(w http.ResponseWriter, r *http.Request, kind, provider, stateHash string, payload any) bool {
	if stateHash == "" {
		return false
	}
	result, err := json.Marshal(payload)
	if err != nil {
		_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), kind, stateHash)
		h.externalAuthFailure(w, r, kind, provider, "login failed")
		return true
	}
	cipher, err := security.NewCipher(h.config.Server.Security.EncryptionKey, h.config.Server.Security.EncryptionKeyVersion)
	if err != nil {
		_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), kind, stateHash)
		h.externalAuthFailure(w, r, kind, provider, "login failed")
		return true
	}
	encryptedResult, err := cipher.Encrypt(result)
	if err != nil {
		_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), kind, stateHash)
		h.externalAuthFailure(w, r, kind, provider, "login failed")
		return true
	}
	code, err := security.GenerateOneShotToken()
	if err != nil || externalauth.CompleteAPITransaction(r.Context(), h.externalAuthDatabase(), stateHash, code, encryptedResult) != nil {
		_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), kind, stateHash)
		h.externalAuthFailure(w, r, kind, provider, "login failed")
		return true
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><meta name=\"viewport\" content=\"width=device-width\"><title>Sign-in complete</title><body><p>Sign-in complete. Return to your app.</p><p>One-time code: <code>" + html.EscapeString(code) + "</code></p></body></html>"))
	return true
}

func (h *Handler) externalUsernamePage(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("external_auth_pre")
	if (err != nil || cookie.Value == "") && r.URL.Query().Get("request_id") != "" {
		for _, provider := range h.enabledLDAPProviders() {
			_, preauth, bindErr := externalauth.BindAPIOnboarding(r.Context(), h.externalAuthDatabase(), "ldap", provider.Name, r.URL.Query().Get("request_id"))
			if bindErr == nil {
				h.setExternalPreauthCookie(w, r, preauth)
				http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
				return
			}
		}
	}
	if err != nil || cookie.Value == "" {
		h.externalAuthFailure(w, r, "external", "", "onboarding expired")
		return
	}
	payload, err := externalauth.LoadPending(r.Context(), h.externalAuthDatabase(), cookie.Value)
	if err != nil {
		h.externalAuthFailure(w, r, "external", "", "onboarding expired")
		return
	}
	var pending pendingExternalIdentity
	if json.Unmarshal(payload, &pending) != nil || !h.pendingProviderEnabled(pending) {
		h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "provider unavailable")
		return
	}
	candidate, suggested, err := h.externalUsernameCandidate(r.Context(), pending)
	if err != nil {
		h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "username unavailable")
		return
	}
	if !suggested && candidate == "" {
		message := "Choose a valid username to continue."
		if pending.AccountType == "user" && !h.pendingUsernameEditable(pending) {
			message = "This account cannot be created automatically; contact the administrator."
		}
		page := externalUsernamePage{CSRF: h.csrfToken(w, r), Admin: pending.AccountType == "admin", Error: message}
		h.render(w, r, http.StatusConflict, "externalusername", "Choose a username", page)
		return
	}
	page := externalUsernamePage{CSRF: h.csrfToken(w, r), Username: candidate, Editable: h.pendingUsernameEditable(pending), Admin: pending.AccountType == "admin"}
	h.render(w, r, http.StatusOK, "externalusername", "Choose a username", page)
}

func (h *Handler) externalUsernameSubmit(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(r); err != nil {
		h.externalAuthFailure(w, r, "external", "", "onboarding rejected")
		return
	}
	cookie, err := r.Cookie("external_auth_pre")
	csrf, csrfErr := r.Cookie(middleware.DefaultCSRFCookie)
	if err != nil || csrfErr != nil || subtle.ConstantTimeCompare([]byte(formValue(r, "csrf_token")), []byte(csrf.Value)) != 1 {
		h.externalAuthFailure(w, r, "external", "", "onboarding rejected")
		return
	}
	payload, err := externalauth.LoadPending(r.Context(), h.externalAuthDatabase(), cookie.Value)
	if err != nil {
		h.externalAuthFailure(w, r, "external", "", "onboarding expired")
		return
	}
	var pending pendingExternalIdentity
	if json.Unmarshal(payload, &pending) != nil || !h.pendingProviderEnabled(pending) {
		h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "provider unavailable")
		return
	}
	name := strings.TrimSpace(formValue(r, "username"))
	if !h.pendingUsernameEditable(pending) && name != pending.Username {
		h.externalUsernameError(w, r, pending, "Accept the suggested username to continue.", name)
		return
	}
	if pending.AccountType == "admin" {
		name, err = user.ValidateAdminName(name)
	} else {
		name, err = user.ValidateUsername(name)
	}
	if err != nil || !h.externalUsernameAvailable(r.Context(), pending.AccountType, name) {
		h.externalUsernameError(w, r, pending, "That username is unavailable. Choose another.", name)
		return
	}
	if pending.AccountType == "admin" {
		password := r.PostFormValue("password")
		confirmation := r.PostFormValue("confirm_password")
		if h.admin.ValidateExternalAdminPassword(password, confirmation) != nil {
			h.externalUsernameError(w, r, pending, "Enter matching valid local fallback passwords.", name)
			return
		}
		if _, err := externalauth.ConsumePending(r.Context(), h.externalAuthDatabase(), cookie.Value); err != nil {
			h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "onboarding expired")
			return
		}
		h.clearExternalPreauthCookie(w, r)
		account, createErr := h.admin.CreateExternalAdmin(r.Context(), admin.ExternalAdminInput{
			Source: externalIdentitySource(pending.Kind, pending.Provider), ExternalID: pending.ExternalID, Username: name,
			Email: pending.Email, Groups: pending.Groups, AdminMatch: true,
		}, name, password, confirmation)
		if createErr != nil {
			if pending.APIStateHash != "" {
				_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), pending.Kind, pending.APIStateHash)
			}
			// Keep the browser transaction retryable when policy validation fails.
			h.externalUsernameError(w, r, pending, "The account could not be created. Check the fields and try again.", name)
			return
		}
		if pending.APIStateHash != "" {
			token, account, partial, loginErr := h.admin.CompleteExternalAPILogin(r.Context(), account.ID, h.clientIP(r), r.UserAgent(), externalIdentitySource(pending.Kind, pending.Provider), pending.IDPSID, pending.ExternalID)
			if loginErr != nil {
				_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), pending.Kind, pending.APIStateHash)
				h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "login failed")
				return
			}
			payload := map[string]any{"requires_2fa": partial}
			if partial {
				payload["partial_token"] = token
			} else {
				payload["token"] = token
				payload["admin"] = map[string]any{"id": account.ID, "username": account.Username}
			}
			h.completeExternalAPI(w, r, pending.Kind, pending.Provider, pending.APIStateHash, payload)
			return
		}
		h.completeExternalAdminBrowserLogin(w, r, account.ID, pending)
		return
	}
	if _, err := externalauth.ConsumePending(r.Context(), h.externalAuthDatabase(), cookie.Value); err != nil {
		h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "onboarding expired")
		return
	}
	h.clearExternalPreauthCookie(w, r)
	account, _, createErr := h.svc.SyncExternalUser(r.Context(), service.ExternalUserInput{
		Source: externalIdentitySource(pending.Kind, pending.Provider), ExternalID: pending.ExternalID, Username: name,
		Email: pending.Email, DisplayName: pending.DisplayName, Groups: pending.Groups,
		Role: pending.Role, AutoRegister: true,
	})
	if createErr != nil {
		if pending.APIStateHash != "" {
			_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), pending.Kind, pending.APIStateHash)
		}
		h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "account creation failed")
		return
	}
	result, loginErr := h.svc.CompleteExternalLogin(r.Context(), account.ID, h.clientIP(r), r.UserAgent(), externalIdentitySource(pending.Kind, pending.Provider), pending.IDPSID, pending.ExternalID)
	if loginErr != nil {
		if pending.APIStateHash != "" {
			_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), pending.Kind, pending.APIStateHash)
		}
		h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "login failed")
		return
	}
	if pending.APIStateHash != "" {
		payload := map[string]any{"requires_2fa": result.TwoFactorPending}
		if result.TwoFactorPending {
			payload["partial_token"] = result.PartialToken
		} else {
			issued, issueErr := h.svc.IssueLoginToken(r.Context(), account.ID)
			if issueErr != nil {
				_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), pending.Kind, pending.APIStateHash)
				h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "login failed")
				return
			}
			payload["token"] = issued.Secret
			payload["user"] = h.requestUserView(r, result.User)
			payload["password_change_required"] = result.User.MustChangePassword
		}
		if h.completeExternalAPI(w, r, pending.Kind, pending.Provider, pending.APIStateHash, payload) {
			return
		}
	}
	h.finishExternalUserLogin(w, r, result)
}

func (h *Handler) clearExternalPreauthCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: "external_auth_pre", Value: "", Path: "/server/auth/external/username", MaxAge: -1,
		HttpOnly: true, Secure: h.cookieSecure(h.config.Server.Session.Secure, r),
		SameSite: sameSite(h.config.Server.Session.SameSite),
	})
}

func (h *Handler) externalUsernameError(w http.ResponseWriter, r *http.Request, pending pendingExternalIdentity, message, username string) {
	page := externalUsernamePage{CSRF: h.csrfToken(w, r), Username: username, Editable: h.pendingUsernameEditable(pending), Admin: pending.AccountType == "admin", Error: message}
	h.render(w, r, http.StatusUnprocessableEntity, "externalusername", "Choose a username", page)
}

func (h *Handler) pendingUsernameEditable(pending pendingExternalIdentity) bool {
	if pending.AccountType == "admin" {
		return true
	}
	provider, _ := h.externalProvider(pending.Kind, pending.Provider)
	resolution, _ := provider["username_resolution"].(map[string]any)
	editable, configured := resolution["allow_custom_on_first_login"].(bool)
	return !configured || editable
}

func (h *Handler) pendingProviderEnabled(pending pendingExternalIdentity) bool {
	if pending.Provider == "" || (pending.Kind != "oidc" && pending.Kind != "saml" && pending.Kind != "ldap") {
		return false
	}
	provider, enabled := h.externalProvider(pending.Kind, pending.Provider)
	if !enabled {
		return false
	}
	if pending.AccountType == "admin" {
		return matchesAny(pending.Groups, providerStringList(provider["admin_groups"]))
	}
	return pending.AccountType == "user" && boolValue(provider["auto_register"])
}

func externalUsernameBase(username, email string) string {
	candidate := strings.TrimSpace(username)
	if candidate == "" {
		candidate = strings.TrimSpace(email)
	}
	candidate = strings.TrimPrefix(candidate, "@")
	if at := strings.IndexByte(candidate, '@'); at >= 0 {
		candidate = candidate[:at]
	}
	return user.NormalizeName(candidate)
}

func (h *Handler) externalUsernameCandidate(ctx context.Context, pending pendingExternalIdentity) (string, bool, error) {
	base := externalUsernameBase(pending.Username, pending.Email)
	if h.externalUsernameAvailable(ctx, pending.AccountType, base) {
		return base, true, nil
	}
	if pending.AccountType == "user" {
		provider, _ := h.externalProvider(pending.Kind, pending.Provider)
		mode, _ := nestedString(provider["username_resolution"], "mode")
		if mode == "reject_if_conflict" {
			return "", false, nil
		}
	}
	if len(base) > 32 {
		base = base[:32]
	}
	for attempt := 0; attempt < 100; attempt++ {
		n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
		if err != nil {
			return "", false, err
		}
		candidate := strings.TrimRight(base, "-") + n.Text(10)
		if h.externalUsernameAvailable(ctx, pending.AccountType, candidate) {
			return candidate, true, nil
		}
	}
	return "", false, errors.New("external auth: username candidates exhausted")
}

func (h *Handler) externalUsernameAvailable(ctx context.Context, kind, name string) bool {
	if kind == "admin" {
		if _, err := user.ValidateAdminName(name); err != nil {
			return false
		}
		available, err := h.admin.ExternalAdminUsernameAvailable(ctx, name)
		return err == nil && available
	}
	if _, err := user.ValidateUsername(name); err != nil {
		return false
	}
	if _, err := h.svc.Store().UserByUsername(ctx, name); !errors.Is(err, store.ErrNotFound) {
		return false
	}
	_, err := h.svc.Store().OrgBySlug(ctx, name)
	return errors.Is(err, store.ErrNotFound)
}

func nestedString(value any, key string) (string, bool) {
	values, ok := value.(map[string]any)
	if !ok {
		return "", false
	}
	text, ok := values[key].(string)
	return text, ok
}

func (h *Handler) completeExternalAdminBrowserLogin(w http.ResponseWriter, r *http.Request, adminID int64, pending pendingExternalIdentity) {
	token, _, partial, err := h.admin.CompleteExternalLogin(r.Context(), adminID, h.clientIP(r), r.UserAgent(), externalIdentitySource(pending.Kind, pending.Provider), pending.IDPSID, pending.ExternalID)
	if err != nil {
		h.externalAuthFailure(w, r, pending.Kind, pending.Provider, "login failed")
		return
	}
	if partial {
		h.setPartialSession(w, r, token)
		h.rotateCSRFCookie(w, r)
		redirect(w, r, "/server/auth/2fa")
		return
	}
	admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
	h.rotateCSRFCookie(w, r)
	redirect(w, r, h.config.AdminBasePath()+"/")
}

func (h *Handler) finishExternalUserLogin(w http.ResponseWriter, r *http.Request, result service.LoginResult) {
	if result.TwoFactorPending {
		h.setPartialSession(w, r, result.PartialToken)
		h.rotateCSRFCookie(w, r)
		redirect(w, r, "/server/auth/2fa")
		return
	}
	h.setSession(w, r, result.SessionToken)
	h.rotateCSRFCookie(w, r)
	redirect(w, r, "/users")
}

func (h *Handler) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := r.PathValue("provider")
	provider, enabled := h.oidcProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if r.URL.Query().Get("error") != "" || state == "" || code == "" {
		h.externalAuthFailure(w, r, "oidc", name, "callback rejected")
		return
	}
	transaction, err := externalauth.ConsumeTransaction(r.Context(), h.externalAuthDatabase(), "oidc", name, state)
	if err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "state validation failed")
		return
	}
	apiKeepTransaction := false
	if transaction.Kind == "oidc_api" {
		defer func() {
			if !apiKeepTransaction {
				_ = externalauth.FailAPITransaction(r.Context(), h.externalAuthDatabase(), transaction.StateHash)
			}
		}()
	}
	callbackURL := h.publicURLs.BuildURL(r, "/server/auth/oidc/"+url.PathEscape(name)+"/callback")
	client, err := externalauth.NewOIDCClient(r.Context(), provider, callbackURL)
	if err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "provider unavailable")
		return
	}
	identity, err := client.Exchange(r.Context(), code, transaction.CodeVerifier, transaction.Nonce)
	if err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "identity validation failed")
		return
	}
	source := "oidc:" + name
	if h.admin == nil {
		h.externalAuthFailure(w, r, "oidc", name, "account service unavailable")
		return
	}
	if matchesAny(identity.Groups, providerStringList(provider["admin_groups"])) {
		account, lookupErr := h.admin.ExternalAdminByIdentity(r.Context(), source, identity.Subject)
		if errors.Is(lookupErr, admin.ErrNotFound) {
			apiKeepTransaction = h.beginExternalUsername(w, r, pendingExternalIdentity{
				Kind: "oidc", AccountType: "admin", Provider: name, ExternalID: identity.Subject,
				Username: identity.Username, Email: identity.Email, DisplayName: identity.Name,
				Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"]), IDPSID: identity.SessionID,
				APIStateHash: transaction.StateHash,
			})
			return
		}
		if lookupErr != nil {
			h.externalAuthFailure(w, r, "oidc", name, "account lookup failed")
			return
		}
		account, _, syncErr := h.admin.SyncExternalAdmin(r.Context(), admin.ExternalAdminInput{
			Source: source, ExternalID: identity.Subject, Email: identity.Email,
			Groups: identity.Groups, AdminMatch: true,
		})
		if syncErr != nil {
			h.externalAuthFailure(w, r, "oidc", name, "account mapping failed")
			return
		}
		var token string
		var partial bool
		var loginErr error
		if transaction.Kind == "oidc_api" {
			token, account, partial, loginErr = h.admin.CompleteExternalAPILogin(r.Context(), account.ID, h.clientIP(r), r.UserAgent(), source, identity.SessionID, identity.Subject)
		} else {
			token, _, partial, loginErr = h.admin.CompleteExternalLogin(r.Context(), account.ID, h.clientIP(r), r.UserAgent(), source, identity.SessionID, identity.Subject)
		}
		if loginErr != nil {
			h.externalAuthFailure(w, r, "oidc", name, "login failed")
			return
		}
		if partial {
			if transaction.Kind == "oidc_api" {
				h.completeOIDCAPI(w, r, transaction.StateHash, map[string]any{"requires_2fa": true, "partial_token": token})
				apiKeepTransaction = true
				return
			}
			h.setPartialSession(w, r, token)
			h.rotateCSRFCookie(w, r)
			redirect(w, r, "/server/auth/2fa")
			return
		}
		if transaction.Kind == "oidc_api" {
			h.completeOIDCAPI(w, r, transaction.StateHash, map[string]any{"token": token, "requires_2fa": false, "admin": map[string]any{"id": account.ID, "username": account.Username}})
			apiKeepTransaction = true
			return
		}
		admin.SetSessionCookie(w, r, h.config, token, h.isHTTPS)
		h.rotateCSRFCookie(w, r)
		redirect(w, r, h.config.AdminBasePath()+"/")
		return
	}
	if _, err := h.admin.RevokeExternalAdminAccess(r.Context(), source, identity.Subject); err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "account mapping failed")
		return
	}
	userAccount, lookupErr := h.svc.Store().UserByExternalIdentity(r.Context(), source, identity.Subject)
	if lookupErr != nil {
		if errors.Is(lookupErr, store.ErrNotFound) {
			if boolValue(provider["auto_register"]) {
				apiKeepTransaction = h.beginExternalUsername(w, r, pendingExternalIdentity{
					Kind: "oidc", AccountType: "user", Provider: name, ExternalID: identity.Subject,
					Username: identity.Username, Email: identity.Email, DisplayName: identity.Name,
					Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"]), IDPSID: identity.SessionID,
					APIStateHash: transaction.StateHash,
				})
				return
			}
			h.externalAuthFailure(w, r, "oidc", name, "account is not provisioned")
			return
		}
		h.externalAuthFailure(w, r, "oidc", name, "account lookup failed")
		return
	}
	role := mappedExternalRole(identity.Groups, provider["role_mapping"])
	userAccount, _, err = h.svc.SyncExternalUser(r.Context(), service.ExternalUserInput{
		Source: source, ExternalID: identity.Subject, Username: userAccount.Username,
		Email: identity.Email, DisplayName: identity.Name, Groups: identity.Groups, Role: role,
	})
	if err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "account synchronization failed")
		return
	}
	result, err := h.svc.CompleteExternalLogin(r.Context(), userAccount.ID, h.clientIP(r), r.UserAgent(), source, identity.SessionID, identity.Subject)
	if err != nil {
		h.externalAuthFailure(w, r, "oidc", name, "login failed")
		return
	}
	if result.TwoFactorPending {
		if transaction.Kind == "oidc_api" {
			h.completeOIDCAPI(w, r, transaction.StateHash, map[string]any{"requires_2fa": true, "partial_token": result.PartialToken})
			apiKeepTransaction = true
			return
		}
		h.setPartialSession(w, r, result.PartialToken)
		h.rotateCSRFCookie(w, r)
		redirect(w, r, "/server/auth/2fa")
		return
	}
	if transaction.Kind == "oidc_api" {
		issued, issueErr := h.svc.IssueLoginToken(r.Context(), userAccount.ID)
		if issueErr != nil {
			h.externalAuthFailure(w, r, "oidc", name, "login failed")
			return
		}
		h.completeOIDCAPI(w, r, transaction.StateHash, map[string]any{
			"token": issued.Secret, "user": h.requestUserView(r, userAccount),
			"requires_2fa": false, "password_change_required": userAccount.MustChangePassword,
		})
		apiKeepTransaction = true
		return
	}
	h.setSession(w, r, result.SessionToken)
	h.rotateCSRFCookie(w, r)
	redirect(w, r, "/users")
}

func (h *Handler) externalAuthDatabase() *database.DB {
	if h.admin != nil && h.admin.ServerDB() != nil {
		return h.admin.ServerDB()
	}
	if h.svc != nil {
		return h.svc.ServerDB()
	}
	return nil
}

func (h *Handler) externalAuthFailure(w http.ResponseWriter, r *http.Request, kind, provider, reason string) {
	if h.securityEvent != nil {
		_ = h.securityEvent(r.Context(), kind+".login_failed", map[string]any{"provider": provider, "ip": h.clientIP(r), "reason": reason})
	}
	middleware.MarkLoginAttempt(r, middleware.LoginAttemptFailed)
	h.renderErr(w, r, "login", "Sign in", loginData{ExternalProviders: h.externalLoginProviders()}, service.ErrInvalidCredentials)
}

func providerStringList(value any) []string {
	switch values := value.(type) {
	case []string:
		return values
	case []any:
		result := make([]string, 0, len(values))
		for _, entry := range values {
			if text, ok := entry.(string); ok {
				result = append(result, text)
			}
		}
		return result
	default:
		return nil
	}
}

func boolValue(value any) bool {
	result, _ := value.(bool)
	return result
}

func matchesAny(values, expected []string) bool {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	for _, value := range expected {
		if _, ok := set[value]; ok {
			return true
		}
	}
	return false
}

func mappedExternalRole(groups []string, mapping any) string {
	roles, _ := mapping.(map[string]any)
	for _, role := range []string{"admin", "moderator", "user"} {
		if matchesAny(groups, providerStringList(roles[role])) {
			return role
		}
	}
	return "user"
}
