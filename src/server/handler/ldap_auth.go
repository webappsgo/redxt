package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

type ldapClientCache struct {
	fingerprint string
	client      *externalauth.LDAPClient
	err         error
}

func (h *Handler) initializeLDAPClients() {
	if h == nil || h.config == nil || !h.config.Server.Auth.LDAP.Enabled {
		return
	}
	for _, provider := range h.config.Server.Auth.LDAP.Providers {
		enabled, configured := provider["enabled"].(bool)
		if configured && !enabled {
			continue
		}
		serialized, marshalErr := json.Marshal(provider)
		if marshalErr != nil {
			continue
		}
		name := externalProviderString(provider["name"])
		if name == "" {
			name = "<unnamed>"
		}
		client, err := externalauth.NewLDAPClient(provider)
		h.ldapClients[name] = ldapClientCache{fingerprint: security.HashToken(string(serialized)), client: client, err: err}
		if err == nil {
			continue
		}
		log.Printf("WARNING: LDAP provider %q is disabled: %v", name, err)
		if h.admin != nil {
			h.admin.NotifySecurityAlert(context.Background(), "external_auth_provider_unavailable", map[string]any{"provider": name, "kind": "LDAP", "reason": err.Error()})
		}
	}
}

func (h *Handler) ldapClient(provider map[string]any) (*externalauth.LDAPClient, error) {
	serialized, err := json.Marshal(provider)
	if err != nil {
		return nil, err
	}
	fingerprint := security.HashToken(string(serialized))
	name, _ := provider["name"].(string)
	h.ldapClientsMu.RLock()
	cached, found := h.ldapClients[name]
	h.ldapClientsMu.RUnlock()
	if found && cached.fingerprint == fingerprint {
		return cached.client, cached.err
	}
	h.ldapClientsMu.Lock()
	defer h.ldapClientsMu.Unlock()
	if h.ldapClients == nil {
		h.ldapClients = make(map[string]ldapClientCache)
	}
	if cached, found = h.ldapClients[name]; found && cached.fingerprint == fingerprint {
		return cached.client, cached.err
	}
	client, buildErr := externalauth.NewLDAPClient(provider)
	h.ldapClients[name] = ldapClientCache{fingerprint: fingerprint, client: client, err: buildErr}
	if buildErr != nil {
		log.Printf("LDAP provider %q is unavailable: %v", name, buildErr)
	}
	return client, buildErr
}

func (h *Handler) ldapChooser(w http.ResponseWriter, r *http.Request) {
	providers := h.enabledLDAPProviders()
	if len(providers) == 0 {
		http.NotFound(w, r)
		return
	}
	h.render(w, r, http.StatusOK, "login", "Sign in", loginData{ChooserProviders: providers})
}

func (h *Handler) ldapLoginPage(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.ldapProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	displayName, _ := provider["display_name"].(string)
	if displayName == "" {
		displayName = name
	}
	h.render(w, r, http.StatusOK, "login", "Sign in", loginData{LDAPProvider: name, LDAPDisplayName: displayName})
}

func (h *Handler) ldapBrowserLogin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.ldapProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.externalAuthFailure(w, r, "ldap", name, "request rejected")
		return
	}
	client, err := h.ldapClient(provider)
	if err != nil {
		h.externalAuthFailure(w, r, "ldap", name, "provider unavailable")
		return
	}
	identity, err := client.Authenticate(r.Context(), r.PostFormValue("username"), r.PostFormValue("password"))
	if err != nil {
		h.externalAuthFailure(w, r, "ldap", name, "credentials rejected")
		return
	}
	h.finishLDAPLogin(w, r, name, provider, identity)
}

func (h *Handler) finishLDAPLogin(w http.ResponseWriter, r *http.Request, name string, provider map[string]any, identity externalauth.LDAPIdentity) {
	if h.admin == nil {
		h.externalAuthFailure(w, r, "ldap", name, "account service unavailable")
		return
	}
	source := externalIdentitySource("ldap", name)
	if matchesAny(identity.Groups, providerStringList(provider["admin_groups"])) {
		account, err := h.admin.ExternalAdminByIdentity(r.Context(), source, identity.ExternalID)
		if err != nil {
			if errors.Is(err, admin.ErrNotFound) {
				h.beginExternalUsername(w, r, pendingExternalIdentity{Kind: "ldap", AccountType: "admin", Provider: name, ExternalID: identity.ExternalID, Username: identity.Username, Email: identity.Email, DisplayName: identity.Name, Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"])})
				return
			}
			h.externalAuthFailure(w, r, "ldap", name, "account lookup failed")
			return
		}
		account, _, err = h.admin.SyncExternalAdmin(r.Context(), admin.ExternalAdminInput{Source: source, ExternalID: identity.ExternalID, Email: identity.Email, Groups: identity.Groups, AdminMatch: true})
		if err != nil {
			h.externalAuthFailure(w, r, "ldap", name, "account mapping failed")
			return
		}
		h.completeExternalAdminBrowserLogin(w, r, account.ID, pendingExternalIdentity{Kind: "ldap", Provider: name, ExternalID: identity.ExternalID})
		return
	}
	if _, err := h.admin.RevokeExternalAdminAccess(r.Context(), source, identity.ExternalID); err != nil {
		h.externalAuthFailure(w, r, "ldap", name, "account mapping failed")
		return
	}
	if h.svc == nil {
		h.externalAuthFailure(w, r, "ldap", name, "account service unavailable")
		return
	}
	account, err := h.svc.Store().UserByExternalIdentity(r.Context(), source, identity.ExternalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) && boolValue(provider["auto_register"]) {
			h.beginExternalUsername(w, r, pendingExternalIdentity{Kind: "ldap", AccountType: "user", Provider: name, ExternalID: identity.ExternalID, Username: identity.Username, Email: identity.Email, DisplayName: identity.Name, Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"])})
			return
		}
		h.externalAuthFailure(w, r, "ldap", name, "account is not provisioned")
		return
	}
	account, _, err = h.svc.SyncExternalUser(r.Context(), service.ExternalUserInput{Source: source, ExternalID: identity.ExternalID, Username: account.Username, Email: identity.Email, DisplayName: identity.Name, Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"])})
	if err != nil {
		h.externalAuthFailure(w, r, "ldap", name, "account synchronization failed")
		return
	}
	result, err := h.svc.CompleteExternalLogin(r.Context(), account.ID, h.clientIP(r), r.UserAgent(), source, "", identity.ExternalID)
	if err != nil {
		h.externalAuthFailure(w, r, "ldap", name, "login failed")
		return
	}
	h.finishExternalUserLogin(w, r, result)
}

func (h *Handler) apiLDAPProviders(w http.ResponseWriter, r *http.Request) {
	providers := h.enabledLDAPProviders()
	if len(providers) == 0 {
		http.NotFound(w, r)
		return
	}
	result := make([]map[string]string, 0, len(providers))
	for _, provider := range providers {
		result = append(result, map[string]string{"id": provider.Name, "display_name": provider.DisplayName})
	}
	sendOK(w, map[string]any{"providers": result})
}

func (h *Handler) apiLDAPLogin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.ldapProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if _, err := bind(r, &body); err != nil || body.Username == "" || body.Password == "" {
		writeInvalidOIDCRequest(w)
		return
	}
	client, err := h.ldapClient(provider)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	identity, err := client.Authenticate(r.Context(), body.Username, body.Password)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeInvalidCredentials)
		return
	}
	if h.admin == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	source := externalIdentitySource("ldap", name)
	if matchesAny(identity.Groups, providerStringList(provider["admin_groups"])) {
		account, err := h.admin.ExternalAdminByIdentity(r.Context(), source, identity.ExternalID)
		if errors.Is(err, admin.ErrNotFound) {
			h.startLDAPAPIBridge(w, r, name, provider, identity, "admin")
			return
		}
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeInvalidCredentials)
			return
		}
		account, _, err = h.admin.SyncExternalAdmin(r.Context(), admin.ExternalAdminInput{Source: source, ExternalID: identity.ExternalID, Email: identity.Email, Groups: identity.Groups, AdminMatch: true})
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeInvalidCredentials)
			return
		}
		token, account, partial, err := h.admin.CompleteExternalAPILogin(r.Context(), account.ID, h.clientIP(r), r.UserAgent(), source, "", identity.ExternalID)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeInvalidCredentials)
			return
		}
		if partial {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"requires_2fa": true, "partial_token": token, "expires_in": 300})
			return
		}
		sendOK(w, map[string]any{"token": token, "requires_2fa": false, "admin": map[string]any{"id": account.ID, "username": account.Username}})
		return
	}
	if _, err := h.admin.RevokeExternalAdminAccess(r.Context(), source, identity.ExternalID); err != nil || h.svc == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	account, err := h.svc.Store().UserByExternalIdentity(r.Context(), source, identity.ExternalID)
	if errors.Is(err, store.ErrNotFound) && boolValue(provider["auto_register"]) {
		h.startLDAPAPIBridge(w, r, name, provider, identity, "user")
		return
	}
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeInvalidCredentials)
		return
	}
	account, _, err = h.svc.SyncExternalUser(r.Context(), service.ExternalUserInput{Source: source, ExternalID: identity.ExternalID, Username: account.Username, Email: identity.Email, DisplayName: identity.Name, Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"])})
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeInvalidCredentials)
		return
	}
	login, err := h.svc.CompleteExternalLogin(r.Context(), account.ID, h.clientIP(r), r.UserAgent(), source, "", identity.ExternalID)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeInvalidCredentials)
		return
	}
	if login.TwoFactorPending {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"requires_2fa": true, "partial_token": login.PartialToken, "expires_in": 300})
		return
	}
	issued, err := h.svc.IssueLoginToken(r.Context(), account.ID)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	sendOK(w, map[string]any{"token": issued.Secret, "user": h.requestUserView(r, login.User), "requires_2fa": false, "password_change_required": login.User.MustChangePassword})
}

func (h *Handler) apiLDAPExchange(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	if _, enabled := h.ldapProvider(name); !enabled {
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
	result, pending, err := externalauth.PollProviderAPITransaction(r.Context(), h.externalAuthDatabase(), "ldap", name, body.RequestID, body.Code)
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

func (h *Handler) startLDAPAPIBridge(w http.ResponseWriter, r *http.Request, name string, provider map[string]any, identity externalauth.LDAPIdentity, accountType string) {
	if !boolValue(provider["auto_register"]) && accountType == "user" {
		_ = apierror.SendErrorCode(w, apierror.CodeInvalidCredentials)
		return
	}
	preauth, err := security.GenerateOneShotToken()
	state, stateErr := security.GenerateOneShotToken()
	requestID, requestErr := security.GenerateOneShotToken()
	verifier, verifierErr := security.RandomString(64)
	if err != nil || stateErr != nil || requestErr != nil || verifierErr != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	pending := pendingExternalIdentity{Kind: "ldap", AccountType: accountType, Provider: name, ExternalID: identity.ExternalID, Username: identity.Username, Email: identity.Email, DisplayName: identity.Name, Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"])}
	serialized, err := json.Marshal(pending)
	if err != nil || externalauth.SavePending(r.Context(), h.externalAuthDatabase(), preauth, serialized, 5*time.Minute) != nil || externalauth.SaveProviderAPITransaction(r.Context(), h.externalAuthDatabase(), "ldap", name, state, preauth, verifier, requestID, 5*time.Minute) != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	redirectURL := h.publicURLs.BuildURL(r, "/server/auth/external/username")
	if redirectURL == "" {
		_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), "ldap", security.HashToken(state))
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	query := url.Values{"request_id": []string{requestID}}
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "username_required", "request_id": requestID, "redirect_url": redirectURL + "?" + query.Encode()})
}
