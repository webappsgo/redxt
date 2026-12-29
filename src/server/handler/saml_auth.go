package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

type samlClientCache struct {
	fingerprint string
	client      *externalauth.SAMLClient
	err         error
}

func (h *Handler) samlChooser(w http.ResponseWriter, r *http.Request) {
	if !h.config.Server.Auth.SAML.Enabled {
		http.NotFound(w, r)
		return
	}
	providers := make([]externalLoginProviderLink, 0, len(h.config.Server.Auth.SAML.Providers))
	for _, provider := range h.config.Server.Auth.SAML.Providers {
		name, _ := provider["name"].(string)
		displayName, _ := provider["display_name"].(string)
		if _, enabled := h.samlProvider(name); !enabled {
			continue
		}
		if displayName == "" {
			displayName = name
		}
		providers = append(providers, externalLoginProviderLink{Name: name, DisplayName: displayName, Path: "/server/auth/saml/" + url.PathEscape(name)})
	}
	if len(providers) == 0 {
		http.NotFound(w, r)
		return
	}
	h.render(w, r, http.StatusOK, "login", "Sign in", loginData{ChooserProviders: providers})
}

func (h *Handler) samlClient(r *http.Request, provider map[string]any) (*externalauth.SAMLClient, error) {
	return h.cachedSAMLClient(r.Context(), provider)
}

func (h *Handler) initializeSAMLClients() {
	if h.config == nil || !h.config.Server.Auth.SAML.Enabled {
		return
	}
	for _, provider := range h.config.Server.Auth.SAML.Providers {
		name, _ := provider["name"].(string)
		enabled, configured := provider["enabled"].(bool)
		if name == "" || (configured && !enabled) {
			continue
		}
		if _, err := h.cachedSAMLClient(context.Background(), provider); err != nil {
			log.Printf("SAML provider %q is unavailable: %v", name, err)
			if h.admin != nil {
				h.admin.NotifySecurityAlert(context.Background(), "external_auth_provider_unavailable", map[string]any{"provider": name, "kind": "SAML", "reason": err.Error()})
			}
		}
	}
}

func (h *Handler) cachedSAMLClient(ctx context.Context, provider map[string]any) (*externalauth.SAMLClient, error) {
	serialized, err := json.Marshal(provider)
	if err != nil {
		return nil, err
	}
	fingerprint := security.HashToken(string(serialized))
	name, _ := provider["name"].(string)
	h.samlClientsMu.RLock()
	cached, found := h.samlClients[name]
	h.samlClientsMu.RUnlock()
	if found && cached.fingerprint == fingerprint {
		return cached.client, cached.err
	}
	h.samlClientsMu.Lock()
	defer h.samlClientsMu.Unlock()
	if h.samlClients == nil {
		h.samlClients = make(map[string]samlClientCache)
	}
	if cached, found = h.samlClients[name]; found && cached.fingerprint == fingerprint {
		return cached.client, cached.err
	}
	client, buildErr := externalauth.NewSAMLClientWithConfigDir(ctx, provider, filepath.Dir(h.config.Path()))
	h.samlClients[name] = samlClientCache{fingerprint: fingerprint, client: client, err: buildErr}
	return client, buildErr
}

func (h *Handler) samlMetadata(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.samlProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	client, err := h.samlClient(r, provider)
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "provider unavailable")
		return
	}
	metadata, err := client.Metadata()
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "metadata unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="saml-sp-metadata.xml"`)
	_, _ = w.Write(metadata)
}

func (h *Handler) samlLogoutURL(r *http.Request, source string) (string, string) {
	if !strings.HasPrefix(source, "saml:") {
		return "", ""
	}
	name := strings.TrimPrefix(source, "saml:")
	provider, enabled := h.samlProvider(name)
	if !enabled || !boolValue(provider["slo_enabled"]) {
		return name, ""
	}
	var nameID, sessionIndex, token string
	if h.admin != nil {
		if cookie, err := r.Cookie(admin.SessionCookieName(h.config)); err == nil && cookie.Value != "" {
			session, sessionErr := h.admin.ExternalSessionByToken(r.Context(), cookie.Value)
			if sessionErr == nil && session.Source == source {
				nameID, sessionIndex = session.IDPSub, session.IDPSID
				token = cookie.Value
			}
		}
	}
	if token == "" {
		if value := h.sessionToken(r); value != "" && h.svc != nil {
			if session, sessionErr := h.svc.Store().SessionByHash(r.Context(), security.HashToken(value)); sessionErr == nil && session.Source == source {
				nameID, sessionIndex, token = session.IDPSub, session.IDPSID, value
			}
		}
	}
	if nameID == "" || sessionIndex == "" || token == "" {
		return name, ""
	}
	return h.buildSAMLLogoutURL(r, name, source, nameID, sessionIndex, r.Method != http.MethodHead)
}

func (h *Handler) buildSAMLLogoutURL(r *http.Request, name, source, nameID, sessionIndex string, persist bool) (string, string) {
	provider, enabled := h.samlProvider(name)
	if !enabled || !boolValue(provider["slo_enabled"]) || nameID == "" || sessionIndex == "" {
		return name, ""
	}
	client, err := h.samlClient(r, provider)
	if err != nil {
		return name, ""
	}
	relayState, err := security.GenerateOneShotToken()
	if err != nil {
		return name, ""
	}
	logoutURL, requestID, err := client.LogoutURL(relayState, nameID, sessionIndex)
	db := h.externalAuthDatabase()
	if err != nil || db == nil || (persist && externalauth.SaveTransaction(r.Context(), db, "saml_slo", name, relayState, "", requestID, 5*time.Minute) != nil) {
		return name, ""
	}
	return name, logoutURL
}

func (h *Handler) samlLogoutStart(w http.ResponseWriter, r *http.Request) {
	providerName, logoutURL := h.samlLogoutURL(r, h.oidcSessionSource(r))
	if providerName == "" || logoutURL == "" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodHead {
		http.Redirect(w, r, logoutURL, http.StatusFound)
		return
	}
	if token := h.sessionToken(r); token != "" && h.svc != nil {
		_ = h.svc.Logout(r.Context(), token)
	}
	if h.admin != nil {
		if cookie, err := r.Cookie(admin.SessionCookieName(h.config)); err == nil && cookie.Value != "" {
			_ = h.admin.Logout(r.Context(), cookie.Value)
			admin.ClearSessionCookie(w, r, h.config, h.isHTTPS)
		}
	}
	h.clearSession(w, r)
	h.rotateCSRFCookie(w, r)
	http.Redirect(w, r, logoutURL, http.StatusFound)
}

func (h *Handler) samlLogoutCallback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.samlProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		response := r.URL.Query().Get("SAMLResponse")
		relayState := r.URL.Query().Get("RelayState")
		signatureAlgorithm := r.URL.Query().Get("SigAlg")
		signature := r.URL.Query().Get("Signature")
		signedQuery, inputErr := samlRedirectSignedQuery(r.URL.RawQuery)
		transaction, consumeErr := externalauth.ConsumeTransaction(r.Context(), h.externalAuthDatabase(), "saml_slo", name, relayState)
		client, clientErr := h.samlClient(r, provider)
		if inputErr != nil || consumeErr != nil || clientErr != nil || client.ValidateLogoutResponseRedirect(response, transaction.CodeVerifier, signatureAlgorithm, signature, signedQuery) != nil {
			h.externalAuthFailure(w, r, "saml", name, "logout response rejected")
			return
		}
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		h.externalAuthFailure(w, r, "saml", name, "logout message rejected")
		return
	}
	client, err := h.samlClient(r, provider)
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "provider unavailable")
		return
	}
	relayState := strings.TrimSpace(r.PostForm.Get("RelayState"))
	if response := strings.TrimSpace(r.PostForm.Get("SAMLResponse")); response != "" {
		transaction, consumeErr := externalauth.ConsumeTransaction(r.Context(), h.externalAuthDatabase(), "saml_slo", name, relayState)
		if consumeErr != nil || client.ValidateLogoutResponse(response, transaction.CodeVerifier) != nil {
			h.externalAuthFailure(w, r, "saml", name, "logout response rejected")
			return
		}
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	request, err := client.ValidateLogoutRequest(strings.TrimSpace(r.PostForm.Get("SAMLRequest")))
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "logout request rejected")
		return
	}
	source := externalIdentitySource("saml", name)
	if h.svc != nil {
		_, _ = h.svc.Store().RevokeIDPSessions(r.Context(), source, "", request.NameID.Value)
	}
	if h.admin != nil {
		_, _ = h.admin.RevokeIDPSessions(r.Context(), source, "", request.NameID.Value)
	}
	body, err := client.LogoutResponsePOST(relayState, request.ID)
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "logout response unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func samlRedirectSignedQuery(rawQuery string) (string, error) {
	segments := strings.Split(rawQuery, "&")
	parts := make(map[string]string, len(segments))
	for _, segment := range segments {
		key, _, found := strings.Cut(segment, "=")
		if !found {
			continue
		}
		decodedKey, err := url.QueryUnescape(key)
		if err != nil {
			return "", err
		}
		parts[decodedKey] = segment
	}
	response, okResponse := parts["SAMLResponse"]
	algorithm, okAlgorithm := parts["SigAlg"]
	if !okResponse || !okAlgorithm || parts["Signature"] == "" {
		return "", errors.New("missing SAML Redirect signature fields")
	}
	values := []string{response}
	if relay, exists := parts["RelayState"]; exists {
		values = append(values, relay)
	}
	values = append(values, algorithm)
	return strings.Join(values, "&"), nil
}

func (h *Handler) samlStart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.samlProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	client, err := h.samlClient(r, provider)
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "provider unavailable")
		return
	}
	relayState, err := security.GenerateOneShotToken()
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "transaction creation failed")
		return
	}
	redirectURL, requestID, err := client.AuthorizationURL(relayState)
	db := h.externalAuthDatabase()
	if err != nil || db == nil || (r.Method != http.MethodHead && externalauth.SaveTransaction(r.Context(), db, "saml", name, relayState, requestID, requestID, 5*time.Minute) != nil) {
		h.externalAuthFailure(w, r, "saml", name, "transaction creation failed")
		return
	}
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func (h *Handler) samlACS(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.samlProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	if err := r.ParseForm(); err != nil {
		h.externalAuthFailure(w, r, "saml", name, "response rejected")
		return
	}
	encodedResponse := strings.TrimSpace(r.PostForm.Get("SAMLResponse"))
	relayState := strings.TrimSpace(r.PostForm.Get("RelayState"))
	if encodedResponse == "" || len(encodedResponse) > 3<<20 {
		h.externalAuthFailure(w, r, "saml", name, "response rejected")
		return
	}
	if _, err := base64.StdEncoding.DecodeString(encodedResponse); err != nil {
		h.externalAuthFailure(w, r, "saml", name, "response rejected")
		return
	}
	var transaction externalauth.Transaction
	var err error
	if relayState != "" {
		kind, kindErr := externalauth.TransactionKind(r.Context(), h.externalAuthDatabase(), name, relayState)
		if kindErr != nil || (kind != "saml" && kind != "saml_api") {
			err = service.ErrInvalidCredentials
		} else {
			transaction, err = externalauth.ConsumeTransaction(r.Context(), h.externalAuthDatabase(), kind, name, relayState)
		}
	} else if !boolValue(provider["allow_idp_initiated"]) {
		err = service.ErrInvalidCredentials
	}
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "state validation failed")
		return
	}
	client, err := h.samlClient(r, provider)
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "provider unavailable")
		return
	}
	identity, assertionID, err := client.ValidateResponse(encodedResponse, transaction.CodeVerifier, relayState == "")
	if err != nil || externalauth.RecordSAMLAssertion(r.Context(), h.externalAuthDatabase(), name, assertionID, identity.ExpiresAt) != nil {
		h.externalAuthFailure(w, r, "saml", name, "assertion validation failed")
		return
	}
	h.finishSAMLLogin(w, r, name, provider, identity, transaction.StateHash)
}

func (h *Handler) finishSAMLLogin(w http.ResponseWriter, r *http.Request, name string, provider map[string]any, identity externalauth.SAMLIdentity, apiStateHash string) {
	if h.admin == nil {
		h.externalAuthFailure(w, r, "saml", name, "account service unavailable")
		return
	}
	source := externalIdentitySource("saml", name)
	if matchesAny(identity.Groups, providerStringList(provider["admin_groups"])) {
		account, err := h.admin.ExternalAdminByIdentity(r.Context(), source, identity.ExternalID)
		if err != nil {
			if errors.Is(err, admin.ErrNotFound) {
				h.beginExternalUsername(w, r, pendingExternalIdentity{Kind: "saml", AccountType: "admin", Provider: name, ExternalID: identity.ExternalID, Username: identity.Username, Email: identity.Email, DisplayName: identity.Name, Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"]), IDPSID: identity.SessionID, APIStateHash: apiStateHash})
				return
			}
			h.externalAuthFailure(w, r, "saml", name, "account lookup failed")
			return
		}
		account, _, err = h.admin.SyncExternalAdmin(r.Context(), admin.ExternalAdminInput{Source: source, ExternalID: identity.ExternalID, Email: identity.Email, Groups: identity.Groups, AdminMatch: true})
		if err != nil {
			h.externalAuthFailure(w, r, "saml", name, "account mapping failed")
			return
		}
		pending := pendingExternalIdentity{Kind: "saml", Provider: name, ExternalID: identity.ExternalID, IDPSID: identity.SessionID}
		if apiStateHash != "" {
			token, account, partial, err := h.admin.CompleteExternalAPILogin(r.Context(), account.ID, h.clientIP(r), r.UserAgent(), source, identity.SessionID, identity.ExternalID)
			if err != nil {
				h.externalAuthFailure(w, r, "saml", name, "login failed")
				return
			}
			payload := map[string]any{"requires_2fa": partial}
			if partial {
				payload["partial_token"] = token
			} else {
				payload["token"] = token
				payload["admin"] = map[string]any{"id": account.ID, "username": account.Username}
			}
			h.completeSAMLAPI(w, r, name, apiStateHash, payload)
			return
		}
		h.completeExternalAdminBrowserLogin(w, r, account.ID, pending)
		return
	}
	if _, err := h.admin.RevokeExternalAdminAccess(r.Context(), source, identity.ExternalID); err != nil {
		h.externalAuthFailure(w, r, "saml", name, "account mapping failed")
		return
	}
	if h.svc == nil {
		h.externalAuthFailure(w, r, "saml", name, "account service unavailable")
		return
	}
	account, err := h.svc.Store().UserByExternalIdentity(r.Context(), source, identity.ExternalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) && boolValue(provider["auto_register"]) {
			h.beginExternalUsername(w, r, pendingExternalIdentity{Kind: "saml", AccountType: "user", Provider: name, ExternalID: identity.ExternalID, Username: identity.Username, Email: identity.Email, DisplayName: identity.Name, Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"]), IDPSID: identity.SessionID, APIStateHash: apiStateHash})
			return
		}
		h.externalAuthFailure(w, r, "saml", name, "account is not provisioned")
		return
	}
	account, _, err = h.svc.SyncExternalUser(r.Context(), service.ExternalUserInput{Source: source, ExternalID: identity.ExternalID, Username: account.Username, Email: identity.Email, DisplayName: identity.Name, Groups: identity.Groups, Role: mappedExternalRole(identity.Groups, provider["role_mapping"])})
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "account synchronization failed")
		return
	}
	result, err := h.svc.CompleteExternalLogin(r.Context(), account.ID, h.clientIP(r), r.UserAgent(), source, identity.SessionID, identity.ExternalID)
	if err != nil {
		h.externalAuthFailure(w, r, "saml", name, "login failed")
		return
	}
	if apiStateHash != "" {
		payload := map[string]any{"requires_2fa": result.TwoFactorPending}
		if result.TwoFactorPending {
			payload["partial_token"] = result.PartialToken
		} else {
			issued, issueErr := h.svc.IssueLoginToken(r.Context(), account.ID)
			if issueErr != nil {
				h.externalAuthFailure(w, r, "saml", name, "login failed")
				return
			}
			payload["token"] = issued.Secret
			payload["user"] = h.requestUserView(r, result.User)
			payload["password_change_required"] = result.User.MustChangePassword
		}
		h.completeSAMLAPI(w, r, name, apiStateHash, payload)
		return
	}
	h.finishExternalUserLogin(w, r, result)
}

func (h *Handler) apiSAMLProviders(w http.ResponseWriter, r *http.Request) {
	if !h.config.Server.Auth.SAML.Enabled {
		http.NotFound(w, r)
		return
	}
	providers := make([]map[string]string, 0, len(h.config.Server.Auth.SAML.Providers))
	for _, provider := range h.config.Server.Auth.SAML.Providers {
		name, _ := provider["name"].(string)
		displayName, _ := provider["display_name"].(string)
		if _, enabled := h.samlProvider(name); !enabled {
			continue
		}
		if displayName == "" {
			displayName = name
		}
		providers = append(providers, map[string]string{"id": name, "display_name": displayName})
	}
	sendOK(w, map[string]any{"providers": providers})
}

func (h *Handler) apiSAMLStart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	provider, enabled := h.samlProvider(name)
	if !enabled {
		http.NotFound(w, r)
		return
	}
	client, err := h.samlClient(r, provider)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	state, err := security.GenerateOneShotToken()
	requestID, requestErr := security.GenerateOneShotToken()
	if err != nil || requestErr != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	redirectURL, samlRequestID, err := client.AuthorizationURL(state)
	if err != nil || externalauth.SaveProviderAPITransaction(r.Context(), h.externalAuthDatabase(), "saml", name, state, samlRequestID, samlRequestID, requestID, 5*time.Minute) != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	sendOK(w, map[string]string{"redirect_url": redirectURL, "request_id": requestID})
}

func (h *Handler) apiSAMLandExchange(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	if _, enabled := h.samlProvider(name); !enabled {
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
	result, pending, err := externalauth.PollProviderAPITransaction(r.Context(), h.externalAuthDatabase(), "saml", name, body.RequestID, body.Code)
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

func (h *Handler) apiSAMLLogout(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	if _, enabled := h.samlProvider(name); !enabled {
		http.NotFound(w, r)
		return
	}
	auth, authenticated := middleware.AuthFromContext(r.Context())
	if !authenticated {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	var logoutURL string
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		accountID, parseErr := strconv.ParseInt(auth.Subject, 10, 64)
		if parseErr != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		var source, externalID, sessionIndex string
		if auth.Kind == middleware.SubjectAdmin && h.admin != nil {
			source, externalID, sessionIndex, _ = h.admin.ExternalLogoutIdentity(r.Context(), accountID)
		} else if auth.Kind == middleware.SubjectUser && h.svc != nil {
			account, err := h.svc.Store().UserByID(r.Context(), accountID)
			if err == nil {
				source, externalID = account.Source, account.ExternalID
				sessions, listErr := h.svc.Store().ListSessions(r.Context(), accountID)
				if listErr == nil {
					for _, session := range sessions {
						if session.Source == source && session.IDPSID != "" {
							sessionIndex = session.IDPSID
							break
						}
					}
				}
			}
		}
		if source != externalIdentitySource("saml", name) {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		_, logoutURL = h.buildSAMLLogoutURL(r, name, source, externalID, sessionIndex, true)
		if auth.Kind == middleware.SubjectAdmin {
			_, _ = h.admin.RevokeIDPSessions(r.Context(), source, sessionIndex, externalID)
			if h.admin == nil || h.admin.LogoutAdminAPIToken(r.Context(), parts[1]) != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
				return
			}
		} else if h.svc != nil {
			_, _ = h.svc.Store().RevokeIDPSessions(r.Context(), source, sessionIndex, externalID)
			if h.svc.RevokeToken(r.Context(), accountID, auth.TokenID) != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
				return
			}
		}
	} else {
		source := h.oidcSessionSource(r)
		providerName, candidate := h.samlLogoutURL(r, source)
		if providerName != name {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		logoutURL = candidate
	}
	if h.admin != nil {
		if cookie, err := r.Cookie(admin.SessionCookieName(h.config)); err == nil && cookie.Value != "" {
			_ = h.admin.Logout(r.Context(), cookie.Value)
			admin.ClearSessionCookie(w, r, h.config, h.isHTTPS)
		}
	}
	if token := h.sessionToken(r); token != "" && h.svc != nil {
		_ = h.svc.Logout(r.Context(), token)
	}
	h.clearSession(w, r)
	sendOK(w, map[string]string{"redirect_url": logoutURL})
}

func (h *Handler) completeSAMLAPI(w http.ResponseWriter, r *http.Request, provider, stateHash string, payload any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), "saml", stateHash)
		h.externalAuthFailure(w, r, "saml", provider, "login failed")
		return
	}
	cipher, err := security.NewCipher(h.config.Server.Security.EncryptionKey, h.config.Server.Security.EncryptionKeyVersion)
	if err != nil {
		_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), "saml", stateHash)
		h.externalAuthFailure(w, r, "saml", provider, "login failed")
		return
	}
	encrypted, err := cipher.Encrypt(encoded)
	code, codeErr := security.GenerateOneShotToken()
	if err != nil || codeErr != nil || externalauth.CompleteAPITransaction(r.Context(), h.externalAuthDatabase(), stateHash, code, encrypted) != nil {
		_ = externalauth.FailProviderAPITransaction(r.Context(), h.externalAuthDatabase(), "saml", stateHash)
		h.externalAuthFailure(w, r, "saml", provider, "login failed")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><meta name=\"viewport\" content=\"width=device-width\"><title>Sign-in complete</title><body><p>Sign-in complete. Return to your app.</p><p>One-time code: <code>" + html.EscapeString(code) + "</code></p></body></html>"))
}
