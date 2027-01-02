package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/ssl"
	"github.com/webappsgo/redxt/src/swagger"
	"github.com/webappsgo/redxt/src/user"
)

const maxAdminAPIBody = 64 << 10

type apiTokenAuth struct {
	operator bool
	adminID  int64
	scope    string
	actor    string
}

type apiAdminProfileView struct {
	Username                  string  `json:"username"`
	Email                     string  `json:"email"`
	EmailVerified             bool    `json:"email_verified"`
	NotificationEmail         *string `json:"notification_email"`
	NotificationEmailVerified bool    `json:"notification_email_verified"`
	PGPPublicKey              string  `json:"pgp_public_key"`
}

type apiAdminProfileUpdate struct {
	Username               string `json:"username"`
	PGPPublicKeyConfigured bool   `json:"pgp_public_key_configured"`
}

type apiSSLSettings struct {
	Enabled     bool           `json:"enabled"`
	HTTPSPort   int            `json:"https_port"`
	Cert        string         `json:"cert"`
	Key         string         `json:"key"`
	MinVersion  string         `json:"min_version"`
	LetsEncrypt apiLetsEncrypt `json:"letsencrypt"`
}

type apiLetsEncrypt struct {
	Enabled     bool   `json:"enabled"`
	Email       string `json:"email"`
	Staging     bool   `json:"staging"`
	Challenge   string `json:"challenge"`
	DNSProvider string `json:"dns_provider"`
}

type apiLetsEncryptUpdate struct {
	Enabled     *bool   `json:"enabled"`
	Email       *string `json:"email"`
	Staging     *bool   `json:"staging"`
	Challenge   *string `json:"challenge"`
	DNSProvider *string `json:"dns_provider"`
}

type apiSSLUpdate struct {
	Enabled     *bool                 `json:"enabled"`
	Cert        *string               `json:"cert"`
	Key         *string               `json:"key"`
	MinVersion  *string               `json:"min_version"`
	LetsEncrypt *apiLetsEncryptUpdate `json:"letsencrypt"`
}

// API serves the bearer-authenticated operator and Server Admin endpoints
// required by AI.md PART 17.
func (h *Handler) API(tlsManager *ssl.Manager) http.Handler {
	var mu sync.Mutex
	var mountedBase, mountedTokenHash string
	var mounted http.Handler
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/")
		tokenHash := security.HashToken(h.config.Server.Token)
		identityPath := h.config.APIBasePath() + "/server/cluster/identity"
		if r.URL.Path != identityPath && !strings.HasPrefix(r.URL.Path, base+"/") {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		mu.Lock()
		if mounted == nil || mountedBase != base || mountedTokenHash != tokenHash {
			if mounted != nil && mountedBase != base {
				h.routeRegistry.RemovePrefix(mountedBase)
			}
			mountedBase, mountedTokenHash = base, tokenHash
			mounted = h.apiForBase(tlsManager, base, tokenHash)
		}
		current := mounted
		mu.Unlock()
		current.ServeHTTP(w, r)
	})
}

func (h *Handler) apiForBase(tlsManager *ssl.Manager, base, operatorTokenHash string) http.Handler {
	mux := h.routeRegistry.Fork(http.NewServeMux(), nil, "api")
	operations := h.apiOperations
	if operations == nil {
		operations = swagger.NewRegistry()
		if err := swagger.RegisterServerOperations(operations, h.regularUsers != nil, h.config.Server.Orgs.Enabled); err != nil {
			panic(err)
		}
	}
	mux.SetOperationLookup(func(routePath string) []swagger.Operation {
		adminSegment := strings.TrimPrefix(h.config.AdminBasePath(), "/server/")
		matched := make([]swagger.Operation, 0)
		for _, operation := range operations.Operations() {
			if operation.Scope != swagger.ScopeAPI {
				continue
			}
			fullPath := strings.ReplaceAll(operation.FullPath(h.config.APIBasePath()), "{admin_path}", adminSegment)
			if !adminRoutePatternMatches(routePath, fullPath) {
				continue
			}
			operation.Scope = swagger.ScopeRoot
			operation.Path = fullPath
			matched = append(matched, operation)
		}
		return matched
	})
	mux.HandleFunc(h.config.APIBasePath()+"/server/cluster/identity", h.apiClusterIdentity)
	mux.HandleFunc(base+"/setup", h.apiSetup)
	mux.HandleFunc(base+"/setup/verify", h.apiSetup)
	mux.HandleFunc(base+"/setup/account", h.apiSetup)
	mux.HandleFunc(base+"/setup/token", h.apiSetup)
	mux.HandleFunc(base+"/setup/config", h.apiSetup)
	mux.HandleFunc(base+"/setup/security", h.apiSetup)
	mux.HandleFunc(base+"/setup/services", h.apiSetup)
	mux.HandleFunc(base+"/setup/complete", h.apiSetup)
	mux.HandleFunc(base+"/setup/totp/setup", h.apiSetup)
	mux.HandleFunc(base+"/setup/totp/verify", h.apiSetup)
	mux.HandleFunc(base+"/setup/totp/recovery-keys/ack", h.apiSetup)
	if h.regularUsers != nil {
		mux.HandleFunc("GET "+base+"/users", h.apiListRegularUsers)
		mux.HandleFunc("POST "+base+"/users", h.apiCreateUserForActivation)
		mux.HandleFunc("GET "+base+"/domains", h.apiCustomDomains)
		mux.HandleFunc("GET "+base+"/domains/{domain}", h.apiCustomDomain)
		mux.HandleFunc("DELETE "+base+"/domains/{domain}", h.apiCustomDomainDelete)
		mux.HandleFunc("POST "+base+"/domains/{domain}/suspend", h.apiCustomDomainSuspend)
		mux.HandleFunc("POST "+base+"/domains/{domain}/unsuspend", h.apiCustomDomainUnsuspend)
		mux.HandleFunc("POST "+base+"/domains/{domain}/ssl/renew", h.apiCustomDomainRenewSSL)
	}
	mux.HandleFunc(base+"/email", func(w http.ResponseWriter, r *http.Request) {
		h.apiEmail(w, r, operatorTokenHash)
	})
	mux.HandleFunc(base+"/email/test", func(w http.ResponseWriter, r *http.Request) {
		h.apiEmailTest(w, r, operatorTokenHash)
	})
	mux.HandleFunc(base+"/logs/settings", func(w http.ResponseWriter, r *http.Request) {
		h.apiLogSettings(w, r, operatorTokenHash)
	})
	mux.HandleFunc(base+"/logs/test-format", func(w http.ResponseWriter, r *http.Request) {
		h.testLogFormat(w, r)
	})
	mux.Handle("GET "+base+"/logs/{type}/export", h.routeHandler("download", http.HandlerFunc(h.apiLogExport)))
	mux.Handle("GET "+base+"/logs/security/fail2ban", h.routeHandler("download", http.HandlerFunc(h.apiFail2ban)))
	mux.HandleFunc(base+"/updates", func(w http.ResponseWriter, r *http.Request) {
		h.apiUpdateSettings(w, r, operatorTokenHash)
	})
	mux.HandleFunc(base+"/updates/check", func(w http.ResponseWriter, r *http.Request) {
		h.apiUpdateCheck(w, r, operatorTokenHash)
	})
	mux.HandleFunc(base+"/updates/apply", func(w http.ResponseWriter, r *http.Request) {
		h.apiUpdateApply(w, r, operatorTokenHash)
	})
	mux.HandleFunc(base+"/network/blocklists", h.apiBlocklists)
	mux.HandleFunc(base+"/network/blocklists/", h.apiBlocklists)
	mux.HandleFunc(base+"/network/tor", h.apiTor)
	mux.HandleFunc(base+"/network/tor/validate", h.apiTorValidate)
	mux.HandleFunc(base+"/network/tor/regenerate", h.apiTorRegenerate)
	mux.HandleFunc(base+"/network/tor/restart", h.apiTorRestart)
	mux.HandleFunc(base+"/network/tor/vanity", h.apiTorVanity)
	mux.HandleFunc(base+"/network/tor/vanity/apply", h.apiTorVanityApply)
	mux.Handle("POST "+base+"/network/tor/import", h.routeHandler("upload", http.HandlerFunc(h.apiTorImport)))
	mux.HandleFunc(base+"/network/i2p", h.apiI2P)
	mux.HandleFunc(base+"/network/i2p/validate", h.apiI2PValidate)
	mux.HandleFunc(base+"/network/i2p/regenerate", h.apiI2PRegenerate)
	mux.HandleFunc(base+"/network/i2p/restart", h.apiI2PRestart)
	mux.Handle("GET "+base+"/boot-assets", h.routeHandler("", http.HandlerFunc(h.apiBootAssets)))
	mux.Handle("POST "+base+"/boot-assets", h.routeHandler("upload", http.HandlerFunc(h.apiBootAssets)))
	mux.HandleFunc(base+"/boot-assets/import", h.apiImportBootAsset)
	mux.Handle("GET "+base+"/boot-assets/{asset_id}/content", h.routeHandler("download", http.HandlerFunc(h.apiBootAssetContent)))
	mux.HandleFunc(base+"/boot-assets/{asset_id}", h.apiBootAsset)
	mux.HandleFunc(base+"/tftp/access", h.apiTFTPAccess)
	mux.HandleFunc(base+"/dns/conditional-forwards", h.apiDNSConditionalForwarders)
	mux.HandleFunc(base+"/dns/dnstap", h.apiDNSDnstapSettings)
	mux.HandleFunc(base+"/dns/client-groups", h.apiDNSClientGroups)
	mux.HandleFunc(base+"/dns/client-credentials", h.apiDNSClientCredentials)
	mux.HandleFunc(base+"/dns/client-credentials/", h.apiDNSClientCredential)
	mux.HandleFunc("GET "+base+"/scheduler", h.apiScheduler)
	mux.HandleFunc("GET "+base+"/scheduler/{id}", h.apiScheduler)
	mux.HandleFunc("PATCH "+base+"/scheduler/{id}", h.apiScheduler)
	mux.HandleFunc("GET "+base+"/scheduler/{id}/history", h.apiScheduler)
	mux.HandleFunc("POST "+base+"/scheduler/{id}/run", h.apiScheduler)
	mux.HandleFunc("POST "+base+"/scheduler/{id}/enable", h.apiScheduler)
	mux.HandleFunc("POST "+base+"/scheduler/{id}/disable", h.apiScheduler)
	mux.HandleFunc(base+"/branding", h.apiBranding)
	mux.HandleFunc(base+"/url/settings", h.apiURLSettings)
	mux.HandleFunc(base+"/announcements", h.apiAnnouncements)
	mux.HandleFunc(base+"/pages", h.apiPages)
	for _, page := range []string{"about", "privacy", "terms", "contact", "help"} {
		page := page
		mux.HandleFunc(base+"/pages/"+page, func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("page", page)
			h.apiPage(w, r)
		})
	}
	mux.HandleFunc("DELETE "+base+"/pages/{page}", h.apiPage)
	mux.HandleFunc(base+"/pages/{page}/preview", h.apiPagePreview)
	mux.HandleFunc(base+"/web", h.apiWebSettings)
	mux.HandleFunc(base+"/web/robots", h.apiWebRobots)
	mux.HandleFunc(base+"/web/robots/preview", h.apiWebRobotsPreview)
	mux.HandleFunc(base+"/web/security", h.apiWebSecurity)
	mux.HandleFunc(base+"/web/security/preview", h.apiWebSecurityPreview)
	mux.HandleFunc(base+"/web/well-known", h.apiWebWellKnown)
	mux.HandleFunc(base+"/web/well-known/preview/{name}", h.apiWebWellKnownPreview)
	mux.HandleFunc(base+"/agents", h.apiAgents)
	mux.HandleFunc(base+"/agents/signing-key/rotate", func(w http.ResponseWriter, r *http.Request) {
		h.apiRotateAgentSigningKey(w, r, operatorTokenHash)
	})
	mux.HandleFunc(base+"/agents/signing-key/revoke", func(w http.ResponseWriter, r *http.Request) {
		h.apiRevokeAgentSigningKey(w, r, operatorTokenHash)
	})
	mux.HandleFunc(base+"/agents/{agent_id}/metrics", h.apiAgentMetrics)
	mux.HandleFunc(base+"/agents/register", h.apiRegisterAdminAgent)
	mux.HandleFunc(base+"/agents/heartbeat", h.apiHeartbeatAdminAgent)
	mux.HandleFunc(base+"/agents/report", h.apiReportAdminAgent)
	mux.HandleFunc(base+"/agents/policy", h.apiAgentPolicy)
	mux.HandleFunc("PUT "+base+"/nodes/api-key", h.apiClusterAPIKey)
	mux.HandleFunc("DELETE "+base+"/nodes/api-key", h.apiClusterAPIKey)
	mux.HandleFunc(base+"/nodes", h.apiClusterNodes)
	mux.HandleFunc(base+"/nodes/{node}", h.apiClusterNodeDetail)
	mux.HandleFunc(base+"/nodes/settings", h.apiClusterNodeSettings)
	mux.HandleFunc(base+"/nodes/tokens", h.apiClusterJoinTokens)
	mux.HandleFunc("POST "+base+"/nodes/join", h.apiClusterJoin)
	mux.HandleFunc(base+"/security/locked-accounts", h.apiLockedAccounts)
	mux.HandleFunc(base+"/security/locked-accounts/{kind}/{id}", h.apiUnlockAccount)
	mux.HandleFunc(base+"/security/settings", h.apiSecuritySettings)
	mux.HandleFunc(base+"/security/report-settings", h.apiBrowserReportSettings)
	mux.HandleFunc(base+"/security/auth", h.apiSecurityAuth)
	mux.HandleFunc(base+"/security/auth/{kind}/providers", h.apiExternalAuthProviders)
	mux.HandleFunc("POST "+base+"/security/auth/ldap/providers/{provider}/test", h.apiTestLDAPProvider)
	mux.HandleFunc(base+"/security/auth/{kind}/providers/{provider}", h.apiExternalAuthProvider)
	mux.Handle("POST "+base+"/security/auth/saml/providers/{provider}/certificate", h.routeHandler("upload", http.HandlerFunc(h.apiSAMLProviderCertificate)))
	mux.HandleFunc(base+"/security/policy", h.apiSecurityPolicy)
	mux.HandleFunc(base+"/security/blocked-ips", h.apiBlockedIPs)
	mux.HandleFunc(base+"/security/blocked-ips/", h.apiBlockedIPs)
	mux.HandleFunc(base+"/security/allowlist", h.apiAllowlist)
	mux.HandleFunc(base+"/security/allowlist/{id}", h.apiAllowlist)
	mux.HandleFunc(base+"/security/allowlist/check/{ip}", func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("check", "1")
		h.apiAllowlist(w, r)
	})
	notificationAPI := func(w http.ResponseWriter, r *http.Request) {
		h.apiNotifications(w, r, operatorTokenHash)
	}
	notificationPreferencesAPI := func(w http.ResponseWriter, r *http.Request) {
		h.apiNotificationPreferences(w, r, operatorTokenHash)
	}
	mux.HandleFunc(base+"/{admin_username}/notifications/preferences", notificationPreferencesAPI)
	mfaAPI := func(w http.ResponseWriter, r *http.Request) {
		h.apiProfileMFA(w, r, operatorTokenHash)
	}
	mux.HandleFunc(base+"/{admin_username}/profile/security", mfaAPI)
	mux.HandleFunc(base+"/{admin_username}/profile/security/totp/setup", mfaAPI)
	mux.HandleFunc(base+"/{admin_username}/profile/security/passkey/setup", mfaAPI)
	mux.HandleFunc(base+"/{admin_username}/profile/security/passkey/reauth/challenge", mfaAPI)
	mux.HandleFunc(base+"/{admin_username}/profile/security/passkey/register", mfaAPI)
	mux.HandleFunc(base+"/{admin_username}/profile/security/passkey/{passkey_id}", mfaAPI)
	mux.HandleFunc(base+"/{admin_username}/profile/security/totp/verify", mfaAPI)
	mux.HandleFunc(base+"/{admin_username}/profile/security/totp/disable", mfaAPI)
	mux.HandleFunc(base+"/{admin_username}/profile/security/totp/recovery-keys", mfaAPI)
	mux.HandleFunc(base+"/{admin_username}/profile/security/recovery-keys/ack", mfaAPI)
	profileTokenHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
		if auth.operator || err != nil || admin.Username != r.PathValue("admin_username") {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			h.apiGetAdminToken(w, r, auth.adminID)
		case http.MethodPost:
			if auth.scope != string(security.ScopeGlobal) {
				w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
				_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
				return
			}
			h.apiRegenerateAdminToken(w, r, auth.adminID, admin.Username)
		default:
			w.Header().Set("Allow", "GET, POST")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		}
	})
	profileHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
		if auth.operator || err != nil || admin.Username != r.PathValue("admin_username") {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_ = apierror.SendOK(w, apiAdminProfileView{
				Username: admin.Username, Email: admin.Email, EmailVerified: admin.EmailVerified,
				NotificationEmail:         optionalEmail(admin.NotificationEmail),
				NotificationEmailVerified: admin.NotificationEmailVerified, PGPPublicKey: admin.PGPPublicKey,
			})
		case http.MethodPatch:
			if auth.scope == string(security.ScopeRead) {
				w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
				_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
				return
			}
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			var input struct {
				Username          *string         `json:"username"`
				Email             *string         `json:"email"`
				NotificationEmail json.RawMessage `json:"notification_email"`
				CurrentPassword   string          `json:"current_password"`
				TOTPCode          string          `json:"totp_code"`
				PGPPublicKey      *string         `json:"pgp_public_key"`
			}
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&input); err != nil || (input.Username == nil && input.Email == nil && input.NotificationEmail == nil && input.PGPPublicKey == nil) {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
				return
			}
			username := admin.Username
			if input.Username != nil {
				username = *input.Username
			}
			email := admin.Email
			if input.Email != nil {
				email = *input.Email
			}
			notificationEmail := optionalEmail(admin.NotificationEmail)
			if input.NotificationEmail != nil {
				if string(input.NotificationEmail) == "null" {
					notificationEmail = nil
				} else if err := json.Unmarshal(input.NotificationEmail, &notificationEmail); err != nil || notificationEmail == nil {
					_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
					return
				}
			}
			publicKey := admin.PGPPublicKey
			if input.PGPPublicKey != nil {
				publicKey = strings.TrimSpace(*input.PGPPublicKey)
			}
			if len(publicKey) > 16<<10 || (publicKey != "" && security.ValidatePGPPublicKey(publicKey) != nil) {
				_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
				return
			}
			changedAddress := email != admin.Email || !sameOptionalEmail(notificationEmail, admin.NotificationEmail)
			verificationActive := changedAddress && h.svc.EmailVerificationActive(r.Context())
			if verificationActive && h.emailVerificationLink(r, "origin-check") == "" {
				_ = apierror.SendErrorCode(w, apierror.CodePublicOriginRequired)
				return
			}
			pending, err := h.svc.UpdateProfile(r.Context(), admin.ID, username, email, notificationEmail, input.CurrentPassword, input.TOTPCode)
			if errors.Is(err, ErrConflict) {
				_ = apierror.SendErrorCode(w, apierror.CodeConflict)
				return
			}
			if err != nil {
				if errors.Is(err, ErrInvalidCredentials) {
					_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
				} else if strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "required") {
					_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
				} else {
					slog.Error("admin profile update failed", "error", err)
					_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				}
				return
			}
			if input.PGPPublicKey != nil {
				if _, err := database.ExecContext(r.Context(), h.svc.store.db, database.TimeoutWrite,
					`UPDATE admins SET pgp_public_key = ?, updated_at = ? WHERE id = ?`, publicKey, database.FormatTime(time.Now()), admin.ID); err != nil {
					slog.Error("admin profile PGP key update failed", "error", err)
					_ = apierror.SendErrorCode(w, apierror.CodeServerError)
					return
				}
			}
			if err := h.deliverEmailVerifications(r, pending, username); err != nil {
				slog.Error("admin profile verification delivery failed", "error", err)
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			if h.audit != nil {
				h.audit("admin.profile.updated", admin.Username, map[string]any{
					"username_changed": username != admin.Username, "account_email_changed": email != admin.Email,
					"notification_email_changed": !sameOptionalEmail(notificationEmail, admin.NotificationEmail),
					"pgp_public_key_configured":  publicKey != "",
				}, true)
			}
			_ = apierror.SendOK(w, apiAdminProfileUpdate{Username: username, PGPPublicKeyConfigured: publicKey != ""})
		default:
			w.Header().Set("Allow", "GET, PATCH")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		}
	})
	profilePasswordHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
		if auth.operator || err != nil || admin.Username != r.PathValue("admin_username") {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if auth.scope == string(security.ScopeRead) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		var input struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || input.CurrentPassword == "" || input.NewPassword == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		if err := h.svc.ChangePassword(r.Context(), admin.ID, input.CurrentPassword, input.NewPassword); err != nil {
			if errors.Is(err, ErrInvalidCredentials) {
				_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			} else if errors.Is(err, user.ErrPasswordLength) || errors.Is(err, user.ErrPasswordComposition) || errors.Is(err, user.ErrPasswordWhitespace) || errors.Is(err, user.ErrPasswordRecentlyUsed) {
				_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			} else {
				slog.Error("admin password change failed", "error", err)
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			}
			return
		}
		if h.audit != nil {
			ip := r.RemoteAddr
			if h.clientIP != nil {
				ip = h.clientIP(r)
			}
			h.audit("admin.password_changed", admin.Username, map[string]any{"ip": ip}, true)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc(base+"/ssl", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
			if ok {
				h.apiGetSSL(w)
			}
		case http.MethodPatch:
			auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
			if ok {
				h.apiPatchSSL(w, r, auth)
			}
		default:
			w.Header().Set("Allow", "GET, PATCH")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		}
	})
	mux.HandleFunc(base+"/network/geoip", func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if ok {
			h.apiGeoIP(w, r, auth)
		}
	})
	mux.HandleFunc(base+"/network/geoip/update", h.apiGeoIPUpdate)
	mux.HandleFunc(base+"/ssl/dns-credentials", func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodGet:
			h.apiGetDNSCredentials(w, r)
		case http.MethodPatch:
			h.apiPatchDNSCredentials(w, r, auth)
		default:
			w.Header().Set("Allow", "GET, PATCH")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		}
	})
	mux.HandleFunc(base+"/ssl/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		if !auth.operator && auth.scope != string(security.ScopeGlobal) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		h.apiRenewSSL(w, r, tlsManager)
	})
	mux.HandleFunc(base+"/security/tokens", func(w http.ResponseWriter, r *http.Request) {
		_, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		h.apiListTokens(w, r)
	})
	mux.HandleFunc(base+"/security/tokens/{token_id}", func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", http.MethodDelete)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		h.apiRevokeToken(w, r, auth)
	})
	mux.HandleFunc(base+"/security/tokens/{token_id}/rotate", func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		h.apiRotateToken(w, r, auth)
	})
	mux.HandleFunc(base+"/backup", func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodGet:
			h.apiListBackups(w, r)
		case http.MethodPost:
			if h.requireGlobalAdminAPI(w, auth) {
				h.apiCreateBackup(w, r, auth)
			}
		default:
			w.Header().Set("Allow", "GET, POST")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		}
	})
	mux.HandleFunc(base+"/backup/settings", func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		h.apiBackupSettings(w, r, auth)
	})
	mux.HandleFunc(base+"/backup/restore", func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if h.requireGlobalAdminAPI(w, auth) {
			h.apiRestoreBackup(w, r, auth)
		}
	})
	mux.HandleFunc(base+"/backup/test", func(w http.ResponseWriter, r *http.Request) {
		auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if h.requireGlobalAdminAPI(w, auth) {
			h.apiTestBackup(w, r)
		}
	})
	mux.Handle("GET "+base+"/backup/{id}/download", h.routeHandler("download", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		if _, ok := h.authorizeAdminAPI(w, r, operatorTokenHash); ok {
			h.apiDownloadBackup(w, r)
		}
	})))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, base+"/") {
			parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, base+"/"), "/"), "/")
			if len(parts) == 2 && parts[0] == "backup" && parts[1] != "notifications" {
				r.SetPathValue("id", parts[1])
				auth, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
				if !ok {
					return
				}
				switch r.Method {
				case http.MethodGet:
					h.apiGetBackup(w, r)
				case http.MethodDelete:
					if h.requireGlobalAdminAPI(w, auth) {
						h.apiDeleteBackup(w, r, auth)
					}
				default:
					w.Header().Set("Allow", "GET, DELETE")
					_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
				}
				return
			}
			if len(parts) == 2 && parts[1] == "notifications" {
				r.SetPathValue("admin_username", parts[0])
				notificationAPI(w, r)
				return
			}
			if len(parts) == 3 && parts[1] == "notifications" && parts[2] == "read-all" {
				r.SetPathValue("admin_username", parts[0])
				notificationAPI(w, r)
				return
			}
			if len(parts) == 3 && parts[1] == "notifications" && parts[2] == "ws" {
				r.SetPathValue("admin_username", parts[0])
				notificationAPI(w, r)
				return
			}
			if len(parts) == 4 && parts[1] == "notifications" && parts[3] == "read" {
				r.SetPathValue("admin_username", parts[0])
				r.SetPathValue("notification_id", parts[2])
				notificationAPI(w, r)
				return
			}
			if len(parts) == 2 && parts[0] == "agents" {
				r.SetPathValue("agent_id", parts[1])
				h.apiAgent(w, r)
				return
			}
			if len(parts) == 2 && parts[1] == "profile" {
				r.SetPathValue("admin_username", parts[0])
				profileHandler.ServeHTTP(w, r)
				return
			}
			if len(parts) == 3 && parts[1] == "profile" && parts[2] == "password" {
				r.SetPathValue("admin_username", parts[0])
				profilePasswordHandler.ServeHTTP(w, r)
				return
			}
			if len(parts) == 3 && parts[2] == "token" {
				if parts[0] == "agents" {
					r.SetPathValue("agent_id", parts[1])
					h.apiAgentToken(w, r)
					return
				}
				if parts[1] == "profile" {
					r.SetPathValue("admin_username", parts[0])
					profileTokenHandler.ServeHTTP(w, r)
					return
				}
			}
		}
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
	})
	return h.withPrivacySignal(negotiateAPI(mux, func(w http.ResponseWriter, r *http.Request) bool {
		_, ok := h.authorizeAdminAPI(w, r, operatorTokenHash)
		return ok
	}))
}

func adminRoutePatternMatches(routePattern, operationPath string) bool {
	if routePattern == "/" {
		return false
	}
	if strings.HasSuffix(routePattern, "/") {
		prefix := strings.TrimSuffix(routePattern, "/")
		return prefix != "" && strings.HasPrefix(operationPath, prefix+"/")
	}
	routeParts := strings.Split(strings.Trim(routePattern, "/"), "/")
	operationParts := strings.Split(strings.Trim(operationPath, "/"), "/")
	if len(routeParts) != len(operationParts) {
		return false
	}
	for index, part := range routeParts {
		routeParam := strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}")
		operationParam := strings.HasPrefix(operationParts[index], "{") && strings.HasSuffix(operationParts[index], "}")
		if routeParam && operationParam {
			continue
		}
		if routeParam || operationParam {
			return false
		}
		if part != operationParts[index] {
			return false
		}
	}
	return true
}

type apiBackupCreate struct {
	Filename    string `json:"filename"`
	Password    string `json:"password"`
	IncludeSSL  bool   `json:"include_ssl"`
	IncludeData bool   `json:"include_data"`
}

type apiBackupRestore struct {
	BackupFile              string `json:"backup_file"`
	Password                string `json:"password"`
	ScheduledBackupPassword string `json:"scheduled_backup_password"`
	Confirm                 string `json:"confirm"`
}

type apiBackupTest struct {
	BackupFile string `json:"backup_file"`
	Password   string `json:"password"`
}

func (h *Handler) apiTestBackup(w http.ResponseWriter, r *http.Request) {
	if h.backups == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var input apiBackupTest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if input.BackupFile != "" && strings.HasSuffix(input.BackupFile, ".enc") && input.Password == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if input.BackupFile != "" {
		report, err := h.backups.Test(input.BackupFile, input.Password)
		result := map[string]any{"backup_file": input.BackupFile, "result": "passed", "report": report}
		if err != nil {
			result["result"] = "failed"
			result["failed_check"] = report.FailedCheck
		}
		_ = apierror.SendOK(w, result)
		return
	}
	names, err := h.backups.DefaultTestFilenames()
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	for _, name := range names {
		if strings.HasSuffix(name, ".enc") && input.Password == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
	}
	results, err := h.backups.TestDefault(input.Password)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	passed := true
	checks := make([]map[string]any, 0, len(results))
	for _, result := range results {
		check := map[string]any{"backup_file": result.Filename, "result": "passed"}
		if result.Err != nil {
			passed = false
			check["result"] = "failed"
			check["failed_check"] = result.Report.FailedCheck
		}
		checks = append(checks, check)
	}
	outcome := "passed"
	if !passed {
		outcome = "failed"
	}
	_ = apierror.SendOK(w, map[string]any{"result": outcome, "backups": checks})
}

func (h *Handler) apiRestoreBackup(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if h.backups == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var input apiBackupRestore
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if input.BackupFile == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if input.Confirm != "RESTORE" {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if strings.HasSuffix(input.BackupFile, ".enc") && input.Password == "" {
		_ = apierror.SendError(w, &apierror.Error{
			Code: apierror.CodeValidationFailed, Message: "Encrypted backup requires password",
			HTTPStatusCode: http.StatusBadRequest,
		})
		return
	}
	if strings.HasSuffix(input.BackupFile, ".enc") && input.ScheduledBackupPassword == "" {
		_ = apierror.SendError(w, &apierror.Error{
			Code: "SCHEDULED_BACKUP_PASSWORD_REQUIRED", Message: "A scheduled-backup password is required for an encrypted restore",
			HTTPStatusCode: http.StatusBadRequest,
		})
		return
	}
	actor := "operator"
	if !auth.operator {
		adminAccount, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		actor = adminAccount.Username
	}
	if h.afterRestore == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if _, err := h.backups.Test(input.BackupFile, input.Password); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	queued := h.afterRestore(func() error {
		_, err := h.backups.RestoreNamed(input.BackupFile, input.Password, input.ScheduledBackupPassword, actor, requestAuditSource(r.Context()), backup.RestoreAuthContext{
			IsServiceUser: true, AdminAuthenticated: true,
		})
		return err
	})
	if !queued {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	_ = apierror.SendOK(w, map[string]any{"restored": true, "backup_file": input.BackupFile, "restart_required": true})
}

func (h *Handler) apiListBackups(w http.ResponseWriter, _ *http.Request) {
	if h.backups == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	files, err := h.backups.List()
	if err != nil {
		slog.Error("admin API backup list failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"backups": files})
}

func (h *Handler) apiGetBackup(w http.ResponseWriter, r *http.Request) {
	if h.backups == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	files, err := h.backups.List()
	if err != nil {
		slog.Error("admin API backup list failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	for _, item := range files {
		if item.Filename == r.PathValue("id") {
			_ = apierror.SendOK(w, item)
			return
		}
	}
	_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
}

func (h *Handler) apiCreateBackup(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if h.backups == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var input apiBackupCreate
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if input.Password == "" {
		input.Password = h.config.Server.Backup.Encryption.Password
	}
	actor := "operator"
	if !auth.operator {
		admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		actor = admin.Username
	}
	result, err := h.backups.CreateManual(backup.CreateOptions{Filename: input.Filename, Password: input.Password, IncludeSSL: input.IncludeSSL, IncludeData: input.IncludeData, CreatedBy: actor, AuditSource: requestAuditSource(r.Context())})
	if err != nil {
		h.svc.NotifyBackupResult(r.Context(), false, "")
		slog.Error("admin API backup creation failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	h.svc.NotifyBackupResult(r.Context(), true, result.Filename)
	w.Header().Set("Cache-Control", "no-store")
	_ = apierror.SendOK(w, map[string]any{"backup": backup.BackupFile{Filename: result.Filename, SizeBytes: result.SizeBytes, CreatedAt: result.CreatedAt, Encrypted: result.Encrypted}})
}

func (h *Handler) apiDeleteBackup(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if h.backups == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	actor := "operator"
	if !auth.operator {
		admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		actor = admin.Username
	}
	dependents, err := h.backups.DeleteWithDetailsSource(r.PathValue("id"), actor, requestAuditSource(r.Context()))
	if err != nil {
		if errors.Is(err, backup.ErrBackupBaseInUse) {
			_ = apierror.SendError(w, &apierror.Error{
				Code: "BACKUP_BASE_IN_USE", Message: "Backup is required by retained incremental backups",
				HTTPStatusCode: http.StatusConflict, Details: map[string]any{"dependent_incrementals": dependents},
			})
			return
		}
		if errors.Is(err, backup.ErrBackupNotFound) {
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			return
		}
		slog.Error("admin API backup deletion failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"deleted": true})
}

func requestAuditSource(ctx context.Context) string {
	if identity, ok := middleware.AuthFromContext(ctx); ok && identity.Source == "mcp" {
		return "mcp"
	}
	return "api"
}

func (h *Handler) apiDownloadBackup(w http.ResponseWriter, r *http.Request) {
	if h.backups == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	file, item, err := h.backups.Open(r.PathValue("id"))
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	defer func() { _ = file.Close() }()
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": item.Filename}))
	http.ServeContent(w, r, item.Filename, item.CreatedAt, file)
}

func (h *Handler) requireGlobalAdminAPI(w http.ResponseWriter, auth apiTokenAuth) bool {
	if auth.operator || auth.scope == string(security.ScopeGlobal) {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
	_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
	return false
}

type adminAPIToken struct {
	ID          int64      `json:"id"`
	OwnerType   string     `json:"owner_type"`
	OwnerID     int64      `json:"owner_id"`
	Name        string     `json:"name"`
	Prefix      string     `json:"prefix"`
	Last4       string     `json:"last4"`
	Scope       string     `json:"scope"`
	Role        string     `json:"role,omitempty"`
	OrgID       int64      `json:"org_id,omitempty"`
	ZoneID      int64      `json:"zone_id,omitempty"`
	Capability  string     `json:"capability,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	RotationDue bool       `json:"rotation_due"`
}

func apiTokenTime(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}

func (h *Handler) apiListTokens(w http.ResponseWriter, r *http.Request) {
	rows, cancel, err := database.QueryContext(r.Context(), h.svc.store.db, database.TimeoutSimple,
		`SELECT id, owner_type, owner_id, name, token_hash, token_prefix, token_last4,
		 scope, role, org_id, zone_id, capability, last_used_at, revoked_at,
		 expires_at, created_at FROM tokens ORDER BY id DESC`)
	if err != nil {
		slog.Error("admin API token list failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	tokens := make([]adminAPIToken, 0)
	now := time.Now()
	for rows.Next() {
		var token model.Token
		var lastUsed, revoked, expires, created any
		if err := rows.Scan(&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.Hash, &token.Prefix, &token.Last4,
			&token.Scope, &token.Role, &token.OrgID, &token.ZoneID, &token.Capability,
			&lastUsed, &revoked, &expires, &created); err != nil {
			slog.Error("admin API token row scan failed", "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		token.LastUsedAt = database.ScanTime(lastUsed)
		token.RevokedAt = database.ScanTime(revoked)
		token.ExpiresAt = database.ScanTime(expires)
		token.CreatedAt = database.ScanTime(created)
		tokens = append(tokens, adminAPIToken{
			ID: token.ID, OwnerType: token.OwnerType, OwnerID: token.OwnerID,
			Name: token.Name, Prefix: token.Prefix, Last4: token.Last4, Scope: token.Scope,
			Role: token.Role, OrgID: token.OrgID, ZoneID: token.ZoneID, Capability: token.Capability,
			LastUsedAt: apiTokenTime(token.LastUsedAt), RevokedAt: apiTokenTime(token.RevokedAt),
			ExpiresAt: apiTokenTime(token.ExpiresAt), CreatedAt: token.CreatedAt,
			RotationDue: h.tokenRotationDue(token, now),
		})
	}
	if err := rows.Err(); err != nil {
		slog.Error("admin API token list iteration failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, map[string]any{"tokens": tokens})
}

func (h *Handler) apiRevokeToken(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	token, ok := h.apiTokenByPathID(w, r)
	if !ok {
		return
	}
	if err := serverstore.New(h.svc.store.db).RevokeToken(r.Context(), token.ID); err != nil {
		slog.Error("admin API token revocation failed", "token_id", token.ID, "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.recordAPIAdminTokenEvent(r, auth, token, "token.revoked", map[string]any{"token_prefix": token.Prefix})
	_ = apierror.SendOK(w, map[string]any{"revoked": true, "id": token.ID})
}

func (h *Handler) apiRotateToken(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	token, ok := h.apiTokenByPathID(w, r)
	if !ok {
		return
	}
	prefix, err := apiTokenSecretPrefix(token)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	secret, err := security.GenerateToken(prefix)
	if err != nil {
		slog.Error("admin API token rotation failed", "token_id", token.ID, "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	rotatedAt := time.Now()
	_, err = database.ExecContext(r.Context(), h.svc.store.db, database.TimeoutWrite,
		`UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, last_used_at = NULL, revoked_at = NULL, created_at = ? WHERE id = ?`,
		security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret), database.FormatTime(rotatedAt), token.ID)
	if err != nil {
		slog.Error("admin API token rotation update failed", "token_id", token.ID, "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.recordAPIAdminTokenEvent(r, auth, token, "token.revoked", map[string]any{"token_prefix": token.Prefix, "rotated": true})
	rotated := token
	rotated.Prefix = security.TokenPrefixDisplay(secret)
	rotated.Last4 = security.TokenLast4(secret)
	rotated.CreatedAt = rotatedAt
	h.recordAPIAdminTokenEvent(r, auth, rotated, "token.created", map[string]any{
		"token_prefix": rotated.Prefix,
		"scope":        token.Scope,
		"expires_at":   token.ExpiresAt,
		"rotated":      true,
	})
	w.Header().Set("Cache-Control", "no-store")
	_ = apierror.SendOK(w, map[string]any{"id": token.ID, "token": secret, "prefix": rotated.Prefix})
}

func apiTokenSecretPrefix(token model.Token) (string, error) {
	switch token.OwnerType {
	case string(security.OwnerAdmin):
		return security.PrefixAdmin, nil
	case string(security.OwnerUser):
		return security.PrefixUser, nil
	case string(security.OwnerOrg):
		return security.PrefixOrg, nil
	default:
		return "", fmt.Errorf("unknown token owner type %q", token.OwnerType)
	}
}

func (h *Handler) apiTokenByPathID(w http.ResponseWriter, r *http.Request) (model.Token, bool) {
	id, err := strconv.ParseInt(r.PathValue("token_id"), 10, 64)
	if err != nil || id < 1 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return model.Token{}, false
	}
	token, err := serverstore.New(h.svc.store.db).TokenByID(r.Context(), id)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return model.Token{}, false
	}
	return token, true
}

func (h *Handler) recordAPIAdminTokenEvent(r *http.Request, auth apiTokenAuth, token model.Token, event string, details map[string]any) {
	actorType := "admin"
	actorID := auth.actor
	if actorID == "" {
		actorID = "operator"
	}
	if auth.actor == "cluster_api_key" {
		actorType = "cluster_api_key"
		actorID = ""
	}
	if auth.adminID > 0 {
		actorID = fmt.Sprint(auth.adminID)
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		slog.Error("admin API token audit details encoding failed", "error", err)
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	_, err = database.ExecContext(r.Context(), h.svc.serverDB, database.TimeoutWrite,
		`INSERT INTO audit_log (event, actor_type, actor_id, target_type, target_id, ip_address, details, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, event, actorType, actorID, "token",
		fmt.Sprint(token.ID), ip, string(encoded), database.FormatTime(time.Now()))
	if err != nil {
		slog.Error("admin API token audit write failed", "event", event, "error", err)
	}
}

func (h *Handler) authorizeAdminAPI(w http.ResponseWriter, r *http.Request, operatorTokenHash string) (apiTokenAuth, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q`, paths.ProjectName()))
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return apiTokenAuth{}, false
	}
	presented := parts[1]
	info, parseErr := security.ParseToken(presented)
	if parseErr == nil && info.OwnerType == security.OwnerAdmin {
		if h.config.Server.Token != "" && security.VerifyTokenHash(presented, operatorTokenHash) {
			return apiTokenAuth{operator: true, scope: string(security.ScopeGlobal)}, true
		}

		var tokenID, ownerID int64
		var scope string
		var expiresAt any
		err := database.QueryRowContext(r.Context(), h.svc.store.db, database.TimeoutSimple,
			func(row *sql.Row) error {
				return row.Scan(&tokenID, &ownerID, &scope, &expiresAt)
			},
			`SELECT id, owner_id, scope, expires_at FROM tokens WHERE owner_type = ? AND token_hash = ? AND revoked_at IS NULL`,
			string(security.OwnerAdmin), security.HashToken(presented))
		if err == nil {
			admin, lookupErr := h.svc.store.AdminByID(r.Context(), ownerID)
			if lookupErr != nil || admin.Disabled {
				return h.rejectAdminAPIToken(w)
			}
			expires := database.ScanTime(expiresAt)
			if !expires.IsZero() && !time.Now().Before(expires) {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q, error="invalid_token"`, paths.ProjectName()))
				_ = apierror.SendErrorCode(w, apierror.CodeTokenExpired)
				return apiTokenAuth{}, false
			}
			if scope == "" {
				scope = string(security.ScopeGlobal)
			}
			if scope != string(security.ScopeGlobal) && scope != string(security.ScopeReadWrite) && scope != string(security.ScopeRead) {
				return h.rejectAdminAPIToken(w)
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				_, err = database.ExecContext(r.Context(), h.svc.store.db, database.TimeoutWrite,
					`UPDATE tokens SET last_used_at = ? WHERE id = ?`, database.FormatTime(time.Now()), tokenID)
				if err != nil {
					slog.Error("admin API token use timestamp update failed", "error", err)
				}
			}
			return apiTokenAuth{adminID: ownerID, scope: scope}, true
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return h.rejectAdminAPIToken(w)
		}
	}
	clusterKeyValid, err := database.VerifyClusterAPIKey(r.Context(), h.svc.serverDB, presented)
	if err != nil {
		slog.Error("cluster API key verification failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return apiTokenAuth{}, false
	}
	if clusterKeyValid {
		return apiTokenAuth{operator: true, scope: string(security.ScopeGlobal), actor: "cluster_api_key"}, true
	}
	return h.rejectAdminAPIToken(w)
}

func (h *Handler) apiGetAdminToken(w http.ResponseWriter, r *http.Request, adminID int64) {
	var prefix, last4, scope string
	err := database.QueryRowContext(r.Context(), h.svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&prefix, &last4, &scope) },
		`SELECT token_prefix, token_last4, scope FROM tokens WHERE owner_type = ? AND owner_id = ? AND name = 'profile' AND revoked_at IS NULL`,
		string(security.OwnerAdmin), adminID)
	if errors.Is(err, sql.ErrNoRows) || database.IsNotFound(err) {
		_ = apierror.SendOK(w, map[string]any{"configured": false})
		return
	}
	if err != nil {
		slog.Error("admin API token profile read failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, map[string]any{
		"configured": true,
		"token":      model.Token{Prefix: prefix, Last4: last4}.Masked(),
		"scope":      scope,
	})
}

func (h *Handler) apiRegenerateAdminToken(w http.ResponseWriter, r *http.Request, adminID int64, username string) {
	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		slog.Error("admin API token regeneration failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	scope := string(security.ScopeGlobal)
	var expiresAt any
	err = database.QueryRowContext(r.Context(), h.svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&scope, &expiresAt) },
		`SELECT scope, expires_at FROM tokens WHERE owner_type = ? AND owner_id = ? AND name = 'profile'`,
		string(security.OwnerAdmin), adminID)
	if errors.Is(err, sql.ErrNoRows) || database.IsNotFound(err) {
		if expiry := h.config.Server.Security.Tokens.DefaultExpiry.Duration(); expiry > 0 {
			expiresAt = database.FormatTime(time.Now().Add(expiry))
		}
	} else if err != nil {
		slog.Error("admin API token profile lookup failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_, err = database.ExecContext(r.Context(), h.svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at)
		 VALUES (?, ?, 'profile', ?, ?, ?, ?, ?)
		 ON CONFLICT(owner_type, owner_id, name) DO UPDATE SET
		 token_hash = excluded.token_hash, token_prefix = excluded.token_prefix, token_last4 = excluded.token_last4,
		 last_used_at = NULL, revoked_at = NULL, created_at = excluded.created_at`,
		string(security.OwnerAdmin), adminID, security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret), scope, expiresAt)
	if err != nil {
		slog.Error("admin API token regeneration failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	ip := r.RemoteAddr
	if h.clientIP != nil {
		ip = h.clientIP(r)
	}
	details, _ := json.Marshal(map[string]string{"admin_username": username})
	_, err = database.ExecContext(r.Context(), h.svc.serverDB, database.TimeoutWrite,
		`INSERT INTO audit_log (event, actor_type, actor_id, target_type, target_id, ip_address, details, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"admin.token_regenerated", "admin", fmt.Sprint(adminID), "admin", fmt.Sprint(adminID), ip, string(details), database.FormatTime(time.Now()))
	if err != nil {
		slog.Error("admin API token regeneration audit write failed", "error", err)
	}
	h.svc.notifyAdminWebhook(r.Context(), "token_regenerated", "Admin API token regenerated", "An administrator regenerated an API token.", "warning", "")
	h.svc.notifyAdminEvent(r.Context(), adminID, "token_regenerated", "Admin API token regenerated", "Your profile API token was regenerated.", "/profile", "token_regenerated", map[string]string{
		"token_name": "profile", "ip": ip, "timestamp": time.Now().UTC().Format(time.RFC1123),
	})
	w.Header().Set("Cache-Control", "no-store")
	_ = apierror.SendOK(w, map[string]any{"token": secret, "name": "profile", "scope": scope})
}

func (h *Handler) rejectAdminAPIToken(w http.ResponseWriter) (apiTokenAuth, bool) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q, error="invalid_token"`, paths.ProjectName()))
	_ = apierror.SendErrorCode(w, apierror.CodeTokenInvalid)
	return apiTokenAuth{}, false
}

func (h *Handler) apiGetSSL(w http.ResponseWriter) {
	_ = apierror.SendOK(w, h.apiSSLSettings())
}

func (h *Handler) apiSSLSettings() apiSSLSettings {
	settings := h.config.Server.SSL
	return apiSSLSettings{
		Enabled:     settings.Enabled,
		HTTPSPort:   h.config.HTTPSPort(),
		Cert:        settings.Cert,
		Key:         settings.Key,
		MinVersion:  settings.MinVersion,
		LetsEncrypt: apiLetsEncrypt{Enabled: settings.LetsEncrypt.Enabled, Email: settings.LetsEncrypt.Email, Staging: settings.LetsEncrypt.Staging, Challenge: settings.LetsEncrypt.Challenge, DNSProvider: settings.LetsEncrypt.DNSProvider},
	}
}

func (h *Handler) apiPatchSSL(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if !auth.operator && auth.scope != string(security.ScopeGlobal) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var input apiSSLUpdate
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	old := h.config.Server.SSL
	candidate := old
	if input.Enabled != nil {
		candidate.Enabled = *input.Enabled
	}
	if input.Cert != nil {
		candidate.Cert = strings.TrimSpace(*input.Cert)
	}
	if input.Key != nil {
		candidate.Key = strings.TrimSpace(*input.Key)
	}
	if input.MinVersion != nil {
		candidate.MinVersion = strings.TrimSpace(*input.MinVersion)
	}
	if input.LetsEncrypt != nil {
		if input.LetsEncrypt.Enabled != nil {
			candidate.LetsEncrypt.Enabled = *input.LetsEncrypt.Enabled
		}
		if input.LetsEncrypt.Email != nil {
			candidate.LetsEncrypt.Email = strings.TrimSpace(*input.LetsEncrypt.Email)
		}
		if input.LetsEncrypt.Staging != nil {
			candidate.LetsEncrypt.Staging = *input.LetsEncrypt.Staging
		}
		if input.LetsEncrypt.Challenge != nil {
			candidate.LetsEncrypt.Challenge = strings.TrimSpace(*input.LetsEncrypt.Challenge)
		}
		if input.LetsEncrypt.DNSProvider != nil {
			candidate.LetsEncrypt.DNSProvider = strings.ToLower(strings.TrimSpace(*input.LetsEncrypt.DNSProvider))
			if candidate.LetsEncrypt.DNSProvider != old.LetsEncrypt.DNSProvider {
				candidate.LetsEncrypt.DNSCredentials = nil
			}
		}
	}
	if (candidate.Cert == "") != (candidate.Key == "") {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if _, err := ssl.ParseMinVersion(candidate.MinVersion); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	challenge, err := ssl.ParseChallenge(candidate.LetsEncrypt.Challenge)
	if err != nil || (candidate.LetsEncrypt.Enabled && candidate.LetsEncrypt.Email == "") {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if candidate.LetsEncrypt.Enabled {
		email, err := user.ValidateEmail(candidate.LetsEncrypt.Email)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		candidate.LetsEncrypt.Email = email
	}
	candidate.LetsEncrypt.Challenge = challenge.String()
	if candidate.LetsEncrypt.DNSProvider != "" && len(candidate.LetsEncrypt.DNSCredentials) > 0 && (candidate.LetsEncrypt.Enabled && challenge == ssl.ChallengeDNS01 || candidate.LetsEncrypt.DNSProvider != old.LetsEncrypt.DNSProvider) {
		if _, err := ssl.NewDNSProvider(candidate.LetsEncrypt.DNSProvider, candidate.LetsEncrypt.DNSCredentials); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
	}
	h.config.Server.SSL = candidate
	if err := h.config.Save(); err != nil {
		h.config.Server.SSL = old
		slog.ErrorContext(r.Context(), "admin API SSL settings save failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if candidate.LetsEncrypt.DNSProvider != old.LetsEncrypt.DNSProvider {
		if err := database.SetDNSValidatedAt(r.Context(), h.svc.serverDB, time.Time{}); err != nil {
			slog.ErrorContext(r.Context(), "admin API DNS validation status clear failed", "error", err)
		}
	}
	_ = apierror.SendOK(w, h.apiSSLSettings())
}

type apiDNSCredentialUpdate struct {
	Credentials     map[string]json.RawMessage `json:"credentials"`
	Clear           bool                       `json:"clear"`
	CurrentPassword string                     `json:"current_password"`
}

func (h *Handler) apiGetDNSCredentials(w http.ResponseWriter, r *http.Request) {
	provider := h.config.Server.SSL.LetsEncrypt.DNSProvider
	variables := h.dnsCredentialStatus(provider)
	validatedAt, err := database.DNSValidatedAt(r.Context(), h.svc.serverDB)
	if err != nil {
		slog.ErrorContext(r.Context(), "admin API DNS credential status read failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	var validatedValue any
	if !validatedAt.IsZero() {
		validatedValue = validatedAt.Format(time.RFC3339)
	}
	_ = apierror.SendOK(w, map[string]any{"provider": provider, "variables": variables, "validated_at": validatedValue})
}

func (h *Handler) dnsCredentialStatus(provider string) []map[string]any {
	credentials := h.config.Server.SSL.LetsEncrypt.DNSCredentials
	names := append([]string(nil), commonDNSCredentialNames(provider)...)
	for name := range credentials {
		names = append(names, name)
	}
	sort.Strings(names)
	names = uniqueStrings(names)
	variables := make([]map[string]any, 0, len(names))
	for _, name := range names {
		variables = append(variables, map[string]any{"name": name, "set": credentials[name] != ""})
	}
	return variables
}

func (h *Handler) apiPatchDNSCredentials(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if !auth.operator && auth.scope != string(security.ScopeGlobal) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	if auth.operator || auth.adminID == 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var input apiDNSCredentialUpdate
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) || input.CurrentPassword == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID)
	if err != nil || admin.Disabled {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	valid, err := security.VerifyPassword(input.CurrentPassword, admin.PasswordHash)
	if err != nil || !valid {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	old := h.config.Server.SSL.LetsEncrypt
	provider := strings.TrimSpace(old.DNSProvider)
	if provider == "" || !containsString(ssl.DNSProviderNames(), provider) {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	credentials := make(map[string]string, len(old.DNSCredentials)+len(input.Credentials))
	if !input.Clear {
		for name, value := range old.DNSCredentials {
			credentials[name] = value
		}
	}
	changed := make([]string, 0, len(input.Credentials)+len(old.DNSCredentials))
	for name, raw := range input.Credentials {
		if !validCredentialVariable(name) {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		if string(raw) == "null" {
			if _, exists := credentials[name]; exists {
				delete(credentials, name)
				changed = append(changed, name)
			}
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil || len(value) > 4096 {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		if credentials[name] != value {
			credentials[name] = value
			changed = append(changed, name)
		}
	}
	if input.Clear {
		for name := range old.DNSCredentials {
			changed = append(changed, name)
		}
		credentials = make(map[string]string)
	}
	warnings := []string{}
	if len(credentials) > 0 {
		if _, err := ssl.NewDNSProvider(provider, credentials); err != nil {
			warnings = ssl.DNSProviderVariableNames(err)
		}
	}
	if len(changed) == 0 {
		_ = apierror.SendOK(w, map[string]any{"saved": true, "variables": h.dnsCredentialStatus(provider), "warnings": warnings})
		return
	}
	for name := range credentials {
		if !validCredentialVariable(name) {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
	}
	oldCredentials := old.DNSCredentials
	old.DNSCredentials = credentials
	h.config.Server.SSL.LetsEncrypt = old
	if err := h.config.Save(); err != nil {
		h.config.Server.SSL.LetsEncrypt.DNSCredentials = oldCredentials
		slog.ErrorContext(r.Context(), "admin API DNS credential save failed", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if err := database.SetDNSValidatedAt(r.Context(), h.svc.serverDB, time.Time{}); err != nil {
		slog.ErrorContext(r.Context(), "admin API DNS validation status clear failed", "error", err)
	}
	sort.Strings(changed)
	if h.audit != nil {
		h.audit("config.updated", admin.Username, map[string]any{"variables": uniqueStrings(changed)}, true)
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = apierror.SendOK(w, map[string]any{"saved": true, "variables": h.dnsCredentialStatus(provider), "warnings": warnings})
}

func (h *Handler) apiRenewSSL(w http.ResponseWriter, r *http.Request, manager *ssl.Manager) {
	if manager == nil || !manager.ACMEEnabled() {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	certificates, err := manager.ManagedCertificates()
	if err != nil {
		slog.ErrorContext(r.Context(), "admin API could not list managed certificates", "error", err)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if len(certificates) == 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	renewed := make([]string, 0, len(certificates))
	for _, certificate := range certificates {
		if _, err := manager.IssueFor(r.Context(), certificate.FQDN); err != nil {
			slog.ErrorContext(r.Context(), "admin API certificate renewal failed", "domain", certificate.FQDN, "error", err)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		renewed = append(renewed, certificate.FQDN)
	}
	_ = apierror.SendOK(w, map[string]any{"renewed": renewed})
}
