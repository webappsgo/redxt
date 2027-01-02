package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

type securityAuthSettings struct {
	Password       apiSecurityPassword `json:"password"`
	AccountLockout apiSecurityLockout  `json:"account_lockout"`
	Session        apiSecuritySession  `json:"session"`
	MFA            apiSecurityMFA      `json:"mfa"`
	Auth           apiExternalAuth     `json:"auth"`
}

type apiExternalAuth struct {
	OIDC apiAuthProviderFamily `json:"oidc"`
	LDAP apiAuthProviderFamily `json:"ldap"`
	SAML apiAuthProviderFamily `json:"saml"`
}

type apiAuthProviderFamily struct {
	Enabled   bool                     `json:"enabled"`
	Providers []apiAuthProviderSummary `json:"providers"`
}

type apiAuthProviderSummary struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Enabled     bool   `json:"enabled"`
}

type apiSecurityMFA struct {
	Enabled bool     `json:"enabled"`
	Methods []string `json:"methods"`
}

type apiSecuritySession struct {
	Admin            apiSessionScope `json:"admin"`
	User             apiSessionScope `json:"user"`
	ExtendOnActivity bool            `json:"extend_on_activity"`
}

type apiSessionScope struct {
	Expiry      string `json:"expiry"`
	IdleTimeout string `json:"idle_timeout"`
}

type apiSecurityPassword struct {
	MinLength        int  `json:"min_length"`
	RequireUppercase bool `json:"require_uppercase"`
	RequireLowercase bool `json:"require_lowercase"`
	RequireNumber    bool `json:"require_number"`
	RequireSpecial   bool `json:"require_special"`
	MaxAgeDays       int  `json:"max_age_days"`
	HistoryCount     int  `json:"history_count"`
}

type apiSecurityLockout struct {
	Soft      apiLockoutTier `json:"soft"`
	Hard      apiLockoutTier `json:"hard"`
	Permanent struct {
		Attempts int `json:"attempts"`
	} `json:"permanent"`
}

type apiLockoutTier struct {
	Attempts int    `json:"attempts"`
	Duration string `json:"duration"`
}

type securityAuthUpdate struct {
	Password       *passwordPolicyUpdate     `json:"password"`
	AccountLockout *accountLockoutUpdate     `json:"account_lockout"`
	Session        *securitySessionUpdate    `json:"session"`
	MFA            *securityMFAUpdate        `json:"mfa"`
	Auth           *externalAuthFamilyUpdate `json:"auth"`
}

type externalAuthFamilyUpdate struct {
	OIDC *authFamilyToggle `json:"oidc"`
	LDAP *authFamilyToggle `json:"ldap"`
	SAML *authFamilyToggle `json:"saml"`
}

type authFamilyToggle struct {
	Enabled *bool `json:"enabled"`
}

type securityMFAUpdate struct {
	Enabled *bool    `json:"enabled"`
	Methods []string `json:"methods"`
}

type securitySessionUpdate struct {
	Admin            *sessionScopeUpdate `json:"admin"`
	User             *sessionScopeUpdate `json:"user"`
	ExtendOnActivity *bool               `json:"extend_on_activity"`
}

type sessionScopeUpdate struct {
	Expiry      *string `json:"expiry"`
	IdleTimeout *string `json:"idle_timeout"`
}

type passwordPolicyUpdate struct {
	MinLength        *int  `json:"min_length"`
	RequireUppercase *bool `json:"require_uppercase"`
	RequireLowercase *bool `json:"require_lowercase"`
	RequireNumber    *bool `json:"require_number"`
	RequireSpecial   *bool `json:"require_special"`
	MaxAgeDays       *int  `json:"max_age_days"`
	HistoryCount     *int  `json:"history_count"`
}

type accountLockoutUpdate struct {
	Soft      *accountLockoutTierUpdate `json:"soft"`
	Hard      *accountLockoutTierUpdate `json:"hard"`
	Permanent *permanentLockoutUpdate   `json:"permanent"`
}

type accountLockoutTierUpdate struct {
	Attempts *int    `json:"attempts"`
	Duration *string `json:"duration"`
}

type permanentLockoutUpdate struct {
	Attempts *int `json:"attempts"`
}

type securityAuthPageData struct {
	Password         config.PasswordPolicy
	AccountLockout   config.AccountLockout
	Sessions         config.Session
	ExtendOnActivity bool
	MFA              config.MFAPolicy
	TOTPAllowed      bool
	PasskeyAllowed   bool
	OIDCEnabled      bool
	LDAPEnabled      bool
	SAMLEnabled      bool
	OIDCProviders    []apiAuthProviderSummary
	LDAPProviders    []apiAuthProviderSummary
	SAMLProviders    []apiAuthProviderSummary
}

func (h *Handler) securityAuthPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	data := h.securityAuthPageData()
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_security.auth_settings"), data)
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_security.settings_saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminsecuritysettings", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) securityAuthPageData() securityAuthPageData {
	mfa := h.config.Server.Security.MFA
	methods := make(map[string]bool, len(mfa.Methods))
	for _, method := range mfa.Methods {
		methods[method] = true
	}
	return securityAuthPageData{
		Password:         h.config.Server.Security.Password,
		AccountLockout:   h.config.Server.Security.AccountLockout,
		Sessions:         h.config.Server.Session,
		ExtendOnActivity: h.config.Server.Session.ExtendOnActivity,
		MFA:              mfa,
		TOTPAllowed:      methods["totp"],
		PasskeyAllowed:   methods["passkey"],
		OIDCEnabled:      h.config.Server.Auth.OIDC.Enabled,
		LDAPEnabled:      h.config.Server.Auth.LDAP.Enabled,
		SAMLEnabled:      h.config.Server.Auth.SAML.Enabled,
		OIDCProviders:    authProviderSummaries(h.config.Server.Auth.OIDC.Providers),
		LDAPProviders:    authProviderSummaries(h.config.Server.Auth.LDAP.Providers),
		SAMLProviders:    authProviderSummaries(h.config.Server.Auth.SAML.Providers),
	}
}

func (h *Handler) restoreSecurityAuthPageData(data securityAuthPageData) {
	h.config.Server.Security.Password = data.Password
	h.config.Server.Security.AccountLockout = data.AccountLockout
	h.config.Server.Session = data.Sessions
	h.config.Server.Security.MFA = data.MFA
	h.config.Server.Auth.OIDC.Enabled = data.OIDCEnabled
	h.config.Server.Auth.LDAP.Enabled = data.LDAPEnabled
	h.config.Server.Auth.SAML.Enabled = data.SAMLEnabled
	h.svc.SetSessionPolicy(h.config.Server.Session)
}

func (h *Handler) saveSecurityAuthPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderSecurityAuthError(w, r, http.StatusBadRequest)
		return
	}
	update, err := securityAuthUpdateFromForm(r)
	if err != nil {
		h.renderSecurityAuthError(w, r, http.StatusBadRequest)
		return
	}
	previous := h.securityAuthPageData()
	if err := h.applySecurityAuthUpdate(update); err != nil {
		h.renderSecurityAuthError(w, r, http.StatusBadRequest)
		return
	}
	if err := h.config.Save(); err != nil {
		h.restoreSecurityAuthPageData(previous)
		h.renderSecurityAuthError(w, r, http.StatusInternalServerError)
		return
	}
	h.svc.SetSessionPolicy(h.config.Server.Session)
	if h.audit != nil {
		h.audit("security.auth.settings_updated", admin.Username, map[string]any{
			"password_min_length":        h.config.Server.Security.Password.MinLength,
			"password_max_age_days":      h.config.Server.Security.Password.MaxAgeDays,
			"password_history_count":     h.config.Server.Security.Password.HistoryCount,
			"account_lockout":            h.config.Server.Security.AccountLockout,
			"session_extend_on_activity": h.config.Server.Session.ExtendOnActivity,
			"session_admin_expiry":       h.config.Server.Session.Admin.MaxAge.String(),
			"session_admin_idle_timeout": h.config.Server.Session.Admin.IdleTimeout.String(),
			"session_user_expiry":        h.config.Server.Session.User.MaxAge.String(),
			"session_user_idle_timeout":  h.config.Server.Session.User.IdleTimeout.String(),
			"mfa_enabled":                h.config.Server.Security.MFA.Enabled,
			"mfa_methods":                h.config.Server.Security.MFA.Methods,
		}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/auth?saved=1")
}

func securityAuthUpdateFromForm(r *http.Request) (securityAuthUpdate, error) {
	parseInt := func(name string) (int, error) {
		return strconv.Atoi(formValue(r, name))
	}
	minLength, err := parseInt("security.password.min_length")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	maxAge, err := parseInt("security.password.max_age")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	history, err := parseInt("security.password.history")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	softAttempts, err := parseInt("security.account_lockout.soft.attempts")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	hardAttempts, err := parseInt("security.account_lockout.hard.attempts")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	permanentAttempts, err := parseInt("security.account_lockout.permanent.attempts")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	return securityAuthUpdate{
		Password: &passwordPolicyUpdate{
			MinLength: &minLength, RequireUppercase: boolForm(r, "security.password.require_uppercase"),
			RequireLowercase: boolForm(r, "security.password.require_lowercase"), RequireNumber: boolForm(r, "security.password.require_number"),
			RequireSpecial: boolForm(r, "security.password.require_special"), MaxAgeDays: &maxAge, HistoryCount: &history,
		},
		AccountLockout: &accountLockoutUpdate{
			Soft:      &accountLockoutTierUpdate{Attempts: &softAttempts, Duration: stringForm(r, "security.account_lockout.soft.duration")},
			Hard:      &accountLockoutTierUpdate{Attempts: &hardAttempts, Duration: stringForm(r, "security.account_lockout.hard.duration")},
			Permanent: &permanentLockoutUpdate{Attempts: &permanentAttempts},
		},
		Session: &securitySessionUpdate{
			Admin:            &sessionScopeUpdate{Expiry: stringForm(r, "session.admin.expiry"), IdleTimeout: stringForm(r, "session.admin.idle_timeout")},
			User:             &sessionScopeUpdate{Expiry: stringForm(r, "session.user.expiry"), IdleTimeout: stringForm(r, "session.user.idle_timeout")},
			ExtendOnActivity: boolForm(r, "session.extend_on_activity"),
		},
		MFA: &securityMFAUpdate{Enabled: boolForm(r, "mfa.enabled"), Methods: append([]string{}, r.Form["mfa.methods"]...)},
		Auth: &externalAuthFamilyUpdate{
			OIDC: &authFamilyToggle{Enabled: boolForm(r, "auth.oidc.enabled")},
			LDAP: &authFamilyToggle{Enabled: boolForm(r, "auth.ldap.enabled")},
			SAML: &authFamilyToggle{Enabled: boolForm(r, "auth.saml.enabled")},
		},
	}, nil
}

func boolForm(r *http.Request, name string) *bool {
	parsed := false
	for _, value := range r.Form[name] {
		if value == "1" || strings.EqualFold(value, "true") {
			parsed = true
			break
		}
	}
	return &parsed
}

func stringForm(r *http.Request, name string) *string {
	value := formValue(r, name)
	return &value
}

func (h *Handler) renderSecurityAuthError(w http.ResponseWriter, r *http.Request, status int) {
	data := h.securityAuthPageData()
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), status)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_security.auth_settings"), data)
	message := "admin_security.validation_error"
	if status >= http.StatusInternalServerError {
		message = "admin_panel.server_error"
	}
	page.Error = h.translate(w, r, message)
	if err := h.templates.Render(w, status, "adminsecuritysettings", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) apiSecurityAuth(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = apierror.SendOK(w, h.securityAuthSettings())
	case http.MethodPatch:
		if !auth.operator && auth.scope != string(security.ScopeGlobal) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		var update securityAuthUpdate
		if err := decodeSecurityAuthUpdate(w, r, &update); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		previous := h.securityAuthSettings()
		if err := h.applySecurityAuthUpdate(update); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		if err := h.config.Save(); err != nil {
			h.restoreSecurityAuthSettings(previous)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.svc.SetSessionPolicy(h.config.Server.Session)
		actor := "operator"
		if !auth.operator {
			if admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID); err == nil {
				actor = admin.Username
			}
		}
		if h.audit != nil {
			h.audit("security.auth.settings_updated", actor, map[string]any{
				"password_min_length":        h.config.Server.Security.Password.MinLength,
				"password_max_age_days":      h.config.Server.Security.Password.MaxAgeDays,
				"password_history_count":     h.config.Server.Security.Password.HistoryCount,
				"account_lockout":            h.config.Server.Security.AccountLockout,
				"session_extend_on_activity": h.config.Server.Session.ExtendOnActivity,
				"session_admin_expiry":       h.config.Server.Session.Admin.MaxAge.String(),
				"session_admin_idle_timeout": h.config.Server.Session.Admin.IdleTimeout.String(),
				"session_user_expiry":        h.config.Server.Session.User.MaxAge.String(),
				"session_user_idle_timeout":  h.config.Server.Session.User.IdleTimeout.String(),
				"mfa_enabled":                h.config.Server.Security.MFA.Enabled,
				"mfa_methods":                h.config.Server.Security.MFA.Methods,
			}, true)
		}
		_ = apierror.SendOK(w, h.securityAuthSettings())
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) securityAuthSettings() securityAuthSettings {
	password := h.config.Server.Security.Password
	lockout := h.config.Server.Security.AccountLockout
	return securityAuthSettings{
		Password: apiSecurityPassword{
			MinLength: password.MinLength, RequireUppercase: password.RequireUppercase,
			RequireLowercase: password.RequireLowercase, RequireNumber: password.RequireNumber,
			RequireSpecial: password.RequireSpecial, MaxAgeDays: password.MaxAgeDays,
			HistoryCount: password.HistoryCount,
		},
		AccountLockout: apiSecurityLockout{
			Soft: apiLockoutTier{Attempts: lockout.Soft.Attempts, Duration: lockout.Soft.Duration.String()},
			Hard: apiLockoutTier{Attempts: lockout.Hard.Attempts, Duration: lockout.Hard.Duration.String()},
			Permanent: struct {
				Attempts int `json:"attempts"`
			}{Attempts: lockout.Permanent.Attempts},
		},
		Session: apiSecuritySession{
			Admin:            apiSessionScope{Expiry: h.config.Server.Session.Admin.MaxAge.String(), IdleTimeout: h.config.Server.Session.Admin.IdleTimeout.String()},
			User:             apiSessionScope{Expiry: h.config.Server.Session.User.MaxAge.String(), IdleTimeout: h.config.Server.Session.User.IdleTimeout.String()},
			ExtendOnActivity: h.config.Server.Session.ExtendOnActivity,
		},
		MFA: apiSecurityMFA{Enabled: h.config.Server.Security.MFA.Enabled, Methods: append([]string(nil), h.config.Server.Security.MFA.Methods...)},
		Auth: apiExternalAuth{
			OIDC: apiAuthProviderFamily{Enabled: h.config.Server.Auth.OIDC.Enabled, Providers: authProviderSummaries(h.config.Server.Auth.OIDC.Providers)},
			LDAP: apiAuthProviderFamily{Enabled: h.config.Server.Auth.LDAP.Enabled, Providers: authProviderSummaries(h.config.Server.Auth.LDAP.Providers)},
			SAML: apiAuthProviderFamily{Enabled: h.config.Server.Auth.SAML.Enabled, Providers: authProviderSummaries(h.config.Server.Auth.SAML.Providers)},
		},
	}
}

func (h *Handler) restoreSecurityAuthSettings(settings securityAuthSettings) {
	h.config.Server.Security.MFA = config.MFAPolicy{Enabled: settings.MFA.Enabled, Methods: append([]string(nil), settings.MFA.Methods...)}
	h.config.Server.Auth.OIDC.Enabled = settings.Auth.OIDC.Enabled
	h.config.Server.Auth.LDAP.Enabled = settings.Auth.LDAP.Enabled
	h.config.Server.Auth.SAML.Enabled = settings.Auth.SAML.Enabled
	h.config.Server.Security.Password = config.PasswordPolicy{
		MinLength: settings.Password.MinLength, RequireUppercase: settings.Password.RequireUppercase,
		RequireLowercase: settings.Password.RequireLowercase, RequireNumber: settings.Password.RequireNumber,
		RequireSpecial: settings.Password.RequireSpecial, MaxAgeDays: settings.Password.MaxAgeDays,
		HistoryCount: settings.Password.HistoryCount,
	}
	lockout := &h.config.Server.Security.AccountLockout
	lockout.Soft = config.AccountLockoutTier{Attempts: settings.AccountLockout.Soft.Attempts, Duration: config.Duration(mustParseDuration(settings.AccountLockout.Soft.Duration))}
	lockout.Hard = config.AccountLockoutTier{Attempts: settings.AccountLockout.Hard.Attempts, Duration: config.Duration(mustParseDuration(settings.AccountLockout.Hard.Duration))}
	lockout.Permanent = config.PermanentAccountLockout{Attempts: settings.AccountLockout.Permanent.Attempts}
	h.config.Server.Session.ExtendOnActivity = settings.Session.ExtendOnActivity
	h.config.Server.Session.Admin.MaxAge = config.Duration(mustParseDuration(settings.Session.Admin.Expiry))
	h.config.Server.Session.Admin.IdleTimeout = config.Duration(mustParseDuration(settings.Session.Admin.IdleTimeout))
	h.config.Server.Session.User.MaxAge = config.Duration(mustParseDuration(settings.Session.User.Expiry))
	h.config.Server.Session.User.IdleTimeout = config.Duration(mustParseDuration(settings.Session.User.IdleTimeout))
	h.svc.SetSessionPolicy(h.config.Server.Session)
}

func decodeSecurityAuthUpdate(w http.ResponseWriter, r *http.Request, update *securityAuthUpdate) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminAPIBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(update); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("admin: multiple JSON values")
	}
	return nil
}

func (h *Handler) applySecurityAuthUpdate(update securityAuthUpdate) error {
	password := h.config.Server.Security.Password
	lockout := h.config.Server.Security.AccountLockout
	session := h.config.Server.Session
	mfa := h.config.Server.Security.MFA
	if policy := update.Password; policy != nil {
		if policy.MinLength != nil {
			password.MinLength = *policy.MinLength
		}
		if policy.RequireUppercase != nil {
			password.RequireUppercase = *policy.RequireUppercase
		}
		if policy.RequireLowercase != nil {
			password.RequireLowercase = *policy.RequireLowercase
		}
		if policy.RequireNumber != nil {
			password.RequireNumber = *policy.RequireNumber
		}
		if policy.RequireSpecial != nil {
			password.RequireSpecial = *policy.RequireSpecial
		}
		if policy.MaxAgeDays != nil {
			password.MaxAgeDays = *policy.MaxAgeDays
		}
		if policy.HistoryCount != nil {
			password.HistoryCount = *policy.HistoryCount
		}
	}
	if settings := update.AccountLockout; settings != nil {
		for _, item := range []struct {
			update *accountLockoutTierUpdate
			target *config.AccountLockoutTier
		}{
			{settings.Soft, &lockout.Soft}, {settings.Hard, &lockout.Hard},
		} {
			if item.update == nil {
				continue
			}
			if item.update.Attempts != nil {
				item.target.Attempts = *item.update.Attempts
			}
			if item.update.Duration != nil {
				duration, err := config.ParseDuration(*item.update.Duration)
				if err != nil || duration <= 0 {
					return errors.New("admin: invalid account lockout duration")
				}
				item.target.Duration = config.Duration(duration)
			}
		}
		if settings.Permanent != nil && settings.Permanent.Attempts != nil {
			lockout.Permanent.Attempts = *settings.Permanent.Attempts
		}
	}
	if settings := update.Session; settings != nil && settings.ExtendOnActivity != nil {
		session.ExtendOnActivity = *settings.ExtendOnActivity
	}
	if settings := update.Session; settings != nil {
		for _, item := range []struct {
			update *sessionScopeUpdate
			scope  *config.SessionScope
		}{
			{settings.Admin, &session.Admin}, {settings.User, &session.User},
		} {
			if item.update == nil {
				continue
			}
			if item.update.Expiry != nil {
				duration, err := config.ParseDuration(*item.update.Expiry)
				if err != nil || duration <= 0 {
					return errors.New("admin: invalid session expiry")
				}
				item.scope.MaxAge = config.Duration(duration)
			}
			if item.update.IdleTimeout != nil {
				duration, err := config.ParseDuration(*item.update.IdleTimeout)
				if err != nil || duration <= 0 || duration > item.scope.MaxAge.Duration() {
					return errors.New("admin: invalid session idle timeout")
				}
				item.scope.IdleTimeout = config.Duration(duration)
			}
		}
	}
	if settings := update.MFA; settings != nil {
		if settings.Enabled != nil {
			mfa.Enabled = *settings.Enabled
		}
		if settings.Methods != nil {
			mfa.Methods = append([]string(nil), settings.Methods...)
		}
	}
	if settings := update.Auth; settings != nil {
		if settings.OIDC != nil && settings.OIDC.Enabled != nil {
			h.config.Server.Auth.OIDC.Enabled = *settings.OIDC.Enabled
		}
		if settings.LDAP != nil && settings.LDAP.Enabled != nil {
			h.config.Server.Auth.LDAP.Enabled = *settings.LDAP.Enabled
		}
		if settings.SAML != nil && settings.SAML.Enabled != nil {
			h.config.Server.Auth.SAML.Enabled = *settings.SAML.Enabled
		}
	}
	if err := validateSecurityMFAPolicy(mfa); err != nil {
		return err
	}
	if password.MinLength < 8 || password.MinLength > 1024 || password.MaxAgeDays < 0 || password.HistoryCount < 0 {
		return errors.New("admin: invalid password policy")
	}
	compliance := h.config.Server.Compliance
	if compliance.HIPAA || compliance.SOC2 || compliance.PCIDSS {
		if password.MinLength < 12 || !password.RequireUppercase || !password.RequireNumber || !password.RequireSpecial || password.MaxAgeDays < 90 || password.HistoryCount < 12 {
			return errors.New("admin: password policy is below the active compliance minimum")
		}
	}
	if lockout.Soft.Attempts <= 0 || lockout.Hard.Attempts <= lockout.Soft.Attempts || lockout.Permanent.Attempts <= lockout.Hard.Attempts {
		return errors.New("admin: invalid account lockout attempt thresholds")
	}
	if lockout.Soft.Duration <= 0 || lockout.Hard.Duration <= 0 {
		return errors.New("admin: invalid account lockout durations")
	}
	h.config.Server.Security.Password = password
	h.config.Server.Security.AccountLockout = lockout
	h.config.Server.Session = session
	h.config.Server.Security.MFA = mfa
	return nil
}

func validateSecurityMFAPolicy(policy config.MFAPolicy) error {
	if len(policy.Methods) == 0 {
		return errors.New("admin: at least one MFA method is required")
	}
	seen := make(map[string]struct{}, len(policy.Methods))
	for _, method := range policy.Methods {
		if method != "totp" && method != "passkey" {
			return errors.New("admin: unsupported MFA method")
		}
		if _, ok := seen[method]; ok {
			return errors.New("admin: duplicate MFA method")
		}
		seen[method] = struct{}{}
	}
	return nil
}

func mustParseDuration(value string) time.Duration {
	duration, _ := config.ParseDuration(value)
	return duration
}
