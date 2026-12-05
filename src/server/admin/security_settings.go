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
	SoftLockAttempts      int    `json:"soft_lock_attempts"`
	SoftLockWindow        string `json:"soft_lock_window"`
	SoftLockDuration      string `json:"soft_lock_duration"`
	HardLockAttempts      int    `json:"hard_lock_attempts"`
	HardLockWindow        string `json:"hard_lock_window"`
	HardLockDuration      string `json:"hard_lock_duration"`
	PermanentLockAttempts int    `json:"permanent_lock_attempts"`
	PermanentLockWindow   string `json:"permanent_lock_window"`
}

type securityAuthUpdate struct {
	Password       *passwordPolicyUpdate `json:"password"`
	AccountLockout *accountLockoutUpdate `json:"account_lockout"`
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
	SoftLockAttempts      *int    `json:"soft_lock_attempts"`
	SoftLockWindow        *string `json:"soft_lock_window"`
	SoftLockDuration      *string `json:"soft_lock_duration"`
	HardLockAttempts      *int    `json:"hard_lock_attempts"`
	HardLockWindow        *string `json:"hard_lock_window"`
	HardLockDuration      *string `json:"hard_lock_duration"`
	PermanentLockAttempts *int    `json:"permanent_lock_attempts"`
	PermanentLockWindow   *string `json:"permanent_lock_window"`
}

type securityAuthPageData struct {
	Password       config.PasswordPolicy
	AccountLockout config.AccountLockout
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
	return securityAuthPageData{
		Password:       h.config.Server.Security.Password,
		AccountLockout: h.config.Server.Security.AccountLockout,
	}
}

func (h *Handler) restoreSecurityAuthPageData(data securityAuthPageData) {
	h.config.Server.Security.Password = data.Password
	h.config.Server.Security.AccountLockout = data.AccountLockout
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
	if h.audit != nil {
		h.audit("security.auth.settings_updated", admin.Username, map[string]any{
			"password_min_length":    h.config.Server.Security.Password.MinLength,
			"password_max_age_days":  h.config.Server.Security.Password.MaxAgeDays,
			"password_history_count": h.config.Server.Security.Password.HistoryCount,
			"account_lockout":        h.config.Server.Security.AccountLockout,
		}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/auth?saved=1")
}

func securityAuthUpdateFromForm(r *http.Request) (securityAuthUpdate, error) {
	parseInt := func(name string) (int, error) {
		return strconv.Atoi(formValue(r, name))
	}
	minLength, err := parseInt("min_length")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	maxAge, err := parseInt("max_age_days")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	history, err := parseInt("history_count")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	softAttempts, err := parseInt("soft_lock_attempts")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	hardAttempts, err := parseInt("hard_lock_attempts")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	permanentAttempts, err := parseInt("permanent_lock_attempts")
	if err != nil {
		return securityAuthUpdate{}, err
	}
	return securityAuthUpdate{
		Password: &passwordPolicyUpdate{
			MinLength: &minLength, RequireUppercase: boolForm(r, "require_uppercase"),
			RequireLowercase: boolForm(r, "require_lowercase"), RequireNumber: boolForm(r, "require_number"),
			RequireSpecial: boolForm(r, "require_special"), MaxAgeDays: &maxAge, HistoryCount: &history,
		},
		AccountLockout: &accountLockoutUpdate{
			SoftLockAttempts: &softAttempts, SoftLockWindow: stringForm(r, "soft_lock_window"),
			SoftLockDuration: stringForm(r, "soft_lock_duration"), HardLockAttempts: &hardAttempts,
			HardLockWindow: stringForm(r, "hard_lock_window"), HardLockDuration: stringForm(r, "hard_lock_duration"),
			PermanentLockAttempts: &permanentAttempts, PermanentLockWindow: stringForm(r, "permanent_lock_window"),
		},
	}, nil
}

func boolForm(r *http.Request, name string) *bool {
	value := formValue(r, name)
	parsed := value == "1" || strings.EqualFold(value, "true")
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

func (h *Handler) apiSecuritySettings(w http.ResponseWriter, r *http.Request) {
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
		actor := "operator"
		if !auth.operator {
			if admin, err := h.svc.store.AdminByID(r.Context(), auth.adminID); err == nil {
				actor = admin.Username
			}
		}
		if h.audit != nil {
			h.audit("security.auth.settings_updated", actor, map[string]any{
				"password_min_length":    h.config.Server.Security.Password.MinLength,
				"password_max_age_days":  h.config.Server.Security.Password.MaxAgeDays,
				"password_history_count": h.config.Server.Security.Password.HistoryCount,
				"account_lockout":        h.config.Server.Security.AccountLockout,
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
			SoftLockAttempts: lockout.SoftLockAttempts, SoftLockWindow: lockout.SoftLockWindow.String(),
			SoftLockDuration: lockout.SoftLockDuration.String(), HardLockAttempts: lockout.HardLockAttempts,
			HardLockWindow: lockout.HardLockWindow.String(), HardLockDuration: lockout.HardLockDuration.String(),
			PermanentLockAttempts: lockout.PermanentLockAttempts, PermanentLockWindow: lockout.PermanentLockWindow.String(),
		},
	}
}

func (h *Handler) restoreSecurityAuthSettings(settings securityAuthSettings) {
	h.config.Server.Security.Password = config.PasswordPolicy{
		MinLength: settings.Password.MinLength, RequireUppercase: settings.Password.RequireUppercase,
		RequireLowercase: settings.Password.RequireLowercase, RequireNumber: settings.Password.RequireNumber,
		RequireSpecial: settings.Password.RequireSpecial, MaxAgeDays: settings.Password.MaxAgeDays,
		HistoryCount: settings.Password.HistoryCount,
	}
	lockout := &h.config.Server.Security.AccountLockout
	lockout.SoftLockAttempts = settings.AccountLockout.SoftLockAttempts
	lockout.SoftLockWindow = config.Duration(mustParseDuration(settings.AccountLockout.SoftLockWindow))
	lockout.SoftLockDuration = config.Duration(mustParseDuration(settings.AccountLockout.SoftLockDuration))
	lockout.HardLockAttempts = settings.AccountLockout.HardLockAttempts
	lockout.HardLockWindow = config.Duration(mustParseDuration(settings.AccountLockout.HardLockWindow))
	lockout.HardLockDuration = config.Duration(mustParseDuration(settings.AccountLockout.HardLockDuration))
	lockout.PermanentLockAttempts = settings.AccountLockout.PermanentLockAttempts
	lockout.PermanentLockWindow = config.Duration(mustParseDuration(settings.AccountLockout.PermanentLockWindow))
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
		if settings.SoftLockAttempts != nil {
			lockout.SoftLockAttempts = *settings.SoftLockAttempts
		}
		if settings.HardLockAttempts != nil {
			lockout.HardLockAttempts = *settings.HardLockAttempts
		}
		if settings.PermanentLockAttempts != nil {
			lockout.PermanentLockAttempts = *settings.PermanentLockAttempts
		}
		for _, setting := range []struct {
			value  *string
			target *config.Duration
		}{
			{settings.SoftLockWindow, &lockout.SoftLockWindow},
			{settings.SoftLockDuration, &lockout.SoftLockDuration},
			{settings.HardLockWindow, &lockout.HardLockWindow},
			{settings.HardLockDuration, &lockout.HardLockDuration},
			{settings.PermanentLockWindow, &lockout.PermanentLockWindow},
		} {
			if setting.value == nil {
				continue
			}
			duration, err := config.ParseDuration(*setting.value)
			if err != nil || duration <= 0 {
				return errors.New("admin: invalid account lockout duration")
			}
			*setting.target = config.Duration(duration)
		}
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
	if lockout.SoftLockAttempts <= 0 || lockout.HardLockAttempts <= lockout.SoftLockAttempts || lockout.PermanentLockAttempts <= lockout.HardLockAttempts {
		return errors.New("admin: invalid account lockout attempt thresholds")
	}
	if lockout.SoftLockWindow <= 0 || lockout.SoftLockDuration <= 0 || lockout.HardLockWindow <= 0 || lockout.HardLockDuration <= 0 || lockout.PermanentLockWindow <= 0 {
		return errors.New("admin: invalid account lockout durations")
	}
	h.config.Server.Security.Password = password
	h.config.Server.Security.AccountLockout = lockout
	return nil
}

func mustParseDuration(value string) time.Duration {
	duration, _ := config.ParseDuration(value)
	return duration
}
