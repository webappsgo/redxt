package admin

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

type securitySettingsPageData struct {
	Errors                       map[string]string
	AdminPath                    string
	ReadRequests, ReadWindow     int
	WriteRequests, WriteWindow   int
	HealthRequests, HealthWindow int
	StrictRequests, StrictWindow int
	AuthRequests, AuthWindow     int
	AuthPrefixRequests           int
	AuthGlobalRequests           int
	FileUploadRequests           int
	FileUploadWindow             int
	GlobalBurst                  int
	CORS                         string
	CSPEnabled, HSTSEnabled      bool
	HSTSMaxAge                   int
	Lockout                      struct {
		SoftLockAttempts, SoftLockWindow, SoftLockDuration int
		HardLockAttempts, HardLockWindow, HardLockDuration int
		PermanentLockAttempts, PermanentLockWindow         int
	}
	IPBlock                    config.SecurityIPBlock
	FirstDuration, MaxDuration int
}

func (h *Handler) securitySettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_security.settings_title"), h.securitySettingsPageData())
	if r.URL.Query().Get("saved") == "1" {
		page.Notice = h.translate(w, r, "admin_security.settings_saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminsecuritysettingspage", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) securitySettingsPageData() securitySettingsPageData {
	r := h.config.Server.RateLimit
	b := h.config.Server.Security.IPBlock
	return securitySettingsPageData{
		AdminPath:    h.config.Server.AdminPath,
		ReadRequests: r.Read.Requests, ReadWindow: int(time.Duration(r.Read.Window).Seconds()),
		WriteRequests: r.Write.Requests, WriteWindow: int(time.Duration(r.Write.Window).Seconds()),
		HealthRequests: r.Health.Requests, HealthWindow: int(time.Duration(r.Health.Window).Seconds()),
		StrictRequests: h.config.Limit.Strict.Requests, StrictWindow: h.config.Limit.Strict.Window,
		AuthRequests: h.config.Limit.AuthFailures.Requests, AuthWindow: h.config.Limit.AuthFailures.Window,
		AuthPrefixRequests: h.config.Limit.AuthFailures.PrefixRequests, AuthGlobalRequests: h.config.Limit.AuthFailures.GlobalRequests,
		FileUploadRequests: h.config.Limit.FileUpload.Requests, FileUploadWindow: h.config.Limit.FileUpload.Window,
		GlobalBurst: r.GlobalBurst, CORS: h.config.Web.CORS, CSPEnabled: h.config.Web.CSP.Enabled,
		HSTSEnabled: h.config.Web.HSTS.Enabled, HSTSMaxAge: h.config.Web.HSTS.MaxAge,
		Lockout: struct {
			SoftLockAttempts, SoftLockWindow, SoftLockDuration int
			HardLockAttempts, HardLockWindow, HardLockDuration int
			PermanentLockAttempts, PermanentLockWindow         int
		}{
			SoftLockAttempts:      h.config.Server.Security.AccountLockout.SoftLockAttempts,
			SoftLockWindow:        int(time.Duration(h.config.Server.Security.AccountLockout.SoftLockWindow).Seconds()),
			SoftLockDuration:      int(time.Duration(h.config.Server.Security.AccountLockout.SoftLockDuration).Seconds()),
			HardLockAttempts:      h.config.Server.Security.AccountLockout.HardLockAttempts,
			HardLockWindow:        int(time.Duration(h.config.Server.Security.AccountLockout.HardLockWindow).Seconds()),
			HardLockDuration:      int(time.Duration(h.config.Server.Security.AccountLockout.HardLockDuration).Seconds()),
			PermanentLockAttempts: h.config.Server.Security.AccountLockout.PermanentLockAttempts,
			PermanentLockWindow:   int(time.Duration(h.config.Server.Security.AccountLockout.PermanentLockWindow).Seconds()),
		},
		FirstDuration: int(time.Duration(b.FirstDuration).Seconds()), MaxDuration: int(time.Duration(b.MaxDuration).Seconds()),
	}
}

func (h *Handler) saveSecuritySettingsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderSecuritySettingsPageError(w, r, http.StatusBadRequest)
		return
	}
	parseInt := func(key string) (*int, error) {
		value, err := strconv.Atoi(formValue(r, key))
		if err != nil {
			return nil, err
		}
		return &value, nil
	}
	keys := []string{
		"limit.read.requests", "limit.read.window", "limit.write.requests", "limit.write.window", "limit.health.requests", "limit.health.window", "limit.global_burst",
		"limit.strict.requests", "limit.strict.window", "limit.auth_failures.requests", "limit.auth_failures.window", "limit.auth_failures.prefix_requests", "limit.auth_failures.global_requests",
		"limit.file_upload.requests", "limit.file_upload.window",
		"web.hsts.max_age_seconds",
		"security.account_lockout.soft_lock_attempts", "security.account_lockout.soft_lock_window", "security.account_lockout.soft_lock_duration",
		"security.account_lockout.hard_lock_attempts", "security.account_lockout.hard_lock_window", "security.account_lockout.hard_lock_duration",
		"security.account_lockout.permanent_lock_attempts", "security.account_lockout.permanent_lock_window",
		"security.ip_block.first_duration", "security.ip_block.max_duration",
	}
	values := make(map[string]*int, len(keys))
	for _, key := range keys {
		value, err := parseInt(key)
		if err != nil {
			h.renderSecuritySettingsPageError(w, r, http.StatusUnprocessableEntity, key)
			return
		}
		values[key] = value
	}
	if invalid := securitySettingsPageFields(r, values); len(invalid) > 0 {
		h.renderSecuritySettingsPageError(w, r, http.StatusUnprocessableEntity, invalid...)
		return
	}
	u := securitySettingsUpdate{
		Server: &adminPathUpdate{AdminPath: stringForm(r, "server.admin_path")},
		Limit: &securityLimitUpdate{
			Read:   &securityBucketUpdate{Requests: values["limit.read.requests"], Window: values["limit.read.window"]},
			Write:  &securityBucketUpdate{Requests: values["limit.write.requests"], Window: values["limit.write.window"]},
			Health: &securityBucketUpdate{Requests: values["limit.health.requests"], Window: values["limit.health.window"]},
			Strict: &securityBucketUpdate{Requests: values["limit.strict.requests"], Window: values["limit.strict.window"]},
			AuthFailures: &securityAuthFailuresUpdate{Requests: values["limit.auth_failures.requests"], Window: values["limit.auth_failures.window"],
				PrefixRequests: values["limit.auth_failures.prefix_requests"], GlobalRequests: values["limit.auth_failures.global_requests"]},
			FileUpload:  &securityBucketUpdate{Requests: values["limit.file_upload.requests"], Window: values["limit.file_upload.window"]},
			GlobalBurst: values["limit.global_burst"],
		},
		Web: &securityWebUpdate{CORS: stringForm(r, "web.cors"), CSP: &securityCSPUpdate{Enabled: boolForm(r, "web.csp.enabled")}, HSTS: &securityHSTSUpdate{Enabled: boolForm(r, "web.hsts.enabled"), MaxAgeSeconds: values["web.hsts.max_age_seconds"]}},
		Security: &securitySecurityUpdate{
			AccountLockout: &securityAccountLockoutUpdate{
				SoftLockAttempts: values["security.account_lockout.soft_lock_attempts"], SoftLockWindow: values["security.account_lockout.soft_lock_window"], SoftLockDuration: values["security.account_lockout.soft_lock_duration"],
				HardLockAttempts: values["security.account_lockout.hard_lock_attempts"], HardLockWindow: values["security.account_lockout.hard_lock_window"], HardLockDuration: values["security.account_lockout.hard_lock_duration"],
				PermanentLockAttempts: values["security.account_lockout.permanent_lock_attempts"], PermanentLockWindow: values["security.account_lockout.permanent_lock_window"],
			},
			IPBlock: &securityIPBlockUpdate{Enabled: boolForm(r, "security.ip_block.enabled"), Escalation: boolForm(r, "security.ip_block.escalation"), FirstDuration: values["security.ip_block.first_duration"], MaxDuration: values["security.ip_block.max_duration"]},
		},
	}
	previous := *h.config
	if err := h.applySecuritySettings(u); err != nil {
		*h.config = previous
		h.renderSecuritySettingsPageError(w, r, http.StatusUnprocessableEntity)
		return
	}
	if err := h.config.Save(); err != nil {
		*h.config = previous
		h.renderSecuritySettingsPageError(w, r, http.StatusInternalServerError)
		return
	}
	if h.audit != nil {
		h.audit("security.settings_updated", admin.Username, map[string]any{"settings": h.securitySettings()}, true)
	}
	http.Redirect(w, r, h.config.AdminBasePath()+"/security/settings?saved=1", http.StatusSeeOther)
}

func (h *Handler) renderSecuritySettingsPageError(w http.ResponseWriter, r *http.Request, status int, fieldKeys ...string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), status)
		return
	}
	data := h.securitySettingsPageData()
	for _, key := range fieldKeys {
		if data.Errors == nil {
			data.Errors = make(map[string]string)
		}
		data.Errors[key] = h.translate(w, r, "admin_security.validation_error")
	}
	page := h.page(w, r, h.translate(w, r, "admin_security.settings_title"), data)
	page.Error = h.translate(w, r, "admin_security.validation_error")
	if err := h.templates.Render(w, status, "adminsecuritysettingspage", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func securitySettingsPageFields(r *http.Request, values map[string]*int) []string {
	var invalid []string
	add := func(key string, ok bool) {
		if !ok {
			invalid = append(invalid, key)
		}
	}
	for key, value := range values {
		if value == nil {
			add(key, false)
			continue
		}
		switch {
		case strings.HasSuffix(key, ".requests"), strings.HasSuffix(key, "_requests"), key == "limit.global_burst":
			add(key, *value >= 1 && *value <= 1_000_000)
		case strings.HasPrefix(key, "limit.") && strings.HasSuffix(key, ".window"):
			add(key, *value >= 1 && *value <= 86_400)
		case key == "web.hsts.max_age_seconds":
			add(key, *value >= 0 && *value <= 63_072_000)
		case key == "security.account_lockout.soft_lock_attempts":
			add(key, *value >= 1)
		case key == "security.account_lockout.hard_lock_attempts":
			add(key, *value >= 2)
		case key == "security.account_lockout.permanent_lock_attempts":
			add(key, *value >= 3)
		case strings.HasPrefix(key, "security.account_lockout.") && !strings.HasSuffix(key, "_attempts"):
			add(key, *value >= 1 && int64(*value) <= maxDurationSeconds)
		case key == "security.ip_block.first_duration" || key == "security.ip_block.max_duration":
			add(key, *value >= 1 && *value <= int((365*24*time.Hour)/time.Second))
		}
	}
	if values["security.account_lockout.hard_lock_attempts"] != nil && values["security.account_lockout.soft_lock_attempts"] != nil {
		add("security.account_lockout.hard_lock_attempts", *values["security.account_lockout.hard_lock_attempts"] > *values["security.account_lockout.soft_lock_attempts"])
	}
	if values["security.account_lockout.permanent_lock_attempts"] != nil && values["security.account_lockout.hard_lock_attempts"] != nil {
		add("security.account_lockout.permanent_lock_attempts", *values["security.account_lockout.permanent_lock_attempts"] > *values["security.account_lockout.hard_lock_attempts"])
	}
	if values["security.ip_block.max_duration"] != nil && values["security.ip_block.first_duration"] != nil {
		add("security.ip_block.max_duration", *values["security.ip_block.max_duration"] >= *values["security.ip_block.first_duration"])
	}
	adminPath := strings.TrimSpace(formValue(r, "server.admin_path"))
	add("server.admin_path", config.IsAdminPath(adminPath) && !strings.ContainsAny(adminPath, "?#\\"))
	add("web.cors", config.ValidateCORS(strings.TrimSpace(formValue(r, "web.cors"))) == nil)
	return invalid
}
