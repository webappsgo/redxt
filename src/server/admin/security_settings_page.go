package admin

import (
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

type securitySettingsPageData struct {
	Errors                                              map[string]string
	AdminPath                                           string
	ReadRequests, WriteRequests, HealthRequests         int
	TokenOpsRequests, AuthFailuresPerIP, UploadRequests int
	PerClientMax                                        int
	CORS, CSPMode                                       string
	HSTSMaxAge                                          string
	Lockout                                             config.AccountLockout
	IPBlock                                             config.SecurityIPBlock
	FirstDuration, MaxDuration                          int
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
	limit := h.config.Limit
	block := h.config.Server.Security.IPBlock
	return securitySettingsPageData{
		AdminPath:    h.config.Server.AdminPath,
		ReadRequests: limit.Rate.Read.Requests, WriteRequests: limit.Rate.Write.Requests,
		HealthRequests: limit.Rate.Health.Requests, TokenOpsRequests: limit.Rate.TokenOps.Requests,
		AuthFailuresPerIP: limit.Rate.AuthFailures.PerIP, UploadRequests: limit.Rate.Upload.Requests,
		PerClientMax: limit.Rate.PerClientMax,
		CORS:         h.config.Web.CORS, CSPMode: h.config.Web.CSP.Mode,
		HSTSMaxAge: formatHSTSMaxAge(h.config.Web.HSTS.MaxAge),
		Lockout:    h.config.Server.Security.AccountLockout, IPBlock: block,
		FirstDuration: int(time.Duration(block.FirstDuration).Seconds()),
		MaxDuration:   int(time.Duration(block.MaxDuration).Seconds()),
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
		"limit.rate.read.requests", "limit.rate.write.requests", "limit.rate.health.requests", "limit.rate.token_ops.requests",
		"limit.rate.auth_failures.per_ip", "limit.rate.upload.requests", "limit.rate.per_client_max",
		"security.account_lockout.soft.attempts",
		"security.account_lockout.hard.attempts", "security.account_lockout.permanent.attempts",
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
	if invalid := securitySettingsPageFields(values); len(invalid) > 0 {
		h.renderSecuritySettingsPageError(w, r, http.StatusUnprocessableEntity, invalid...)
		return
	}
	u := securitySettingsUpdate{
		Server: &adminPathUpdate{AdminPath: stringForm(r, "server.admin_path")},
		Limit: &securityLimitUpdate{
			Rate: &securityRateUpdate{
				Read: &securityRateRequestsUpdate{Requests: values["limit.rate.read.requests"]}, Write: &securityRateRequestsUpdate{Requests: values["limit.rate.write.requests"]},
				Health: &securityRateRequestsUpdate{Requests: values["limit.rate.health.requests"]}, TokenOps: &securityRateRequestsUpdate{Requests: values["limit.rate.token_ops.requests"]},
				AuthFailures: &securityAuthFailuresRateUpdate{PerIP: values["limit.rate.auth_failures.per_ip"]}, Upload: &securityRateRequestsUpdate{Requests: values["limit.rate.upload.requests"]},
				PerClientMax: values["limit.rate.per_client_max"],
			},
		},
		Web: &securityWebUpdate{
			CORS: stringForm(r, "web.cors"), CSP: &securityCSPUpdate{Mode: stringForm(r, "web.csp.mode")},
			HSTS: &securityHSTSUpdate{MaxAge: stringForm(r, "web.hsts.max_age")},
		},
		Security: &securitySecurityUpdate{
			AccountLockout: &securityAccountLockoutUpdate{
				Soft:      &securityLockoutTierUpdate{Attempts: values["security.account_lockout.soft.attempts"], Duration: stringForm(r, "security.account_lockout.soft.duration")},
				Hard:      &securityLockoutTierUpdate{Attempts: values["security.account_lockout.hard.attempts"], Duration: stringForm(r, "security.account_lockout.hard.duration")},
				Permanent: &securityPermanentLockoutUpdate{Attempts: values["security.account_lockout.permanent.attempts"]},
			},
			IPBlock: &securityIPBlockUpdate{Enabled: boolForm(r, "security.ip_block.enabled"), FirstDuration: values["security.ip_block.first_duration"], MaxDuration: values["security.ip_block.max_duration"]},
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

func securitySettingsPageFields(values map[string]*int) []string {
	var invalid []string
	for key, value := range values {
		if value == nil || *value < 1 || *value > 1_000_000 {
			invalid = append(invalid, key)
		}
	}
	if value := values["security.ip_block.first_duration"]; value != nil && (*value < 1 || *value > int((365*24*time.Hour)/time.Second)) {
		invalid = append(invalid, "security.ip_block.first_duration")
	}
	if value := values["security.ip_block.max_duration"]; value != nil && (*value < 1 || *value > int((365*24*time.Hour)/time.Second)) {
		invalid = append(invalid, "security.ip_block.max_duration")
	}
	if values["security.account_lockout.soft.attempts"] != nil && values["security.account_lockout.hard.attempts"] != nil && *values["security.account_lockout.hard.attempts"] <= *values["security.account_lockout.soft.attempts"] {
		invalid = append(invalid, "security.account_lockout.hard.attempts")
	}
	if values["security.account_lockout.permanent.attempts"] != nil && values["security.account_lockout.hard.attempts"] != nil && *values["security.account_lockout.permanent.attempts"] <= *values["security.account_lockout.hard.attempts"] {
		invalid = append(invalid, "security.account_lockout.permanent.attempts")
	}
	if values["security.ip_block.max_duration"] != nil && values["security.ip_block.first_duration"] != nil && *values["security.ip_block.max_duration"] < *values["security.ip_block.first_duration"] {
		invalid = append(invalid, "security.ip_block.max_duration")
	}
	return invalid
}

func formatHSTSMaxAge(seconds int) string {
	if seconds == 0 {
		return "0"
	}
	for _, unit := range []struct {
		seconds int
		suffix  string
	}{{365 * 24 * 60 * 60, "y"}, {7 * 24 * 60 * 60, "w"}, {24 * 60 * 60, "d"}, {60 * 60, "h"}, {60, "m"}} {
		if seconds%unit.seconds == 0 {
			return strconv.Itoa(seconds/unit.seconds) + unit.suffix
		}
	}
	return strconv.Itoa(seconds) + "s"
}
