package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
)

type browserReportSettingsView struct {
	Web browserReportWebSettings `json:"web"`
}

type browserReportWebSettings struct {
	Reports browserReportsSettings       `json:"reports"`
	CSP     browserCSPReportsSettings    `json:"csp"`
	Headers browserReportHeadersSettings `json:"headers"`
}

type browserReportsSettings struct {
	RateLimitPerMinute  int `json:"rate_limit_per_minute"`
	RateLimitPerIPBurst int `json:"rate_limit_per_ip_burst"`
}

type browserCSPReportsSettings struct {
	ReportsEnabled    bool    `json:"reports_enabled"`
	ReportsSampleRate float64 `json:"reports_sample_rate"`
}

type browserReportHeadersSettings struct {
	ServerTimingInDebugOnly bool    `json:"server_timing_in_debug_only"`
	HonorGPC                bool    `json:"honor_gpc"`
	NELEnabled              bool    `json:"nel_enabled"`
	NELMaxAgeSeconds        int     `json:"nel_max_age_seconds"`
	NELIncludeSubdomains    bool    `json:"nel_include_subdomains"`
	NELSampleRate           float64 `json:"nel_sample_rate"`
}

type browserReportSettingsUpdate struct {
	Web *browserReportWebSettingsUpdate `json:"web"`
}

type browserReportWebSettingsUpdate struct {
	Reports *browserReportsUpdate       `json:"reports"`
	CSP     *browserCSPReportsUpdate    `json:"csp"`
	Headers *browserReportHeadersUpdate `json:"headers"`
}

type browserReportsUpdate struct {
	RateLimitPerMinute  *int `json:"rate_limit_per_minute"`
	RateLimitPerIPBurst *int `json:"rate_limit_per_ip_burst"`
}

type browserCSPReportsUpdate struct {
	ReportsEnabled    *bool    `json:"reports_enabled"`
	ReportsSampleRate *float64 `json:"reports_sample_rate"`
}

type browserReportHeadersUpdate struct {
	ServerTimingInDebugOnly *bool    `json:"server_timing_in_debug_only"`
	HonorGPC                *bool    `json:"honor_gpc"`
	NELEnabled              *bool    `json:"nel_enabled"`
	NELMaxAgeSeconds        *int     `json:"nel_max_age_seconds"`
	NELIncludeSubdomains    *bool    `json:"nel_include_subdomains"`
	NELSampleRate           *float64 `json:"nel_sample_rate"`
}

func (h *Handler) apiBrowserReportSettings(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = apierror.SendOK(w, map[string]any{"settings": h.browserReportSettings()})
	case http.MethodPatch:
		if !auth.operator && auth.scope != string(security.ScopeGlobal) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		var update browserReportSettingsUpdate
		if err := decodeStrictBrowserReportSettings(w, r, &update); err != nil {
			var tooLarge *http.MaxBytesError
			var wrongType *json.UnmarshalTypeError
			switch {
			case errors.As(err, &tooLarge):
				_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
			case errors.As(err, &wrongType):
				validation := apierror.New(apierror.CodeValidationFailed)
				validation.HTTPStatusCode = http.StatusUnprocessableEntity
				_ = apierror.SendError(w, validation)
			default:
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			}
			return
		}
		previous := *h.config
		if err := h.applyBrowserReportSettings(update); err != nil {
			*h.config = previous
			validation := apierror.New(apierror.CodeValidationFailed)
			validation.HTTPStatusCode = http.StatusUnprocessableEntity
			_ = apierror.SendError(w, validation)
			return
		}
		if err := h.config.Save(); err != nil {
			*h.config = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		h.auditAPI(r.Context(), "security.browser_report_settings_updated", actor, map[string]any{"settings": h.browserReportSettings()}, true)
		_ = apierror.SendOK(w, map[string]any{"settings": h.browserReportSettings()})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) browserReportSettings() browserReportSettingsView {
	return browserReportSettingsView{Web: browserReportWebSettings{
		Reports: browserReportsSettings{RateLimitPerMinute: h.config.Web.Reports.RateLimitPerMinute, RateLimitPerIPBurst: h.config.Web.Reports.RateLimitPerIPBurst},
		CSP:     browserCSPReportsSettings{ReportsEnabled: h.config.Web.CSP.ReportsEnabled, ReportsSampleRate: h.config.Web.CSP.ReportsSampleRate},
		Headers: browserReportHeadersSettings{ServerTimingInDebugOnly: h.config.Web.Headers.ServerTimingInDebugOnly, HonorGPC: h.config.Web.Headers.HonorGPC, NELEnabled: h.config.Web.Headers.NELEnabled, NELMaxAgeSeconds: h.config.Web.Headers.NELMaxAgeSeconds, NELIncludeSubdomains: h.config.Web.Headers.NELIncludeSubdomains, NELSampleRate: h.config.Web.Headers.NELSampleRate},
	}}
}

func decodeStrictBrowserReportSettings(w http.ResponseWriter, r *http.Request, update *browserReportSettingsUpdate) error {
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

func (h *Handler) applyBrowserReportSettings(update browserReportSettingsUpdate) error {
	if update.Web == nil {
		return nil
	}
	if reports := update.Web.Reports; reports != nil {
		if reports.RateLimitPerMinute != nil {
			if *reports.RateLimitPerMinute < 1 || *reports.RateLimitPerMinute > 60_000 {
				return errors.New("admin: browser report rate out of range")
			}
			h.config.Web.Reports.RateLimitPerMinute = *reports.RateLimitPerMinute
		}
		if reports.RateLimitPerIPBurst != nil {
			if *reports.RateLimitPerIPBurst < 1 || *reports.RateLimitPerIPBurst > 10_000 {
				return errors.New("admin: browser report burst out of range")
			}
			h.config.Web.Reports.RateLimitPerIPBurst = *reports.RateLimitPerIPBurst
		}
	}
	if csp := update.Web.CSP; csp != nil {
		if csp.ReportsEnabled != nil {
			h.config.Web.CSP.ReportsEnabled = *csp.ReportsEnabled
		}
		if csp.ReportsSampleRate != nil {
			if !validBrowserReportSampleRate(*csp.ReportsSampleRate) {
				return errors.New("admin: CSP report sample rate out of range")
			}
			h.config.Web.CSP.ReportsSampleRate = *csp.ReportsSampleRate
		}
	}
	if headers := update.Web.Headers; headers != nil {
		if headers.ServerTimingInDebugOnly != nil {
			h.config.Web.Headers.ServerTimingInDebugOnly = *headers.ServerTimingInDebugOnly
		}
		if headers.HonorGPC != nil {
			h.config.Web.Headers.HonorGPC = *headers.HonorGPC
		}
		if headers.NELEnabled != nil {
			h.config.Web.Headers.NELEnabled = *headers.NELEnabled
		}
		if headers.NELMaxAgeSeconds != nil {
			if *headers.NELMaxAgeSeconds < 0 {
				return errors.New("admin: NEL max age out of range")
			}
			h.config.Web.Headers.NELMaxAgeSeconds = *headers.NELMaxAgeSeconds
		}
		if headers.NELIncludeSubdomains != nil {
			h.config.Web.Headers.NELIncludeSubdomains = *headers.NELIncludeSubdomains
		}
		if headers.NELSampleRate != nil {
			if !validBrowserReportSampleRate(*headers.NELSampleRate) {
				return errors.New("admin: NEL sample rate out of range")
			}
			h.config.Web.Headers.NELSampleRate = *headers.NELSampleRate
		}
	}
	return nil
}
