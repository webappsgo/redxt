package config

import "testing"

func TestWebReportsDefaultsAndValidation(t *testing.T) {
	defaults := DefaultConfig()
	if defaults.Web.Reports.RateLimitPerMinute != 60 || defaults.Web.Reports.RateLimitPerIPBurst != 10 {
		t.Fatalf("report rate defaults = %+v", defaults.Web.Reports)
	}
	if !defaults.Web.CSP.ReportsEnabled || defaults.Web.CSP.ReportsSampleRate != 1 {
		t.Fatalf("CSP report defaults = %+v", defaults.Web.CSP)
	}
	if !defaults.Web.Headers.NELEnabled || defaults.Web.Headers.NELMaxAgeSeconds != 2592000 || !defaults.Web.Headers.NELIncludeSubdomains || defaults.Web.Headers.NELSampleRate != 1 {
		t.Fatalf("NEL defaults = %+v", defaults.Web.Headers)
	}

	cfg := DefaultConfig()
	cfg.Web.Reports.RateLimitPerMinute = 0
	cfg.Web.Reports.RateLimitPerIPBurst = -1
	cfg.Web.Headers.NELMaxAgeSeconds = -1
	cfg.Web.Headers.NELSampleRate = 1.1
	cfg.Web.CSP.ReportsSampleRate = -0.1
	cfg.validateWeb(defaults)
	if cfg.Web.Reports != defaults.Web.Reports || cfg.Web.Headers.NELMaxAgeSeconds != defaults.Web.Headers.NELMaxAgeSeconds || cfg.Web.Headers.NELSampleRate != defaults.Web.Headers.NELSampleRate || cfg.Web.CSP.ReportsSampleRate != defaults.Web.CSP.ReportsSampleRate {
		t.Fatalf("invalid report settings were not reset: reports=%+v headers=%+v csp=%+v", cfg.Web.Reports, cfg.Web.Headers, cfg.Web.CSP)
	}
}
