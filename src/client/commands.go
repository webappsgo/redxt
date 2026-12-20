package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	outputcolor "github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/health"
)

// Exit codes from the AI.md PART 8 "CLI Exit Codes" table. Commands use
// these named constants instead of bare numbers so the mapping to the
// documented table stays obvious at every call site.
const (
	// ExitAuthError is returned when a request fails because the
	// caller's credentials are invalid, expired, or revoked.
	ExitAuthError = 4
)

// RunHealth calls GET {server}/server/healthz (an unauthenticated route,
// per AI.md PART 13) and prints a short human-readable summary. It
// returns 0 when the server reports healthy, 1 otherwise, matching the
// --status exit-code convention used across every redxt binary.
func RunHealth(client *HTTPClient, out, errOut io.Writer) int {
	return RunHealthWithFormat(client, out, errOut, "table")
}

// RunHealthWithFormat prints the health response in the requested client
// output format while keeping diagnostics on stderr.
func RunHealthWithFormat(client *HTTPClient, out, errOut io.Writer, format string) int {
	return RunHealthWithOutputPolicy(client, out, errOut, format, nil, nil, nil)
}

// RunHealthWithOutputPolicy applies the terminal output preferences to the
// human-readable health result. JSON remains machine-readable.
func RunHealthWithOutputPolicy(client *HTTPClient, out, errOut io.Writer, format string, forceColor, configuredColor, configuredEmoji *bool) int {
	lang := client.outputLanguage()
	var resp health.Response
	httpResp, err := client.Get("/server/healthz", &resp)
	if err != nil {
		if errors.Is(err, ErrTokenRevoked) {
			// AI.md PART 33 "CLI Token Revocation Handling",
			// non-interactive scenario: print the documented
			// message and exit with the authentication-error
			// code so shell pipelines see the failure. The
			// cached token was already cleared by HTTPClient.
			writeClientHealthError(errOut, lang, "token_revoked", map[string]string{"program": BinaryName()})
			return ExitAuthError
		}
		if errors.Is(err, ErrTokenExpired) {
			// Same handling as TOKEN_REVOKED per AI.md's "Same
			// behavior on 401 TOKEN_EXPIRED" instruction.
			writeClientHealthError(errOut, lang, "token_expired", map[string]string{"program": BinaryName()})
			return ExitAuthError
		}
		writeClientHealthError(errOut, lang, "check_failed", map[string]string{"error": err.Error()})
		return 1
	}
	if httpResp.StatusCode >= 500 && resp.Status == "" {
		writeClientHealthError(errOut, lang, "http_failed", map[string]string{"status_code": fmt.Sprint(httpResp.StatusCode)})
		return 1
	}

	if format == "json" {
		if err := json.NewEncoder(out).Encode(resp); err != nil {
			writeClientHealthError(errOut, lang, "output_failed", map[string]string{"error": err.Error()})
			return 1
		}
	} else {
		_, _ = fmt.Fprintf(out, "%s:  %s\n", i18n.Translate(lang, "health.ui.project"), resp.Project.Name)
		useColor := outputcolor.ColorEnabledWithConfig(forceColor, configuredColor)
		useEmoji := outputcolor.EmojiEnabled(configuredEmoji)
		statusText := i18n.Translate(lang, clientHealthStatusKey(resp.Status))
		_, _ = fmt.Fprintf(out, "%s:   %s\n", i18n.Translate(lang, "health.ui.status"), outputcolor.StatusLabelText(resp.Status, statusText, useColor, useEmoji))
		_, _ = fmt.Fprintf(out, "%s:  %s\n", i18n.Translate(lang, "health.ui.version"), resp.Version)
		_, _ = fmt.Fprintf(out, "%s:     %s\n", i18n.Translate(lang, "health.ui.mode"), resp.Mode)
		_, _ = fmt.Fprintf(out, "%s:   %s\n", i18n.Translate(lang, "health.ui.uptime"), resp.Uptime)
	}

	if resp.Status == health.StatusHealthy {
		return 0
	}
	writeClientHealthError(errOut, lang, "reported", map[string]string{"status": i18n.Translate(lang, clientHealthStatusKey(resp.Status))})
	return 1
}

func clientHealthStatusKey(status string) string {
	switch status {
	case health.StatusHealthy:
		return "health.ui.healthy"
	case health.StatusDegraded:
		return "health.ui.degraded"
	case health.StatusRestartRequired:
		return "health.ui.restart_required"
	case health.StatusUnhealthy:
		return "health.ui.unhealthy"
	case health.StatusMaintenance:
		return "health.ui.maintenance_in_progress"
	case health.StatusShuttingDown:
		return "health.ui.shutting_down"
	default:
		return "health.ui.unknown_status"
	}
}

func writeClientHealthError(out io.Writer, lang, key string, values map[string]string) {
	message := i18n.TranslateFormat(lang, "health.cli."+key, values)
	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "common.error"), message)
}
