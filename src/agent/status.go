package main

import (
	"fmt"
	"io"

	outputcolor "github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/health"
)

// RunStatus implements the --status flag (AI.md PART 33 Agent Flags:
// "Health check (exit 0=healthy, 1=unhealthy)"). It probes the
// configured server's unauthenticated /server/healthz route. This checks
// server reachability, not this agent's registration status.
func RunStatus(client *HTTPClient, out, errOut io.Writer) int {
	return RunStatusWithOutputPolicy(client, out, errOut, nil, nil, nil, i18n.ResolveOutputLanguage("", ""))
}

// RunStatusWithOutputPolicy applies the agent's configured and CLI terminal
// output preferences to its human-readable health result.
func RunStatusWithOutputPolicy(client *HTTPClient, out, errOut io.Writer, forceColor, configuredColor, configuredEmoji *bool, languages ...string) int {
	lang := i18n.ResolveOutputLanguage("", "")
	if len(languages) > 0 {
		lang = i18n.ResolveOutputLanguage(languages[0], "")
	}
	var resp health.Response
	httpResp, err := client.Get("/server/healthz", &resp)
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "%s: %s\n", i18n.Translate(lang, "common.error"), i18n.TranslateFormat(lang, "agent_status.health_check_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	if httpResp.StatusCode >= 500 && resp.Status == "" {
		_, _ = fmt.Fprintf(errOut, "%s: %s\n", i18n.Translate(lang, "common.error"), i18n.TranslateFormat(lang, "agent_status.health_http_failed", map[string]string{"status_code": fmt.Sprint(httpResp.StatusCode)}))
		return 1
	}
	if resp.Status != health.StatusHealthy {
		statusLabel := translatedAgentHealthStatus(lang, resp.Status)
		_, _ = fmt.Fprintf(errOut, "%s: %s\n", i18n.Translate(lang, "common.error"), i18n.TranslateFormat(lang, "agent_status.health_reported", map[string]string{"status": statusLabel}))
		return 1
	}

	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "agent_status.server"), client.BaseURL)
	useColor := outputcolor.ColorEnabledWithConfig(forceColor, configuredColor)
	useEmoji := outputcolor.EmojiEnabled(configuredEmoji)
	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "health.ui.status"), outputcolor.StatusLabelText(resp.Status, translatedAgentHealthStatus(lang, resp.Status), useColor, useEmoji))
	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "health.ui.version"), resp.Version)
	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "health.ui.mode"), resp.Mode)

	return 0
}

func translatedAgentHealthStatus(lang, status string) string {
	key := "health.ui.unknown_status"
	switch status {
	case health.StatusHealthy, health.StatusDegraded, health.StatusUnhealthy, health.StatusRestartRequired, health.StatusMaintenance, health.StatusShuttingDown:
		key = "health.ui." + status
	}
	return i18n.Translate(lang, key)
}
