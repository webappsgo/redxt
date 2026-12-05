package main

import (
	"fmt"
	"io"

	outputcolor "github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/health"
)

// RunStatus implements the --status flag (AI.md PART 33 Agent Flags:
// "Health check (exit 0=healthy, 1=unhealthy)"). It probes the
// configured server's unauthenticated /server/healthz route. This checks
// server reachability, not this agent's registration status.
func RunStatus(client *HTTPClient, out, errOut io.Writer) int {
	return RunStatusWithOutputPolicy(client, out, errOut, nil, nil, nil)
}

// RunStatusWithOutputPolicy applies the agent's configured and CLI terminal
// output preferences to its human-readable health result.
func RunStatusWithOutputPolicy(client *HTTPClient, out, errOut io.Writer, forceColor, configuredColor, configuredEmoji *bool) int {
	var resp health.Response
	httpResp, err := client.Get("/server/healthz", &resp)
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "status check failed: %s\n", err)
		return 1
	}
	if httpResp.StatusCode >= 500 && resp.Status == "" {
		_, _ = fmt.Fprintf(errOut, "status check failed: server returned HTTP %d\n", httpResp.StatusCode)
		return 1
	}

	_, _ = fmt.Fprintf(out, "Server:   %s\n", client.BaseURL)
	useColor := outputcolor.ColorEnabledWithConfig(forceColor, configuredColor)
	useEmoji := outputcolor.EmojiEnabled(configuredEmoji)
	_, _ = fmt.Fprintf(out, "Status:   %s\n", outputcolor.StatusLabel(resp.Status, useColor, useEmoji))
	_, _ = fmt.Fprintf(out, "Version:  %s\n", resp.Version)
	_, _ = fmt.Fprintf(out, "Mode:     %s\n", resp.Mode)

	switch resp.Status {
	case health.StatusHealthy, health.StatusRestartRequired:
		return 0
	default:
		return 1
	}
}
