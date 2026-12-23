package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	outputcolor "github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/retry"
)

// statusPath is the canonical health route. AI.md PART 13 keeps
// /server/healthz canonical even when the root alias is enabled, so the
// client never has to guess which aliases a given server mounts.
const statusPath = "/server/healthz"

// statusTimeout bounds the whole probe. The documented Docker
// healthcheck allows five seconds, so the client must give up first.
const statusTimeout = 4 * time.Second

// StatusOptions describes the server the --status client should probe.
type StatusOptions struct {
	// Program is the invoked server binary name used in diagnostics.
	Program string
	// Language is the resolved CLI output language.
	Language string
	// Address is the listen address from the resolved configuration. A
	// wildcard bind is probed over the loopback interface instead.
	Address string
	// Port is the HTTP port the server listens on.
	Port int
	// BaseURL is the URL path prefix the server was configured with.
	BaseURL string
	// ForceColor is the explicit --color override, if supplied.
	ForceColor *bool
	// ConfiguredColor and ConfiguredEmoji are the operator's output preferences.
	ConfiguredColor *bool
	ConfiguredEmoji *bool
}

// statusURL builds the absolute URL of the health route.
func statusURL(o StatusOptions) string {
	host := o.Address
	switch host {
	case "", "0.0.0.0", "::", "[::]", "*":
		host = "127.0.0.1"
	}

	prefix := o.BaseURL
	if prefix == "/" {
		prefix = ""
	}
	for len(prefix) > 0 && prefix[len(prefix)-1] == '/' {
		prefix = prefix[:len(prefix)-1]
	}
	if len(prefix) > 0 && prefix[0] != '/' {
		prefix = "/" + prefix
	}

	return "http://" + net.JoinHostPort(host, strconv.Itoa(o.Port)) + prefix + statusPath
}

// Status probes the running server and prints its health. It returns
// the process exit code defined in AI.md PART 8: 0 only when the server
// reports healthy, and 1 for every other outcome.
func Status(ctx context.Context, o StatusOptions, out, errOut io.Writer) int {
	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	lang := i18n.ResolveOutputLanguage(o.Language, "")

	url := statusURL(o)
	program := o.Program
	if program == "" {
		program = BinaryName()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, i18n.TranslateFormat(lang, "cli.status_request_failed", map[string]string{
			"program": program,
			"error":   err.Error(),
		}))
		return 1
	}
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", lang)

	client := &http.Client{Timeout: statusTimeout}
	resp, err := retry.DoHTTP(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		return req.Clone(ctx), nil
	})
	if err != nil {
		// The error text carries the dial target only, which the caller
		// already knows; no configuration detail is disclosed.
		_, _ = fmt.Fprintln(errOut, i18n.TranslateFormat(lang, "cli.status_not_responding", map[string]string{
			"program": program,
			"url":     url,
		}))
		return 1
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	// The payload is bounded because a health response is small and the
	// endpoint is reachable before authentication.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		_, _ = fmt.Fprintln(errOut, i18n.TranslateFormat(lang, "cli.status_response_read_failed", map[string]string{
			"program": program,
			"error":   err.Error(),
		}))
		return 1
	}

	var parsed health.Response
	if err := json.Unmarshal(body, &parsed); err != nil {
		_, _ = fmt.Fprintln(errOut, i18n.TranslateFormat(lang, "cli.status_unreadable_response", map[string]string{
			"program": program,
		}))
		return 1
	}

	text := parsed.Text()
	label := outputcolor.StatusLabel(parsed.Status,
		outputcolor.ColorEnabledWithConfig(o.ForceColor, o.ConfiguredColor),
		outputcolor.EmojiEnabled(o.ConfiguredEmoji))
	text = strings.Replace(text, "status: "+parsed.Status, "status: "+label, 1)
	code := StatusExitCode(parsed.Status)
	if code == 0 {
		_, _ = fmt.Fprint(out, text)
	} else {
		_, _ = fmt.Fprintln(errOut, i18n.TranslateFormat(lang, "cli.status_unhealthy", map[string]string{
			"program": program,
			"status":  label,
			"reason":  statusReason(parsed),
		}))
	}
	return code
}

func statusReason(response health.Response) string {
	var reasons []string
	if response.Maintenance != nil && response.Maintenance.Message != "" {
		reasons = append(reasons, response.Maintenance.Message)
	}
	reasons = append(reasons, response.DegradedReasons...)
	checks := []struct {
		name  string
		value string
	}{
		{name: "database", value: response.Checks.Database},
		{name: "cache", value: response.Checks.Cache},
		{name: "disk", value: response.Checks.Disk},
		{name: "scheduler", value: response.Checks.Scheduler},
		{name: "cluster", value: response.Checks.Cluster},
		{name: "tor", value: response.Checks.Tor},
		{name: "i2p", value: response.Checks.I2P},
		{name: "dns_listener", value: response.Checks.DNSListener},
		{name: "zones", value: response.Checks.Zones},
		{name: "forwarders", value: response.Checks.Forwarders},
		{name: "blocklists", value: response.Checks.Blocklists},
	}
	for _, check := range checks {
		if check.value == health.CheckError || check.value == health.CheckDegraded {
			reasons = append(reasons, check.name+" check "+check.value)
		}
	}
	for _, check := range response.Checks.Registered {
		if check.Value == health.CheckError || check.Value == health.CheckDegraded {
			reasons = append(reasons, check.Key+" check "+check.Value)
		}
	}
	if response.PendingRestart {
		reasons = append(reasons, response.RestartReason...)
	}
	if len(reasons) == 0 {
		return "server health is " + response.Status
	}
	return strings.Join(reasons, "; ")
}

// StatusExitCode maps a health status to the --status exit code.
func StatusExitCode(status string) int {
	switch status {
	case health.StatusHealthy:
		return 0
	default:
		return 1
	}
}
