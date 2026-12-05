package server

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/health"
)

// HealthSnapshot is the live half of the health document: the parts only
// a running subsystem can report. The static half — project identity,
// version, build stamp, uptime, mode, and timestamp — is filled in by
// this package so no caller can forget a field.
type HealthSnapshot struct {
	// Timestamp and Uptime are sampled with the health checks so every
	// route returns the same document during a refresh window.
	Timestamp time.Time
	Uptime    string
	// State carries the lifecycle flags that override the computed
	// status, such as an in-progress shutdown.
	State health.State
	// Checks reports per-component health.
	Checks health.ChecksInfo
	// Features reports which optional subsystems are active.
	Features health.FeaturesInfo
	// Cluster reports clustering status.
	Cluster health.ClusterInfo
	// Stats reports public-safe aggregate counters.
	Stats health.StatsInfo
	// Maintenance carries safe recovery state when the process is degraded.
	Maintenance *health.MaintenanceInfo
	// Reasons explains a pending restart, one entry per reason.
	Reasons []string
}

// HealthProbe collects a live snapshot. The startup sequence supplies
// it, because it is the only place that holds the database handles, the
// scheduler, and the DNS listeners.
type HealthProbe func(ctx context.Context) HealthSnapshot

// BuildHealthResponse assembles the complete health document from a
// probe result and the process-wide static facts.
func BuildHealthResponse(o Options, snap HealthSnapshot) health.Response {
	r := health.Response{
		Project: health.ProjectInfo{
			Name:    o.Config.Server.ApplicationName,
			Tagline: o.Config.Server.ApplicationTagline,
		},
		Version:   version.Version(),
		GoVersion: version.GoVersion(),
		Build: health.BuildInfo{
			Commit: version.Commit(),
			Date:   version.BuildDate(),
		},
		Uptime:      snap.Uptime,
		Mode:        o.Mode,
		Timestamp:   snap.Timestamp,
		Cluster:     snap.Cluster,
		Features:    snap.Features,
		Checks:      snap.Checks,
		Stats:       snap.Stats,
		Maintenance: snap.Maintenance,
	}
	if r.Uptime == "" {
		r.Uptime = format.Uptime(o.Started)
	}
	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now().UTC()
	}
	r.Checks.Registered = health.RegisteredChecks()
	r.Stats.Registered = health.RegisteredStats()
	r.Features.GeoIP = "active"
	r.Apply(snap.State, snap.Reasons)
	return r
}

// NegotiateHealthFrontend resolves the format for the frontend health
// routes. AI.md PART 13 documents /server/healthz as "HTML for browsers,
// JSON for API clients, text for CLI", so an explicit JSON request is
// honored before the frontend chain — which has no JSON step — runs.
func NegotiateHealthFrontend(r *http.Request) httputil.Format {
	if httputil.AcceptsJSON(r) {
		return httputil.FormatJSON
	}
	return httputil.NegotiateFrontend(r)
}

// NewHealthHandler answers a health route in the format the negotiator
// selects. The same handler value is mounted on every health path, which
// is what lets the unversioned aliases in AI.md PART 14 be real routes
// rather than redirects.
func NewHealthHandler(o Options, negotiate Negotiator) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snap := HealthSnapshot{}
		if o.HealthProbe != nil {
			snap = o.HealthProbe(r.Context())
		}
		doc := BuildHealthResponse(o, snap)
		text := ""
		if isAPIPath(r.URL.Path, o.Config.APIBasePath()) {
			text = doc.Text()
		}

		WriteNegotiated(w, r, o, negotiate, Payload{
			JSON:   doc,
			Text:   text,
			HTML:   healthHTML(doc, i18n.LangFromRequestCookie(r, o.Config.Server.I18n.CookieName)),
			Title:  doc.Project.Name + " - Health Status",
			Status: health.HTTPStatus(doc.Status),
		})
	})
}

// healthHTML renders every public health field in the stable PART 13
// section order. Dynamic values are escaped because the document is public.
func healthHTML(doc health.Response, lang string) string {
	var b strings.Builder

	b.WriteString(`<header class="health-header">` + "\n")
	b.WriteString("  <h1>" + escapeHTML(doc.Project.Name) + "</h1>\n")
	if doc.Project.Tagline != "" {
		b.WriteString(`  <p class="tagline">` + escapeHTML(doc.Project.Tagline) + "</p>\n")
	}
	if doc.Project.Description != "" {
		b.WriteString("  <p>" + escapeHTML(doc.Project.Description) + "</p>\n")
	}
	b.WriteString("</header>\n")

	statusClass, statusIcon, statusLabel := healthStatusPresentation(doc.Status)
	b.WriteString(`<div class="status-banner ` + statusClass + `" role="status">` + "\n")
	b.WriteString(`  <span class="status-icon" aria-hidden="true">` + statusIcon + `</span>` + "\n")
	b.WriteString(`  <span class="status-text">` + statusLabel + `</span>` + "\n</div>\n")
	healthHTMLStatusDetails(&b, doc)
	b.WriteString(`<section class="section-card" aria-labelledby="health-version">` + "\n")
	b.WriteString("  <h2 id=\"health-version\">Version &amp; Build</h2>\n  <dl class=\"info-list\">\n")
	healthHTMLCode(&b, "Version", doc.Version)
	healthHTMLCode(&b, "Go version", doc.GoVersion)
	healthHTMLCode(&b, "Build commit", doc.Build.Commit)
	healthHTMLBuildDate(&b, doc.Build.Date)
	b.WriteString("  </dl>\n</section>\n")

	b.WriteString(`<section class="section-card" aria-labelledby="health-runtime">` + "\n")
	b.WriteString("  <h2 id=\"health-runtime\">Runtime</h2>\n  <dl class=\"info-list\">\n")
	healthHTMLValue(&b, "Uptime", doc.Uptime)
	mode := doc.Mode
	if mode != "production" && mode != "development" && mode != "debug" {
		mode = "unknown"
	}
	b.WriteString("    <dt>Mode</dt><dd><span class=\"badge badge-" + mode + "\">" + escapeHTML(mode) + "</span></dd>\n")
	healthHTMLTime(&b, "Timestamp", doc.Timestamp)
	b.WriteString("  </dl>\n</section>\n")

	if doc.Cluster.Enabled {
		b.WriteString(`<section class="section-card" aria-labelledby="health-cluster">` + "\n")
		b.WriteString("  <h2 id=\"health-cluster\">Cluster</h2>\n  <dl class=\"info-list\">\n")
		clusterClass, clusterIcon := healthValuePresentation(doc.Cluster.Status)
		b.WriteString("    <dt>Status</dt><dd><span class=\"status " + clusterClass + "\">" + clusterIcon + " " + escapeHTML(doc.Cluster.Status) + "</span></dd>\n")
		healthHTMLValue(&b, "Node count", format.Count(int64(doc.Cluster.NodeCount))+" nodes")
		healthHTMLValue(&b, "Role", doc.Cluster.Role)
		if doc.Cluster.Primary != "" {
			b.WriteString("    <dt>Primary</dt><dd>" + healthHTMLCopyBlock(doc.Cluster.Primary, "Copy primary URL") + "</dd>\n")
		}
		b.WriteString("  </dl>\n")
		if len(doc.Cluster.Nodes) > 0 {
			b.WriteString("  <h3>Nodes</h3>\n  <ul class=\"node-list\">\n")
			for _, node := range doc.Cluster.Nodes {
				b.WriteString("    <li>" + healthHTMLCopyBlock(node, "Copy cluster node URL"))
				if node == doc.Cluster.Primary {
					b.WriteString(" <span class=\"badge badge-primary\">Primary</span>")
				}
				b.WriteString("</li>\n")
			}
			b.WriteString("  </ul>\n")
		}
		b.WriteString("</section>\n")
	}
	b.WriteString(`<section class="section-card" aria-labelledby="health-features">` + "\n")
	b.WriteString("  <h2 id=\"health-features\">Features</h2>\n  <ul class=\"feature-list\">\n")
	healthHTMLFeature(&b, "GeoIP", doc.Features.GeoIP == "active", "always active")
	cacheFallback := "Inactive"
	if doc.Features.Cache.Fallback {
		cacheFallback = "Active"
	}
	healthHTMLValueListItem(&b, "Cache fallback", cacheFallback)
	healthHTMLFeature(&b, "Tor", doc.Features.Tor.Enabled, doc.Features.Tor.Status)
	healthHTMLValueListItem(&b, "Tor running", strconv.FormatBool(doc.Features.Tor.Running))
	healthHTMLValueListItem(&b, "Tor state", doc.Features.Tor.State)
	if doc.Features.Tor.Hostname != "" {
		b.WriteString("    <li>" + healthHTMLCopyBlock(doc.Features.Tor.Hostname, "Copy Tor address") + "</li>\n")
	}
	if doc.Features.I2P.Enabled {
		healthHTMLFeature(&b, "I2P", true, doc.Features.I2P.Status)
		healthHTMLValueListItem(&b, "I2P running", strconv.FormatBool(doc.Features.I2P.Running))
		healthHTMLValueListItem(&b, "I2P state", doc.Features.I2P.State)
		healthHTMLValueListItem(&b, "I2P provider", doc.Features.I2P.Provider)
		if doc.Features.I2P.Hostname != "" {
			b.WriteString("    <li>" + healthHTMLCopyBlock(doc.Features.I2P.Hostname, "Copy I2P address") + "</li>\n")
		}
	}
	for _, feature := range []struct {
		name    string
		enabled bool
	}{
		{"Multi-user", doc.Features.MultiUser},
		{"Organizations", doc.Features.Organizations},
		{"Custom domains", doc.Features.CustomDomains},
		{"Authoritative DNS", doc.Features.Authoritative},
		{"DNS recursion", doc.Features.Recursion},
		{"DNS forwarding", doc.Features.Forwarding},
		{"DNSSEC", doc.Features.DNSSEC},
		{"DNS over TLS", doc.Features.DoT},
		{"DNS over HTTPS", doc.Features.DoH},
		{"DNS over QUIC", doc.Features.DoQ},
		{"DNSCrypt", doc.Features.DNSCrypt},
		{"Filtering", doc.Features.Filtering},
		{"Dynamic DNS", doc.Features.DDNS},
		{"Redirects", doc.Features.Redirects},
		{"Data zones", doc.Features.DataZones},
		{"RDAP", doc.Features.RDAP},
	} {
		healthHTMLFeature(&b, feature.name, feature.enabled, "")
	}
	b.WriteString("  </ul>\n</section>\n")

	b.WriteString(`<section class="section-card" aria-labelledby="health-checks">` + "\n")
	b.WriteString("  <h2 id=\"health-checks\">Component Status</h2>\n")
	b.WriteString("  <div class=\"table-wrapper\"><table class=\"data-table\">\n")
	b.WriteString("    <thead><tr><th scope=\"col\">Component</th><th scope=\"col\">Status</th></tr></thead>\n    <tbody>\n")
	for _, check := range health.OrderedCheckValues(doc.Checks) {
		labelKey := "health.check." + check.Key
		label := i18n.Translate(lang, labelKey)
		if label == labelKey {
			label = i18n.TranslateFormat(lang, "health.check.unknown", map[string]string{"key": check.Key})
		}
		className, icon, value := healthCheckPresentation(check.Value)
		b.WriteString("      <tr><td>" + escapeHTML(label) + "</td><td><span class=\"status " + className + "\">" + icon + " " + value + "</span></td></tr>\n")
	}
	b.WriteString("    </tbody>\n  </table></div>\n</section>\n")

	b.WriteString(`<section class="section-card" aria-labelledby="health-stats">` + "\n")
	b.WriteString("  <h2 id=\"health-stats\">Server Statistics</h2>\n  <dl class=\"info-list stats-grid\">\n")
	for _, stat := range []health.RegisteredStat{
		{Key: "requests_total", Value: doc.Stats.RequestsTotal},
		{Key: "requests_24h", Value: doc.Stats.Requests24h},
		{Key: "active_connections", Value: int64(doc.Stats.ActiveConns)},
		{Key: "queries_total", Value: doc.Stats.QueriesTotal},
		{Key: "queries_24h", Value: doc.Stats.Queries24h},
		{Key: "blocked_24h", Value: doc.Stats.Blocked24h},
		{Key: "zones_total", Value: doc.Stats.ZonesTotal},
		{Key: "records_total", Value: doc.Stats.RecordsTotal},
	} {
		healthHTMLCount(&b, lang, stat.Key, stat.Value)
	}
	healthHTMLValue(&b, healthStatLabel(lang, "cache_hit_ratio"), strconv.FormatFloat(doc.Stats.CacheHitRatio, 'f', 4, 64))
	for _, stat := range doc.Stats.Registered {
		healthHTMLCount(&b, lang, stat.Key, stat.Value)
	}
	b.WriteString("  </dl>\n</section>\n")
	b.WriteString(`<footer class="health-footer"><p>Last checked: `)
	b.WriteString(healthHTMLTimeElement(doc.Timestamp))
	b.WriteString("</p></footer>\n")
	return b.String()
}

func healthHTMLStatusDetails(b *strings.Builder, doc health.Response) {
	if doc.PendingRestart {
		b.WriteString(`<section class="section-card" aria-labelledby="health-restart">` + "\n")
		b.WriteString("  <h2 id=\"health-restart\">Restart required</h2>\n")
		b.WriteString("  <p>Some settings will take effect after the server restarts.</p>\n")
		if len(doc.RestartReason) > 0 {
			b.WriteString("  <ul>\n")
			for _, reason := range doc.RestartReason {
				b.WriteString("    <li>" + escapeHTML(reason) + "</li>\n")
			}
			b.WriteString("  </ul>\n")
		}
		b.WriteString("</section>\n")
	}
	if doc.Maintenance == nil {
		return
	}
	b.WriteString(`<section class="section-card" aria-labelledby="health-maintenance">` + "\n")
	b.WriteString("  <h2 id=\"health-maintenance\">Maintenance</h2>\n  <dl class=\"info-list\">\n")
	healthHTMLValue(b, "Reason", doc.Maintenance.Reason)
	healthHTMLValue(b, "Message", doc.Maintenance.Message)
	healthHTMLTime(b, "Since", doc.Maintenance.Since)
	healthHTMLValue(b, "Self-healing enabled", strconv.FormatBool(doc.Maintenance.SelfHealing.Enabled))
	healthHTMLValue(b, "Self-healing exhausted", strconv.FormatBool(doc.Maintenance.SelfHealing.Exhausted))
	healthHTMLValue(b, "Self-healing attempts", strconv.Itoa(doc.Maintenance.SelfHealing.Attempts))
	healthHTMLOptionalTime(b, "Last self-healing attempt", doc.Maintenance.SelfHealing.LastAttempt)
	healthHTMLOptionalTime(b, "Next self-healing attempt", doc.Maintenance.SelfHealing.NextAttempt)
	b.WriteString("  </dl>\n</section>\n")
}

func healthStatusPresentation(status string) (string, string, string) {
	switch status {
	case health.StatusHealthy:
		return "status-ok", "✅", "All Systems Operational"
	case health.StatusDegraded:
		return "status-warning", "⚠️", "Degraded Performance"
	case health.StatusRestartRequired:
		return "status-warning", "🔄", "Restart Required"
	case health.StatusUnhealthy:
		return "status-error", "❌", "Systems Unhealthy"
	case health.StatusMaintenance:
		return "status-error", "🚧", "Maintenance in Progress"
	case health.StatusShuttingDown:
		return "status-error", "🛑", "Shutting Down"
	default:
		return "status-error", "❌", "Unknown Status"
	}
}

func healthValuePresentation(value string) (string, string) {
	switch value {
	case health.CheckOK, health.ClusterConnected, "healthy", "running":
		return "status-ok", "✅"
	case health.CheckDegraded, health.ClusterDisconnected, "starting":
		return "status-warning", "⚠️"
	default:
		return "status-error", "❌"
	}
}

func healthCheckPresentation(value string) (string, string, string) {
	className, icon := healthValuePresentation(value)
	switch value {
	case health.CheckOK:
		return className, icon, "OK"
	case health.CheckDegraded:
		return className, icon, "Degraded"
	case health.CheckError:
		return className, icon, "Error"
	default:
		return className, icon, "Unknown"
	}
}

func healthHTMLFeature(b *strings.Builder, name string, enabled bool, detail string) {
	className, state := "feature-disabled", "Disabled"
	if enabled {
		className, state = "feature-enabled", "Enabled"
	}
	b.WriteString("    <li class=\"" + className + "\">" + escapeHTML(name) + ": " + escapeHTML(state))
	if detail != "" {
		b.WriteString(" — " + escapeHTML(detail))
	}
	b.WriteString("</li>\n")
}

func healthHTMLValueListItem(b *strings.Builder, name, value string) {
	if value != "" {
		b.WriteString("    <li>" + escapeHTML(name) + ": " + escapeHTML(value) + "</li>\n")
	}
}

func healthHTMLValue(b *strings.Builder, label, value string) {
	if value == "" {
		value = "—"
	}
	b.WriteString("    <dt>" + escapeHTML(label) + "</dt><dd>" + escapeHTML(value) + "</dd>\n")
}

func healthHTMLCode(b *strings.Builder, label, value string) {
	if value == "" {
		value = "—"
	}
	b.WriteString("    <dt>" + escapeHTML(label) + "</dt><dd><code>" + escapeHTML(value) + "</code></dd>\n")
}

func healthHTMLCount(b *strings.Builder, lang, key string, value int64) {
	b.WriteString("    <dt>" + escapeHTML(healthStatLabel(lang, key)) + "</dt><dd>" + format.Count(value) + "</dd>\n")
}

func healthStatLabel(lang, key string) string {
	labelKey := "health.stat." + key
	label := i18n.Translate(lang, labelKey)
	if label == labelKey {
		return i18n.TranslateFormat(lang, "health.stat.unknown", map[string]string{"key": key})
	}
	return label
}

func healthHTMLBuildDate(b *strings.Builder, value string) {
	for _, layout := range []string{time.RFC3339, "2006-01-02", time.RFC3339Nano} {
		if parsed, err := time.Parse(layout, value); err == nil {
			b.WriteString("    <dt>Build date</dt><dd>" + healthHTMLTimeElement(parsed.UTC()) + "</dd>\n")
			return
		}
	}
	healthHTMLCode(b, "Build date", value)
}

func healthHTMLTime(b *strings.Builder, label string, value time.Time) {
	b.WriteString("    <dt>" + escapeHTML(label) + "</dt><dd>" + healthHTMLTimeElement(value) + "</dd>\n")
}

func healthHTMLOptionalTime(b *strings.Builder, label string, value *time.Time) {
	if value == nil {
		healthHTMLValue(b, label, "—")
		return
	}
	healthHTMLTime(b, label, *value)
}

func healthHTMLTimeElement(value time.Time) string {
	iso := value.UTC().Format(time.RFC3339)
	return `<time datetime="` + escapeHTML(iso) + `">` + escapeHTML(format.Timestamp(value.UTC())) + `</time>`
}

func healthHTMLCopyBlock(value, label string) string {
	escaped := escapeHTML(value)
	return `<div class="code-block"><code class="code-content long-string">` + escaped + `</code>` +
		`<button type="button" class="copy-btn" data-js-copy data-copy="` + escaped + `" aria-label="` +
		escapeHTML(label) + `"><span class="copy-icon" aria-hidden="true">📋</span><span class="copy-text">Copy</span></button></div>`
}

// checkNames maps a display name to the corresponding ChecksInfo field.
// A single table keeps the HTML rendering and the name list in step.
func checkValues(c health.ChecksInfo) map[string]string {
	values := map[string]string{
		"database":     c.Database,
		"cache":        c.Cache,
		"disk":         c.Disk,
		"scheduler":    c.Scheduler,
		"dns_listener": c.DNSListener,
		"zones":        c.Zones,
	}
	optional := map[string]string{
		"cluster":    c.Cluster,
		"tor":        c.Tor,
		"i2p":        c.I2P,
		"forwarders": c.Forwarders,
		"blocklists": c.Blocklists,
	}
	// An empty optional check means the subsystem is off, and the JSON
	// document omits it, so the HTML table omits it too.
	for name, value := range optional {
		if value != "" {
			values[name] = value
		}
	}
	for _, check := range c.Registered {
		values[check.Key] = check.Value
	}
	return values
}

// sortedCheckNames returns the reported check names in a stable order.
func sortedCheckNames(c health.ChecksInfo) []string {
	values := checkValues(c)
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// StaticHealthProbe returns a probe that always reports the same
// snapshot. It exists so tests and the CLI can render a health document
// without a running server.
func StaticHealthProbe(snap HealthSnapshot) HealthProbe {
	return func(context.Context) HealthSnapshot { return snap }
}
