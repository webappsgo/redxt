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
	"github.com/webappsgo/redxt/src/config"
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
		Project:   healthProjectInfo(o.Config, o.Config.Server.I18n.DefaultLanguage),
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
		r.Uptime = format.CompactUptime(o.Started)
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
// honored before the shared frontend negotiation rules run.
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
		language := i18n.LangFromRequestCookie(r, o.Config.Server.I18n.CookieName)
		doc.Project = healthProjectInfo(o.Config, language)
		text := ""
		if isAPIPath(r.URL.Path, o.Config.APIBasePath()) {
			text = doc.Text()
		}

		WriteNegotiated(w, r, o, negotiate, Payload{
			JSON:   doc,
			Text:   text,
			HTML:   healthHTML(doc, i18n.LangFromRequestCookie(r, o.Config.Server.I18n.CookieName), r.URL.RequestURI()),
			Title:  doc.Project.Name + " - Health Status",
			Status: health.HTTPStatus(doc.Status),
		})
	})
}

func healthProjectInfo(cfg *config.Config, language string) health.ProjectInfo {
	if cfg == nil {
		return health.ProjectInfo{}
	}
	brand := cfg.Server.Branding
	name := strings.TrimSpace(brand.Title)
	if name == "" {
		name = cfg.Server.ApplicationName
	}
	tagline := strings.TrimSpace(brand.Tagline.Resolve(language, cfg.Server.I18n.DefaultLanguage))
	if tagline == "" {
		tagline = cfg.Server.ApplicationTagline
	}
	description := strings.TrimSpace(brand.Description.Resolve(language, cfg.Server.I18n.DefaultLanguage))
	if description == "" {
		description = tagline
	}
	return health.ProjectInfo{Name: name, Tagline: tagline, Description: description}
}

// healthHTML renders every public health field in the stable PART 13
// section order. Dynamic values are escaped because the document is public.
func healthHTML(doc health.Response, lang string, refreshURL ...string) string {
	var b strings.Builder
	refreshPath := "/server/healthz"
	if len(refreshURL) > 0 && strings.HasPrefix(refreshURL[0], "/") && !strings.HasPrefix(refreshURL[0], "//") {
		refreshPath = refreshURL[0]
	}

	b.WriteString(`<header class="health-header">` + "\n")
	b.WriteString("  <h1>" + escapeHTML(doc.Project.Name) + "</h1>\n")
	if doc.Project.Tagline != "" {
		b.WriteString(`  <p class="tagline">` + escapeHTML(doc.Project.Tagline) + "</p>\n")
	}
	if doc.Project.Description != "" {
		b.WriteString("  <p>" + escapeHTML(doc.Project.Description) + "</p>\n")
	}
	b.WriteString("</header>\n")

	statusClass, statusIcon, statusLabel := healthStatusPresentation(doc.Status, lang)
	b.WriteString(`<div class="status-banner ` + statusClass + `" role="status">` + "\n")
	b.WriteString(`  <span class="status-icon" aria-hidden="true">` + statusIcon + `</span>` + "\n")
	b.WriteString(`  <span class="status-text">` + statusLabel + `</span>` + "\n</div>\n")
	healthHTMLStatusDetails(&b, doc, lang)
	b.WriteString(`<section class="section-card" aria-labelledby="health-version">` + "\n")
	healthHTMLSectionHeading(&b, "health-version", lang, "version")
	b.WriteString("  <dl class=\"info-list\">\n")
	healthHTMLCode(&b, healthUI(lang, "version"), doc.Version)
	healthHTMLCode(&b, healthUI(lang, "go_version"), doc.GoVersion)
	healthHTMLCode(&b, healthUI(lang, "build_commit"), doc.Build.Commit)
	healthHTMLBuildDate(&b, lang, doc.Build.Date)
	b.WriteString("  </dl>\n</section>\n")

	b.WriteString(`<section class="section-card" aria-labelledby="health-runtime">` + "\n")
	healthHTMLSectionHeading(&b, "health-runtime", lang, "runtime")
	b.WriteString("  <dl class=\"info-list\">\n")
	healthHTMLValue(&b, healthUI(lang, "uptime"), humanUptime(doc.Uptime, lang))
	mode := strings.TrimSuffix(doc.Mode, " [debugging]")
	if mode != "production" && mode != "development" && mode != "debug" {
		mode = "unknown"
	}
	modeLabel := healthModeLabel(lang, doc.Mode)
	b.WriteString("    <dt>" + escapeHTML(healthUI(lang, "mode")) + "</dt><dd><span class=\"badge badge-" + mode + "\">" + escapeHTML(modeLabel) + "</span></dd>\n")
	healthHTMLTime(&b, lang, healthUI(lang, "timestamp"), doc.Timestamp)
	b.WriteString("  </dl>\n</section>\n")

	b.WriteString(`<section class="section-card" aria-labelledby="health-cluster">` + "\n")
	healthHTMLSectionHeading(&b, "health-cluster", lang, "cluster")
	b.WriteString("  <dl class=\"info-list\">\n")
	if doc.Cluster.Enabled {
		clusterClass, clusterIcon := healthValuePresentation(doc.Cluster.Status)
		b.WriteString("    <dt>" + escapeHTML(healthUI(lang, "status")) + "</dt><dd><span class=\"status " + clusterClass + "\">" + clusterIcon + " " + escapeHTML(healthStateLabel(lang, doc.Cluster.Status)) + "</span></dd>\n")
		healthHTMLValue(&b, healthUI(lang, "node_count"), format.CountInLanguage(int64(doc.Cluster.NodeCount), lang))
		healthHTMLValue(&b, healthUI(lang, "role"), healthRoleLabel(lang, doc.Cluster.Role))
		if doc.Cluster.Primary != "" {
			b.WriteString("    <dt>" + escapeHTML(healthUI(lang, "primary")) + "</dt><dd>" + healthHTMLCopyBlock(doc.Cluster.Primary, healthUI(lang, "primary_url"), healthUI(lang, "copy")) + "</dd>\n")
		}
		b.WriteString("  </dl>\n")
		if len(doc.Cluster.Nodes) > 0 {
			b.WriteString("  <h3>" + escapeHTML(healthUI(lang, "nodes")) + "</h3>\n  <ul class=\"node-list\">\n")
			for _, node := range doc.Cluster.Nodes {
				b.WriteString("    <li>" + healthHTMLCopyBlock(node, healthUI(lang, "cluster_node_url"), healthUI(lang, "copy")))
				if node == doc.Cluster.Primary {
					b.WriteString(" <span class=\"badge badge-primary\">" + escapeHTML(healthUI(lang, "primary")) + "</span>")
				}
				b.WriteString("</li>\n")
			}
			b.WriteString("  </ul>\n")
		}
	} else {
		healthHTMLValue(&b, healthUI(lang, "status"), healthUI(lang, "disabled"))
	}
	b.WriteString("  </dl>\n</section>\n")
	b.WriteString(`<section class="section-card" aria-labelledby="health-features">` + "\n")
	healthHTMLSectionHeading(&b, "health-features", lang, "features")
	b.WriteString("  <ul class=\"feature-list\">\n")
	healthHTMLFeature(&b, lang, healthUI(lang, "geoip"), doc.Features.GeoIP == "active", healthUI(lang, "always_active"))
	cacheFallback := healthUI(lang, "inactive")
	if doc.Features.Cache.Fallback {
		cacheFallback = healthUI(lang, "active")
	}
	healthHTMLValueListItem(&b, healthUI(lang, "cache_fallback"), cacheFallback)
	healthHTMLFeature(&b, lang, "Tor", doc.Features.Tor.Enabled, healthStateLabel(lang, doc.Features.Tor.Status))
	healthHTMLValueListItem(&b, healthUI(lang, "tor_running"), healthBoolLabel(lang, doc.Features.Tor.Running))
	healthHTMLValueListItem(&b, healthUI(lang, "tor_state"), healthStateLabel(lang, doc.Features.Tor.State))
	if doc.Features.Tor.Hostname != "" {
		b.WriteString("    <li>" + healthHTMLCopyBlock(doc.Features.Tor.Hostname, healthUI(lang, "tor_address"), healthUI(lang, "copy")) + "</li>\n")
	}
	if doc.Features.I2P.Enabled {
		healthHTMLFeature(&b, lang, "I2P", true, healthStateLabel(lang, doc.Features.I2P.Status))
		healthHTMLValueListItem(&b, healthUI(lang, "i2p_running"), healthBoolLabel(lang, doc.Features.I2P.Running))
		healthHTMLValueListItem(&b, healthUI(lang, "i2p_state"), healthStateLabel(lang, doc.Features.I2P.State))
		healthHTMLValueListItem(&b, healthUI(lang, "i2p_provider"), healthStateLabel(lang, doc.Features.I2P.Provider))
		if doc.Features.I2P.Hostname != "" {
			b.WriteString("    <li>" + healthHTMLCopyBlock(doc.Features.I2P.Hostname, healthUI(lang, "i2p_address"), healthUI(lang, "copy")) + "</li>\n")
		}
	}
	for _, feature := range []struct {
		name    string
		enabled bool
	}{
		{"multi_user", doc.Features.MultiUser},
		{"organizations", doc.Features.Organizations},
		{"custom_domains", doc.Features.CustomDomains},
		{"authoritative_dns", doc.Features.Authoritative},
		{"dns_recursion", doc.Features.Recursion},
		{"dns_forwarding", doc.Features.Forwarding},
		{"dnssec", doc.Features.DNSSEC},
		{"dns_over_tls", doc.Features.DoT},
		{"dns_over_https", doc.Features.DoH},
		{"dns_over_quic", doc.Features.DoQ},
		{"dnscrypt", doc.Features.DNSCrypt},
		{"filtering", doc.Features.Filtering},
		{"dynamic_dns", doc.Features.DDNS},
		{"redirects", doc.Features.Redirects},
		{"data_zones", doc.Features.DataZones},
		{"rdap", doc.Features.RDAP},
	} {
		healthHTMLFeature(&b, lang, healthUI(lang, feature.name), feature.enabled, "")
	}
	b.WriteString("  </ul>\n</section>\n")

	b.WriteString(`<section class="section-card" aria-labelledby="health-checks">` + "\n")
	healthHTMLSectionHeading(&b, "health-checks", lang, "checks")
	b.WriteString("  <div class=\"table-wrapper\"><table class=\"data-table\">\n")
	b.WriteString("    <thead><tr><th scope=\"col\">" + escapeHTML(healthUI(lang, "component")) + "</th><th scope=\"col\">" + escapeHTML(healthUI(lang, "status")) + "</th></tr></thead>\n    <tbody>\n")
	for _, check := range health.OrderedCheckValues(doc.Checks) {
		labelKey := "health.check." + check.Key
		label := i18n.Translate(lang, labelKey)
		if label == labelKey {
			label = i18n.TranslateFormat(lang, "health.check.unknown", map[string]string{"key": check.Key})
		}
		className, icon, value := healthCheckPresentation(check.Value, lang)
		b.WriteString("      <tr><td>" + escapeHTML(label) + "</td><td><span class=\"status " + className + "\">" + icon + " " + value + "</span></td></tr>\n")
	}
	b.WriteString("    </tbody>\n  </table></div>\n</section>\n")

	b.WriteString(`<section class="section-card" aria-labelledby="health-stats">` + "\n")
	healthHTMLSectionHeading(&b, "health-stats", lang, "stats")
	b.WriteString("  <dl class=\"info-list stats-grid\">\n")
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
	b.WriteString(`<footer class="health-footer"><div><a data-health-refresh href="` + escapeHTML(refreshPath) + `" data-auto-refresh-label="` + escapeHTML(healthUI(lang, "auto_refreshing_in")) + `" data-pause-label="` + escapeHTML(healthUI(lang, "pause")) + `" data-resume-label="` + escapeHTML(healthUI(lang, "resume")) + `" data-seconds-label="` + escapeHTML(healthUI(lang, "seconds_short")) + `">` + escapeHTML(healthUI(lang, "refresh")) + `</a><p>` + escapeHTML(i18n.Translate(lang, "health.last_checked")) + `: `)
	b.WriteString(healthHTMLTimeElement(doc.Timestamp, lang))
	b.WriteString("</p></div></footer>\n")
	return b.String()
}

func humanUptime(compact, lang string) string {
	var elapsed time.Duration
	for _, part := range strings.Fields(compact) {
		if len(part) < 2 {
			return compact
		}
		value, err := strconv.ParseInt(part[:len(part)-1], 10, 64)
		if err != nil || value < 0 {
			return compact
		}
		var unit time.Duration
		switch part[len(part)-1] {
		case 'd':
			unit = 24 * time.Hour
		case 'h':
			unit = time.Hour
		case 'm':
			unit = time.Minute
		case 's':
			unit = time.Second
		default:
			return compact
		}
		elapsed += time.Duration(value) * unit
	}
	return format.DurationInLanguage(elapsed, lang)
}

func healthHTMLSectionHeading(b *strings.Builder, id, lang, section string) {
	title := i18n.Translate(lang, "health.section."+section)
	b.WriteString("  <h2 id=\"" + id + "\">" + escapeHTML(title) + "</h2>\n")
}

func healthHTMLStatusDetails(b *strings.Builder, doc health.Response, lang string) {
	if doc.PendingRestart {
		b.WriteString(`<section class="section-card" aria-labelledby="health-restart">` + "\n")
		b.WriteString("  <h2 id=\"health-restart\">" + escapeHTML(healthUI(lang, "restart_required")) + "</h2>\n")
		b.WriteString("  <p>" + escapeHTML(healthUI(lang, "restart_description")) + "</p>\n")
		if len(doc.RestartReason) > 0 {
			b.WriteString("  <ul>\n")
			for _, reason := range doc.RestartReason {
				b.WriteString("    <li>" + escapeHTML(reason) + "</li>\n")
			}
			b.WriteString("  </ul>\n")
		}
		b.WriteString("</section>\n")
	}
	if len(doc.DegradedReasons) > 0 {
		b.WriteString(`<section class="section-card" aria-labelledby="health-degraded-reasons">` + "\n")
		b.WriteString("  <h2 id=\"health-degraded-reasons\">" + escapeHTML(i18n.Translate(lang, "health.degraded_reasons_title")) + "</h2>\n  <ul>\n")
		for _, reason := range doc.DegradedReasons {
			b.WriteString("    <li>" + escapeHTML(healthDegradedReasonLabel(lang, reason)) + "</li>\n")
		}
		b.WriteString("  </ul>\n</section>\n")
	}
	if doc.Maintenance == nil {
		return
	}
	b.WriteString(`<section class="section-card" aria-labelledby="health-maintenance">` + "\n")
	b.WriteString("  <h2 id=\"health-maintenance\">" + escapeHTML(healthUI(lang, "maintenance")) + "</h2>\n  <dl class=\"info-list\">\n")
	healthHTMLValue(b, healthUI(lang, "reason"), doc.Maintenance.Reason)
	healthHTMLValue(b, healthUI(lang, "message"), doc.Maintenance.Message)
	healthHTMLTime(b, lang, healthUI(lang, "since"), doc.Maintenance.Since)
	healthHTMLValue(b, healthUI(lang, "self_healing_enabled"), healthBoolLabel(lang, doc.Maintenance.SelfHealing.Enabled))
	healthHTMLValue(b, healthUI(lang, "self_healing_exhausted"), healthBoolLabel(lang, doc.Maintenance.SelfHealing.Exhausted))
	healthHTMLValue(b, healthUI(lang, "self_healing_attempts"), format.CountInLanguage(int64(doc.Maintenance.SelfHealing.Attempts), lang))
	healthHTMLOptionalTime(b, lang, healthUI(lang, "last_self_healing_attempt"), doc.Maintenance.SelfHealing.LastAttempt)
	healthHTMLOptionalTime(b, lang, healthUI(lang, "next_self_healing_attempt"), doc.Maintenance.SelfHealing.NextAttempt)
	b.WriteString("  </dl>\n</section>\n")
}

func healthDegradedReasonLabel(lang, reason string) string {
	key := "health.degraded_reasons." + reason
	label := i18n.Translate(lang, key)
	if label == key {
		return i18n.TranslateFormat(lang, "health.degraded_reasons.unknown", map[string]string{"key": reason})
	}
	return label
}

func healthUI(lang, key string) string {
	return i18n.Translate(lang, "health.ui."+key)
}

func healthModeLabel(lang, mode string) string {
	switch mode {
	case "production":
		return healthUI(lang, "mode_production")
	case "development":
		return healthUI(lang, "mode_development")
	case "debug":
		return healthUI(lang, "mode_debug")
	case "debug [debugging]":
		return healthUI(lang, "mode_debug_debugging")
	default:
		return healthUI(lang, "mode_unknown")
	}
}

func healthRoleLabel(lang, role string) string {
	switch role {
	case "primary":
		return healthUI(lang, "primary")
	case "replica":
		return healthUI(lang, "replica")
	case "member":
		return healthUI(lang, "member")
	default:
		return role
	}
}

func healthStateLabel(lang, value string) string {
	switch value {
	case "healthy", "connected", "disconnected", "degraded", "disabled", "enabled", "active", "inactive", "running", "starting", "unavailable", "none", "error":
		return healthUI(lang, value)
	case "no_provider":
		return healthUI(lang, "unavailable")
	default:
		return value
	}
}

func healthBoolLabel(lang string, value bool) string {
	if value {
		return healthUI(lang, "enabled")
	}
	return healthUI(lang, "disabled")
}

func healthStatusPresentation(status, lang string) (string, string, string) {
	switch status {
	case health.StatusHealthy:
		return "status-ok", "✅", healthUI(lang, "operational")
	case health.StatusDegraded:
		return "status-warning", "⚠️", healthUI(lang, "degraded_performance")
	case health.StatusRestartRequired:
		return "status-warning", "🔄", healthUI(lang, "restart_required")
	case health.StatusUnhealthy:
		return "status-error", "❌", healthUI(lang, "unhealthy")
	case health.StatusMaintenance:
		return "status-error", "🚧", healthUI(lang, "maintenance_in_progress")
	case health.StatusShuttingDown:
		return "status-error", "🛑", healthUI(lang, "shutting_down")
	default:
		return "status-error", "❌", healthUI(lang, "unknown_status")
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

func healthCheckPresentation(value, lang string) (string, string, string) {
	className, icon := healthValuePresentation(value)
	switch value {
	case health.CheckOK:
		return className, icon, healthUI(lang, "ok")
	case health.CheckDegraded:
		return className, icon, healthUI(lang, "degraded")
	case health.CheckError:
		return className, icon, healthUI(lang, "error")
	default:
		return className, icon, healthUI(lang, "unknown")
	}
}

func healthHTMLFeature(b *strings.Builder, lang, name string, enabled bool, detail string) {
	className, state := "feature-disabled", healthUI(lang, "disabled")
	if enabled {
		className, state = "feature-enabled", healthUI(lang, "enabled")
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
	b.WriteString("    <dt>" + escapeHTML(healthStatLabel(lang, key)) + "</dt><dd>" + format.CountInLanguage(value, lang) + "</dd>\n")
}

func healthStatLabel(lang, key string) string {
	labelKey := "health.stat." + key
	label := i18n.Translate(lang, labelKey)
	if label == labelKey {
		return i18n.TranslateFormat(lang, "health.stat.unknown", map[string]string{"key": key})
	}
	return label
}

func healthHTMLBuildDate(b *strings.Builder, lang, value string) {
	for _, layout := range []string{time.RFC3339, "2006-01-02", time.RFC3339Nano} {
		if parsed, err := time.Parse(layout, value); err == nil {
			b.WriteString("    <dt>" + escapeHTML(healthUI(lang, "build_date")) + "</dt><dd>" + healthHTMLTimeElement(parsed.UTC(), lang) + "</dd>\n")
			return
		}
	}
	healthHTMLCode(b, healthUI(lang, "build_date"), value)
}

func healthHTMLTime(b *strings.Builder, lang, label string, value time.Time) {
	b.WriteString("    <dt>" + escapeHTML(label) + "</dt><dd>" + healthHTMLTimeElement(value, lang) + "</dd>\n")
}

func healthHTMLOptionalTime(b *strings.Builder, lang, label string, value *time.Time) {
	if value == nil {
		healthHTMLValue(b, label, "—")
		return
	}
	healthHTMLTime(b, lang, label, *value)
}

func healthHTMLTimeElement(value time.Time, lang string) string {
	iso := value.UTC().Format(time.RFC3339)
	return `<time datetime="` + escapeHTML(iso) + `">` + escapeHTML(format.FormatTimeInZone(value.UTC(), lang, time.UTC)) + `</time>`
}

func healthHTMLCopyBlock(value, label, copyText string) string {
	escaped := escapeHTML(value)
	return `<div class="code-block"><code class="code-content long-string">` + escaped + `</code>` +
		`<button type="button" class="copy-btn" data-js-copy data-copy="` + escaped + `" aria-label="` +
		escapeHTML(label) + `"><span class="copy-icon" aria-hidden="true">📋</span><span class="copy-text">` + escapeHTML(copyText) + `</span></button></div>`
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
