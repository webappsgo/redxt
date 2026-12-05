package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/health"
)

// okChecks returns a snapshot in which every required check passes.
func okChecks() health.ChecksInfo {
	return health.ChecksInfo{
		Database:    health.CheckOK,
		Cache:       health.CheckOK,
		Disk:        health.CheckOK,
		Scheduler:   health.CheckOK,
		DNSListener: health.CheckOK,
		Zones:       health.CheckOK,
	}
}

func TestBuildHealthResponseFillsTheStaticHalf(t *testing.T) {
	o := testOptions(t)

	doc := BuildHealthResponse(o, HealthSnapshot{Checks: okChecks()})

	if doc.Project.Name != o.Config.Server.ApplicationName {
		t.Errorf("project.name = %q, want %q", doc.Project.Name, o.Config.Server.ApplicationName)
	}
	if doc.Mode != "production" {
		t.Errorf("mode = %q, want %q", doc.Mode, "production")
	}
	if doc.Uptime == "" {
		t.Error("uptime is empty, want the formatted process uptime")
	}
	if doc.Timestamp.IsZero() {
		t.Error("timestamp is zero, want the time the document was built")
	}
	if doc.Status != health.StatusHealthy {
		t.Errorf("status = %q, want %q", doc.Status, health.StatusHealthy)
	}
	if doc.Features.GeoIP != "active" {
		t.Errorf("features.geoip = %q, want active", doc.Features.GeoIP)
	}
	if doc.Features.Cache.Fallback {
		t.Error("features.cache.fallback = true, want false with the in-process memory backend")
	}
}

func TestBuildHealthResponseAppliesTheState(t *testing.T) {
	o := testOptions(t)

	tests := []struct {
		name       string
		snap       HealthSnapshot
		wantStatus string
		wantReason bool
	}{
		{
			name:       "healthy",
			snap:       HealthSnapshot{Checks: okChecks()},
			wantStatus: health.StatusHealthy,
		},
		{
			name: "a failing optional check degrades",
			snap: func() HealthSnapshot {
				c := okChecks()
				c.Cache = health.CheckError
				return HealthSnapshot{Checks: c}
			}(),
			wantStatus: health.StatusDegraded,
		},
		{
			name: "a failing critical check is unhealthy",
			snap: func() HealthSnapshot {
				c := okChecks()
				c.Zones = health.CheckError
				return HealthSnapshot{Checks: c}
			}(),
			wantStatus: health.StatusUnhealthy,
		},
		{
			name: "shutdown outranks the checks",
			snap: HealthSnapshot{
				State:  health.State{ShuttingDown: true},
				Checks: okChecks(),
			},
			wantStatus: health.StatusShuttingDown,
		},
		{
			name: "a pending restart carries its reasons",
			snap: HealthSnapshot{
				State:   health.State{PendingRestart: true},
				Checks:  okChecks(),
				Reasons: []string{"listen address changed"},
			},
			wantStatus: health.StatusRestartRequired,
			wantReason: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := BuildHealthResponse(o, tt.snap)

			if doc.Status != tt.wantStatus {
				t.Errorf("status = %q, want %q", doc.Status, tt.wantStatus)
			}
			if got := len(doc.RestartReason) > 0; got != tt.wantReason {
				t.Errorf("restart_reason present = %v, want %v", got, tt.wantReason)
			}
		})
	}
}

func TestHealthHandlerStatusCodes(t *testing.T) {
	tests := []struct {
		name string
		snap HealthSnapshot
		want int
	}{
		{"healthy is 200", HealthSnapshot{Checks: okChecks()}, http.StatusOK},
		{
			name: "degraded is still 200",
			snap: func() HealthSnapshot {
				c := okChecks()
				c.Scheduler = health.CheckError
				return HealthSnapshot{Checks: c}
			}(),
			want: http.StatusOK,
		},
		{
			name: "unhealthy is 503",
			snap: func() HealthSnapshot {
				c := okChecks()
				c.Database = health.CheckError
				return HealthSnapshot{Checks: c}
			}(),
			want: http.StatusServiceUnavailable,
		},
		{
			name: "shutting down is 503",
			snap: HealthSnapshot{State: health.State{ShuttingDown: true}, Checks: okChecks()},
			want: http.StatusServiceUnavailable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := testOptions(t)
			o.HealthProbe = StaticHealthProbe(tt.snap)

			req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
			rec := httptest.NewRecorder()
			NewHealthHandler(o, httputil.NegotiateAPI).ServeHTTP(rec, req)

			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestHealthHandlerWithoutAProbe(t *testing.T) {
	// A server with no probe still answers with a complete document
	// rather than failing; the checks are simply absent.
	o := testOptions(t)
	o.HealthProbe = nil

	req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	NewHealthHandler(o, httputil.NegotiateAPI).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), `"status"`) {
		t.Errorf("body is not a health document:\n%s", rec.Body.String())
	}
}

func TestHealthTextUsesFrontendAndAPISpecificRepresentations(t *testing.T) {
	o := testOptions(t)
	snap := HealthSnapshot{
		Checks: okChecks(),
		Features: health.FeaturesInfo{
			Tor: health.TorInfo{Enabled: true, Running: true, State: "running", Status: "healthy", Hostname: "node.onion"},
		},
	}
	o.HealthProbe = StaticHealthProbe(snap)
	tests := []struct {
		name string
		path string
		want string
		omit string
	}{
		{"frontend text is derived from the human-readable page", "/server/healthz", "Uptime", "uptime:"},
		{"API text uses compact keys and one feature line", o.Config.APIBasePath() + "/v1/server/healthz", "features.tor: healthy node.onion", "features.tor.enabled:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			req.Header.Set("Accept", "text/plain")
			rec := httptest.NewRecorder()
			negotiate := httputil.NegotiateFrontend
			if isAPIPath(tt.path, o.Config.APIBasePath()) {
				negotiate = httputil.NegotiateAPI
			}
			NewHealthHandler(o, negotiate).ServeHTTP(rec, req)
			if !strings.Contains(rec.Body.String(), tt.want) || strings.Contains(rec.Body.String(), tt.omit) {
				t.Fatalf("unexpected text response:\n%s", rec.Body.String())
			}
		})
	}
}

func TestHealthHTMLOmitsDisabledOptionalChecks(t *testing.T) {
	o := testOptions(t)

	doc := BuildHealthResponse(o, HealthSnapshot{Checks: okChecks()})
	page := healthHTML(doc, "en")

	if !strings.Contains(page, "Database") {
		t.Errorf("health page is missing the database check:\n%s", page)
	}
	if strings.Contains(page, "<td>Tor</td>") {
		t.Errorf("health page reports a check for a disabled subsystem:\n%s", page)
	}
}

func TestHealthHTMLEscapesTheApplicationName(t *testing.T) {
	o := testOptions(t)
	o.Config.Server.ApplicationName = `<script>alert(1)</script>`

	doc := BuildHealthResponse(o, HealthSnapshot{Checks: okChecks()})
	page := healthHTML(doc, "en")

	if strings.Contains(page, "<script>") {
		t.Errorf("health page did not escape the application name:\n%s", page)
	}
}

func TestHealthHTMLUsesLocalizedGenericCheckLabel(t *testing.T) {
	o := testOptions(t)
	doc := BuildHealthResponse(o, HealthSnapshot{Checks: okChecks()})
	doc.Checks.Registered = []health.RegisteredCheck{{Key: "custom_probe", Value: health.CheckOK}}

	page := healthHTML(doc, "es")
	if !strings.Contains(page, "Base de datos") {
		t.Fatalf("health page lacks the Spanish database label:\n%s", page)
	}
	if !strings.Contains(page, "Comprobación: custom_probe") {
		t.Fatalf("health page lacks the Spanish generic check label:\n%s", page)
	}
}

func TestHealthHTMLUsesLocalizedStatLabelsAndFallback(t *testing.T) {
	o := testOptions(t)
	doc := BuildHealthResponse(o, HealthSnapshot{Stats: health.StatsInfo{RequestsTotal: 7}})
	doc.Stats.Registered = []health.RegisteredStat{{Key: "custom_total", Value: 3}}

	page := healthHTML(doc, "es")
	for _, want := range []string{"Solicitudes totales", "Estadística: custom_total"} {
		if !strings.Contains(page, want) {
			t.Errorf("health page lacks localized stat label %q", want)
		}
	}
}

func TestHealthHTMLRendersSectionsInSpecOrderAndEscapesCopyValues(t *testing.T) {
	doc := health.Response{
		Project:   health.ProjectInfo{Name: "Example", Tagline: "Tagline"},
		Status:    health.StatusHealthy,
		Version:   "1.2.3",
		GoVersion: "go1.27.4",
		Build:     health.BuildInfo{Commit: "abc1234", Date: "2026-12-03T00:00:00Z"},
		Uptime:    "2d 5h 30m",
		Mode:      "production",
		Timestamp: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		Cluster: health.ClusterInfo{
			Enabled: true, Status: health.ClusterConnected, NodeCount: 1, Role: health.RolePrimary,
			Primary: "https://node.example/?a=1&b=2", Nodes: []string{"https://node.example/?a=1&b=2"},
		},
		Features: health.FeaturesInfo{
			GeoIP: "active",
			Tor:   health.TorInfo{Enabled: true, Running: true, State: "running", Status: "healthy", Hostname: "example.onion"},
			I2P:   health.I2PInfo{Provider: "none", Status: "disabled", State: "disabled"},
		},
		Checks: okChecks(),
		Stats:  health.StatsInfo{RequestsTotal: 1234},
	}
	page := healthHTML(doc, "en")
	sections := []string{
		`class="health-header"`, `class="status-banner`, `aria-labelledby="health-version"`,
		`aria-labelledby="health-runtime"`, `aria-labelledby="health-cluster"`,
		`aria-labelledby="health-features"`, `aria-labelledby="health-checks"`,
		`aria-labelledby="health-stats"`,
	}
	last := -1
	for _, section := range sections {
		position := strings.Index(page, section)
		if position <= last {
			t.Fatalf("section %q is missing or out of order in health page", section)
		}
		last = position
	}
	for _, want := range []string{
		`data-copy="https://node.example/?a=1&amp;b=2"`,
		`example.onion`,
		`<dt>Total requests</dt><dd>1,234</dd>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("health page is missing %q", want)
		}
	}
	if strings.Contains(page, "I2P state") {
		t.Error("health page displayed disabled I2P details")
	}
}

func TestSortedCheckNames(t *testing.T) {
	tests := []struct {
		name   string
		checks health.ChecksInfo
		want   []string
	}{
		{
			name:   "required checks only",
			checks: okChecks(),
			want:   []string{"cache", "database", "disk", "dns_listener", "scheduler", "zones"},
		},
		{
			name: "an enabled optional check joins the list in order",
			checks: func() health.ChecksInfo {
				c := okChecks()
				c.Tor = health.CheckOK
				return c
			}(),
			want: []string{"cache", "database", "disk", "dns_listener", "scheduler", "tor", "zones"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sortedCheckNames(tt.checks)
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("sortedCheckNames() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStaticHealthProbe(t *testing.T) {
	snap := HealthSnapshot{Checks: okChecks()}
	probe := StaticHealthProbe(snap)

	got := probe(context.Background())
	if !reflect.DeepEqual(got.Checks, snap.Checks) {
		t.Errorf("probe returned %+v, want %+v", got.Checks, snap.Checks)
	}
}
