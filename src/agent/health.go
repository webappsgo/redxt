package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/paths"
)

type agentHealthState struct {
	mu               sync.RWMutex
	dnsEnabled       bool
	dnsListenerReady bool
	zonesReady       bool
	dhcpEnabled      bool
	dhcpReady        bool
	databaseReady    bool
	active           atomic.Int64
}

func newAgentHealthState(cfg *Config) *agentHealthState {
	state := &agentHealthState{}
	if cfg != nil {
		state.dnsEnabled = cfg.DNS.Enabled
		state.dhcpEnabled = len(cfg.DHCPRelay) > 0
	}
	return state
}

func agentDHCPRelayAssignmentsReady(wanted []DHCPRelayAssignment, listener *agentDHCPRelayListener) bool {
	if len(wanted) == 0 {
		return true
	}
	if listener == nil {
		return false
	}
	active := listener.assignmentSnapshot()
	if len(active) != len(wanted) {
		return false
	}
	for _, assignment := range wanted {
		found := false
		for _, candidate := range active {
			if candidate == assignment {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (s *agentHealthState) setDNS(listenerReady, zonesReady bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.dnsListenerReady, s.zonesReady = listenerReady, zonesReady
	s.mu.Unlock()
}

func (s *agentHealthState) setDHCPEnabled(enabled, ready bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.dhcpEnabled, s.dhcpReady = enabled, ready
	s.mu.Unlock()
}

func (s *agentHealthState) setZones(ready bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.zonesReady = ready
	s.mu.Unlock()
}

func (s *agentHealthState) setDatabase(ready bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.databaseReady = ready
	s.mu.Unlock()
}

func (s *agentHealthState) response(appMode mode.State, now time.Time) health.Response {
	s.mu.RLock()
	dnsEnabled, dnsReady, zonesReady := s.dnsEnabled, s.dnsListenerReady, s.zonesReady
	dhcpEnabled, dhcpReady, databaseReady := s.dhcpEnabled, s.dhcpReady, s.databaseReady
	s.mu.RUnlock()
	checks := health.ChecksInfo{Database: health.Check(databaseReady)}
	if dnsEnabled {
		checks.DNSListener = health.Check(dnsReady)
		checks.Zones = health.Check(zonesReady)
	}
	if dhcpEnabled {
		checks.Registered = append(checks.Registered, health.RegisteredCheck{
			Key: "dhcp_relay", Value: health.Check(dhcpReady), Critical: true,
		})
	}
	response := health.Response{
		Project: health.ProjectInfo{Name: paths.ProjectName() + "-agent"},
		Version: version.Version(), GoVersion: version.GoVersion(),
		Build:  health.BuildInfo{Commit: version.Commit(), Date: version.BuildDate()},
		Uptime: format.CompactUptime(agentStartTime()), Mode: appMode.GetAppModeString(), Timestamp: now.UTC(),
		Cluster: health.ClusterInfo{Enabled: false},
		Features: health.FeaturesInfo{
			Tor:   health.TorInfo{State: "disabled", Status: "disabled"},
			I2P:   health.I2PInfo{State: "disabled", Status: "disabled", Provider: "none"},
			GeoIP: "active", Authoritative: dnsEnabled,
		},
		Checks: checks,
		Stats:  health.StatsInfo{ActiveConns: int(s.active.Load())},
	}
	response.Apply(health.State{}, nil)
	return response
}

type agentHealthService struct {
	server *http.Server
	errors chan error
}

func startAgentHealthService(listener net.Listener, cfg *Config, appMode mode.State, state *agentHealthState) (*agentHealthService, error) {
	if listener == nil || cfg == nil || state == nil {
		return nil, errors.New("agent health listener, configuration, and state are required")
	}
	apiVersion := strings.TrimSpace(cfg.Server.APIVersion)
	if !agentAPIVersionPattern.MatchString(apiVersion) {
		return nil, errors.New("invalid agent API version for health endpoint")
	}
	mux := http.NewServeMux()
	handler := agentHealthHandler(appMode, state)
	mux.Handle("/healthz", handler)
	mux.Handle("/api/"+apiVersion+"/healthz", handler)
	service := &agentHealthService{
		server: &http.Server{
			Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second,
			MaxHeaderBytes: 16 << 10,
		},
		errors: make(chan error, 1),
	}
	go func() {
		if err := service.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			service.errors <- err
		}
	}()
	return service, nil
}

func (s *agentHealthService) Shutdown() error {
	if s == nil || s.server == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.server.Shutdown(ctx)
}

var agentHealthPage = template.Must(template.New("agent-health").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>{{.Project.Name}} health</title><style>body{font:1rem/1.5 system-ui,sans-serif;margin:0;padding:1rem;background:#f5f5f5;color:#171717}main{max-width:64rem;margin:2rem auto;padding:1.25rem;background:#fff;border-radius:.5rem}pre{white-space:pre-wrap;overflow-wrap:anywhere}h1{font-size:1.5rem}</style></head><body><main><h1>{{.Project.Name}}</h1><p>Status: {{.Status}}</p><pre>{{.JSON}}</pre></main></body></html>`))

func agentHealthHandler(appMode mode.State, state *agentHealthState) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		state.active.Add(1)
		defer state.active.Add(-1)
		doc := state.response(appMode, time.Now().UTC())
		status := health.HTTPStatus(doc.Status)
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		responseFormat := httputil.NegotiateAPI(r)
		if !isAPI {
			if httputil.AcceptsJSON(r) {
				responseFormat = httputil.FormatJSON
			} else {
				responseFormat = httputil.NegotiateFrontend(r)
			}
		}
		var body []byte
		switch responseFormat {
		case httputil.FormatText:
			if isAPI {
				body = []byte(doc.Text())
			} else {
				var page bytes.Buffer
				if err := agentHealthPage.Execute(&page, struct {
					health.Response
					JSON string
				}{Response: doc, JSON: agentHealthJSON(doc)}); err != nil {
					http.Error(w, "health response unavailable", http.StatusInternalServerError)
					return
				}
				body = []byte(httputil.HTML2TextConverter(page.String(), 80))
			}
		case httputil.FormatHTML:
			var page bytes.Buffer
			if err := agentHealthPage.Execute(&page, struct {
				health.Response
				JSON string
			}{Response: doc, JSON: agentHealthJSON(doc)}); err != nil {
				http.Error(w, "health response unavailable", http.StatusInternalServerError)
				return
			}
			body = page.Bytes()
		default:
			body = []byte(agentHealthJSON(doc) + "\n")
		}
		w.Header().Set("Content-Type", responseFormat.ContentType())
		w.WriteHeader(status)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	})
}

func agentHealthJSON(doc health.Response) string {
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(encoded)
}
