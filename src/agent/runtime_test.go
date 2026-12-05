package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/version"
)

func TestRegisterAgentSendsContractAndPersistsConfig(t *testing.T) {
	version.Set("1.2.3", "abc1234", "0", "redxt.us")
	var gotPath, gotToken string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_id":"id","name":"edge-01","scope":"admin"}}`))
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.Identity.Hostname = "edge-01.example.test"
	cfg.Identity.Tags = []string{"dns"}
	cfg.Collection.Interval = "45s"
	path := filepath.Join(t.TempDir(), "agent.yml")
	err := registerAgent(context.Background(), NewHTTPClient(srv.URL, "adm-agent-token"), cfg, path)
	if err != nil {
		t.Fatalf("registerAgent: %v", err)
	}
	if gotPath != "/api/v1/server/administration/agents/register" {
		t.Errorf("registration path = %q", gotPath)
	}
	if gotToken != "Bearer adm-agent-token" {
		t.Errorf("authorization = %q", gotToken)
	}
	if gotBody["hostname"] != "edge-01.example.test" || gotBody["os"] != runtime.GOOS || gotBody["arch"] != runtime.GOARCH || gotBody["version"] != "1.2.3" || gotBody["interval_seconds"] != float64(45) {
		t.Errorf("registration body = %#v", gotBody)
	}
	if cfg.Identity.DisplayName != "edge-01" || cfg.Auth.Token != "adm-agent-token" || cfg.Server.Primary != srv.URL {
		t.Errorf("updated config = %+v", cfg)
	}
	loaded, err := LoadConfig(path)
	if err != nil || loaded.Auth.Token != "adm-agent-token" || loaded.Server.Primary != srv.URL {
		t.Fatalf("persisted config = %+v, error = %v", loaded, err)
	}
}

func TestRegisterAgentRecognizesExistingRegistration(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/register") {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"ok":false,"error":"CONFLICT"}`))
			return
		}
		if r.URL.Path != "/api/v1/server/administration/agents/heartbeat" {
			t.Errorf("fallback path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"status":"online"}}`))
	}))
	defer srv.Close()
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "edge"
	cfg.Collection.Interval = "30s"
	path := filepath.Join(t.TempDir(), "agent.yml")
	if err := registerAgent(context.Background(), NewHTTPClient(srv.URL, "adm-agent-token"), cfg, path); err != nil {
		t.Fatalf("register existing agent: %v", err)
	}
	if requests != 2 {
		t.Errorf("request count = %d, want register conflict and heartbeat confirmation", requests)
	}
}

func TestAgentAPIBaseRejectsInvalidAdminPath(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.AdminPath = "../admin"
	if _, err := agentAPIBase(cfg); err == nil {
		t.Fatal("agentAPIBase accepted a path traversal segment")
	}
}

func TestAgentClusterOriginAcceptsOnlyHTTPSOrigins(t *testing.T) {
	valid, err := agentClusterOrigin("https://node.example.test/")
	if err != nil || valid != "https://node.example.test" {
		t.Fatalf("agentClusterOrigin() = %q, %v", valid, err)
	}
	for _, value := range []string{
		"http://node.example.test",
		"https://user@node.example.test",
		"https://node.example.test/admin",
		"https://node.example.test/?token=secret",
		"https://node.example.test/#fragment",
	} {
		if _, err := agentClusterOrigin(value); err == nil {
			t.Errorf("agentClusterOrigin(%q) accepted an unsafe origin", value)
		}
	}
}

func TestAgentHealthPathUsesConfiguredAPIVersion(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.APIVersion = "v7"
	if got := agentHealthPath(cfg); got != "/api/v7/server/healthz" {
		t.Fatalf("agentHealthPath() = %q", got)
	}
	cfg.Server.APIVersion = "../v1"
	if got := agentHealthPath(cfg); got != "" {
		t.Fatalf("agentHealthPath() accepted an invalid version: %q", got)
	}
}

func TestRefreshAgentClusterPersistsHealthResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("health path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy","cluster":{"primary":"https://primary.example.test","nodes":["https://primary.example.test/","https://secondary.example.test"]}}`))
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	client := NewHTTPClient(srv.URL, "")
	path := filepath.Join(t.TempDir(), "agent.yml")
	if err := refreshAgentCluster(client, cfg, path); err != nil {
		t.Fatalf("refreshAgentCluster: %v", err)
	}
	if client.BaseURL != "https://primary.example.test" || cfg.Server.Primary != client.BaseURL {
		t.Fatalf("primary = %q, client = %q", cfg.Server.Primary, client.BaseURL)
	}
	if len(cfg.Server.Cluster) != 2 || cfg.Server.Cluster[0] != "https://primary.example.test" || cfg.Server.Cluster[1] != "https://secondary.example.test" {
		t.Fatalf("cluster nodes = %#v", cfg.Server.Cluster)
	}
	loaded, err := LoadConfig(path)
	if err != nil || loaded.Server.Primary != client.BaseURL || len(loaded.Server.Cluster) != 2 {
		t.Fatalf("persisted cluster = %+v, error = %v", loaded, err)
	}
}
