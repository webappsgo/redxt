package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
)

func TestClusterIdentityRouteRequiresClusterAPIKeyAndReturnsProcessIdentity(t *testing.T) {
	key := strings.Repeat("k", 64)
	t.Setenv("CLUSTER_API_KEY", key)
	h, _, _ := newTestHandler(t, nil)
	configDir := t.TempDir()
	cfg, err := config.Load(paths.Paths{Config: configDir, ConfigFile: filepath.Join(configDir, "server.yml"), Data: configDir})
	if err != nil {
		t.Fatalf("load transient cluster environment: %v", err)
	}
	h.config = cfg
	path := h.config.APIBasePath() + "/server/cluster/identity"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	unauthorized := httptest.NewRecorder()
	h.API(nil).ServeHTTP(unauthorized, request)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated identity request = %d, %s", unauthorized.Code, unauthorized.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 64))
	wrongKey := httptest.NewRecorder()
	h.API(nil).ServeHTTP(wrongKey, request)
	if wrongKey.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-key identity request = %d, %s", wrongKey.Code, wrongKey.Body.String())
	}
	h.config.Server.Token = strings.Repeat("s", 64)
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+h.config.Server.Token)
	operatorToken := httptest.NewRecorder()
	h.API(nil).ServeHTTP(operatorToken, request)
	if operatorToken.Code != http.StatusUnauthorized {
		t.Fatalf("operator-token identity request = %d, %s", operatorToken.Code, operatorToken.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	h.API(nil).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("authorized identity request = %d, headers %v, body %s", response.Code, response.Header(), response.Body.String())
	}
	var envelope struct {
		Data struct {
			InstanceID string  `json:"instance_id"`
			NodeID     string  `json:"node_id"`
			ClusterID  *string `json:"cluster_id"`
			Role       string  `json:"role"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode identity response: %v", err)
	}
	if len(envelope.Data.InstanceID) != 32 || envelope.Data.Role != "standalone" || envelope.Data.ClusterID != nil {
		t.Fatalf("identity response = %+v", envelope.Data)
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+key)
	repeated := httptest.NewRecorder()
	h.API(nil).ServeHTTP(repeated, request)
	var second struct {
		Data struct {
			InstanceID string `json:"instance_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(repeated.Body.Bytes(), &second); err != nil || second.Data.InstanceID != envelope.Data.InstanceID {
		t.Fatalf("process instance ID changed: first %q, second %q, error %v", envelope.Data.InstanceID, second.Data.InstanceID, err)
	}
	const expectedID = "0123456789abcdef0123456789abcdef"
	sharedHandler, err := New(Options{Service: h.svc, Config: h.config, ClusterInstanceID: expectedID})
	if err != nil {
		t.Fatalf("New with process instance ID: %v", err)
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+key)
	sharedResponse := httptest.NewRecorder()
	sharedHandler.API(nil).ServeHTTP(sharedResponse, request)
	if err := json.Unmarshal(sharedResponse.Body.Bytes(), &second); sharedResponse.Code != http.StatusOK || err != nil || second.Data.InstanceID != expectedID {
		t.Fatalf("identity response did not use process instance ID: %d %s", sharedResponse.Code, sharedResponse.Body.String())
	}
}

func TestClusterIdentityRouteUsesTransientKeyUntilClusterKeyIsInitialized(t *testing.T) {
	key := strings.Repeat("t", 64)
	t.Setenv("CLUSTER_API_KEY", key)
	t.Setenv("CLUSTER_API_SERVER", "https://primary.example.test")
	h, _, _ := newTestHandler(t, nil)
	configDir := t.TempDir()
	cfg, err := config.Load(paths.Paths{Config: configDir, ConfigFile: filepath.Join(configDir, "server.yml"), Data: configDir})
	if err != nil {
		t.Fatalf("load transient cluster environment: %v", err)
	}
	h.config = cfg
	var stored int
	if err := h.svc.serverDB.QueryRow(`SELECT COUNT(*) FROM srv_cluster_state WHERE key = 'cluster.api_key_hash'`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("cluster key unexpectedly stored: rows=%d, error=%v", stored, err)
	}
	path := h.config.APIBasePath() + "/server/cluster/identity"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	h.API(nil).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("transient cluster key identity request = %d, %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 64))
	response = httptest.NewRecorder()
	h.API(nil).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong transient key identity request = %d, %s", response.Code, response.Body.String())
	}
}
