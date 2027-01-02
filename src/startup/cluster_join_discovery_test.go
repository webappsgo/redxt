package startup

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func identityTestServer(t *testing.T, id, role, primaryURL, joinURL, bearer string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/cluster/identity" {
			t.Errorf("identity request path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+bearer {
			t.Errorf("authorization = %q, want configured bearer", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": clusterIdentity{
			InstanceID: id, Role: role, PrimaryURL: primaryURL, JoinURL: joinURL,
		}})
	}))
	t.Cleanup(server.Close)
	return server
}

func TestResolveClusterPrimaryFollowsMemberToPrimary(t *testing.T) {
	const key = "cluster-key"
	var primary *httptest.Server
	primary = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/cluster/identity" || r.Header.Get("Authorization") != "Bearer "+key {
			t.Errorf("primary identity request = %s %s", r.Method, r.URL.String())
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": clusterIdentity{
			InstanceID: strings.Repeat("a", 32), Role: "primary", JoinURL: primary.URL + "/api/v1/server/administration/nodes/join",
		}})
	}))
	t.Cleanup(primary.Close)
	member := identityTestServer(t, strings.Repeat("b", 32), "member", primary.URL, "", key)
	got, self, err := resolveClusterPrimary(context.Background(), nil, member.URL, "/api/v1", key, strings.Repeat("c", 32))
	if err != nil {
		t.Fatalf("resolveClusterPrimary: %v", err)
	}
	if self || got.Role != "primary" || got.InstanceID != strings.Repeat("a", 32) || got.JoinURL != primary.URL+"/api/v1/server/administration/nodes/join" {
		t.Fatalf("resolved identity = %+v, self %v", got, self)
	}
}

func TestFetchClusterIdentityRetriesRateLimit(t *testing.T) {
	const key = "cluster-key"
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": clusterIdentity{
			InstanceID: strings.Repeat("a", 32), Role: "primary",
		}})
	}))
	defer server.Close()

	identity, err := fetchClusterIdentity(context.Background(), clusterJoinHTTPClient(), server.URL, "/api/v1", key)
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || identity.Role != "primary" {
		t.Fatalf("attempts = %d, identity = %#v", attempts, identity)
	}
}

func TestResolveClusterPrimaryDetectsSelfAndStandalone(t *testing.T) {
	const key = "cluster-key"
	instanceID := strings.Repeat("d", 32)
	self := identityTestServer(t, instanceID, "primary", "", "https://primary.example.test/api/v1/server/administration/nodes/join", key)
	identity, isSelf, err := resolveClusterPrimary(context.Background(), nil, self.URL, "/api/v1", key, instanceID)
	if err != nil || !isSelf || identity.InstanceID != instanceID {
		t.Fatalf("self identity = %+v, self %v, error %v", identity, isSelf, err)
	}
	standalone := identityTestServer(t, strings.Repeat("e", 32), "standalone", "", "", key)
	if _, _, err := resolveClusterPrimary(context.Background(), nil, standalone.URL, "/api/v1", key, instanceID); !errors.Is(err, errClusterIdentityStandalone) {
		t.Fatalf("standalone identity error = %v, want sentinel", err)
	}
}

func TestResolveClusterPrimaryEnforcesHopLimitAndRedirectPolicy(t *testing.T) {
	const key = "cluster-key"
	last := identityTestServer(t, strings.Repeat("f", 32), "member", "http://127.0.0.1:1", "", key)
	for i := 0; i < maxClusterPrimaryHops; i++ {
		last = identityTestServer(t, strings.Repeat("1", 32), "member", last.URL, "", key)
	}
	if _, _, err := resolveClusterPrimary(context.Background(), nil, last.URL, "/api/v1", key, strings.Repeat("2", 32)); err == nil || !strings.Contains(err.Error(), "three-primary-hop") {
		t.Fatalf("over-limit resolution error = %v", err)
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example.test", http.StatusFound)
	}))
	t.Cleanup(redirect.Close)
	if _, err := fetchClusterIdentity(context.Background(), clusterJoinHTTPClient(), redirect.URL, "/api/v1", key); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("redirect response error = %v", err)
	}
}

func TestRequestClusterBootstrapUsesClusterKeyAndDecryptsResponse(t *testing.T) {
	const key = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"
	const hostname = "node2.example.test"
	input := security.ClusterBootstrapInput{
		ClusterID: "cluster_0123456789abcdef0123456789abcdef", ClusterName: "Test Cluster",
		Database:      security.ClusterBootstrapDatabase{Driver: "postgres", Host: "db.example.test", Password: "database-secret"},
		Cache:         security.ClusterBootstrapCache{Type: "valkey", Host: "cache.example.test", Password: "cache-secret"},
		EncryptionKey: "shared-encryption-key", Secrets: map[string]string{
			"server.operator_token": "shared-token", "pgp_pub": "armored-public-key", "pgp_priv_enc": "installation-secret-encrypted-private-key",
		},
	}
	payload, err := security.EncryptClusterBootstrap(key, hostname, input)
	if err != nil {
		t.Fatalf("EncryptClusterBootstrap: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/server/administration/nodes/join" {
			t.Errorf("join request = %s %s", r.Method, r.URL.String())
		}
		if r.Header.Get("Authorization") != "Bearer "+key || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("join headers = %v", r.Header)
		}
		var request struct {
			Token    string `json:"token"`
			Version  string `json:"version"`
			Hostname string `json:"hostname"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode join request: %v", err)
		}
		if request.Token != "" || request.Version != "test-version" || request.Hostname != hostname {
			t.Errorf("join request body = %+v", request)
		}
		encoded, err := json.Marshal(map[string]any{"ok": true, "data": payload})
		if err != nil {
			t.Errorf("encode response: %v", err)
			return
		}
		if strings.Contains(string(encoded), "database-secret") || strings.Contains(string(encoded), "shared-encryption-key") || strings.Contains(string(encoded), "armored-public-key") || strings.Contains(string(encoded), "installation-secret-encrypted-private-key") {
			t.Error("bootstrap response exposed plaintext credentials")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encoded)
	}))
	t.Cleanup(server.Close)
	got, err := requestClusterBootstrap(context.Background(), nil, server.URL+"/api/v1/server/administration/nodes/join", key, "test-version", hostname)
	if err != nil {
		t.Fatalf("requestClusterBootstrap: %v", err)
	}
	if got.ClusterID != input.ClusterID || got.ClusterName != input.ClusterName || got.Database.Password != "database-secret" || got.Cache.Password != "cache-secret" || got.EncryptionKey != "shared-encryption-key" || got.Secrets["server.operator_token"] != "shared-token" || got.Secrets["pgp_pub"] != "armored-public-key" || got.Secrets["pgp_priv_enc"] != "installation-secret-encrypted-private-key" {
		t.Fatalf("decrypted bootstrap input = %+v", got)
	}
}
