package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/security"
)

func TestAgentConnectedMessageIsLocalized(t *testing.T) {
	got := agentConnectedMessage("es", "https://agent.example.test", "edge-01")
	want := "Agente conectado a https://agent.example.test como edge-01"
	if got != want {
		t.Fatalf("agentConnectedMessage = %q, want %q", got, want)
	}
}

func TestAgentClusterStartupErrorsAreLocalized(t *testing.T) {
	if got, want := agentClusterDiscoveryWarning("es", errors.New("offline")), "Advertencia: no se pudo descubrir el clúster del agente: offline"; got != want {
		t.Errorf("cluster warning = %q, want %q", got, want)
	}
	if got, want := agentRegistrationFailoverError("es", errors.New("register failed"), errors.New("failover failed")), "Error: falló el registro del agente (register failed); también falló la conmutación por error: failover failed"; got != want {
		t.Errorf("registration failover error = %q, want %q", got, want)
	}
	if got, want := agentRegistrationRetryError("es", errors.New("retry failed")), "Error: falló el reintento de registro del agente: retry failed"; got != want {
		t.Errorf("registration retry error = %q, want %q", got, want)
	}
}

func TestAgentRuntimeDiagnosticsAreLocalized(t *testing.T) {
	tests := []struct {
		key  string
		want string
	}{
		{key: "runtime_warning", want: "Advertencia: socket unavailable"},
		{key: "report_status_save_warning", want: "Advertencia: no se pudo guardar el estado del informe del agente: socket unavailable"},
		{key: "metric_collect_warning", want: "Advertencia: no se pudieron recopilar las métricas del sistema: socket unavailable"},
		{key: "metric_buffer_persist_warning", want: "Advertencia: no se pudo guardar el búfer de métricas sin conexión: socket unavailable"},
		{key: "metric_buffer_send_warning", want: "Advertencia: no se pudieron enviar las métricas almacenadas: socket unavailable"},
		{key: "metric_buffer_update_error", want: "Error: no se pudo actualizar el búfer de métricas sin conexión: socket unavailable"},
		{key: "runtime_status_save_warning", want: "Advertencia: no se pudo guardar el estado del agente: socket unavailable"},
		{key: "relay_primary_refresh_warning", want: "Advertencia: no se pudo actualizar el servidor principal del relé DHCP: socket unavailable"},
		{key: "relay_assignments_refresh_warning", want: "Advertencia: no se pudieron actualizar las asignaciones del relé DHCP: socket unavailable"},
		{key: "relay_listener_start_warning", want: "Advertencia: no se pudo iniciar el receptor DHCP: socket unavailable"},
		{key: "health_listener_start_warning", want: "Advertencia: no se pudo iniciar el receptor HTTP de estado del agente: socket unavailable"},
		{key: "dns_listener_failed_warning", want: "Advertencia: falló el receptor DNS del agente: socket unavailable"},
		{key: "policy_poll_warning", want: "Advertencia: falló la consulta de directivas del agente: socket unavailable"},
		{key: "metric_buffer_open_error", want: "Error: no se pudo abrir el búfer de métricas sin conexión: socket unavailable"},
	}
	for _, test := range tests {
		if got := agentRuntimeDiagnostic("es", test.key, errors.New("socket unavailable")); got != test.want {
			t.Errorf("agentRuntimeDiagnostic(%q) = %q, want %q", test.key, got, test.want)
		}
	}
	if got, want := agentInvalidDurationDiagnostic("es", "health.interval"), "Error: health.interval debe ser una duración positiva"; got != want {
		t.Errorf("agentInvalidDurationDiagnostic() = %q, want %q", got, want)
	}
	if got, want := agentRuntimeZoneDiagnostic("es", 42, errors.New("refresh failed")), "Advertencia: no se pudo actualizar la zona DNS notificada 42: refresh failed"; got != want {
		t.Errorf("agentRuntimeZoneDiagnostic() = %q, want %q", got, want)
	}
}

func TestTestAgentLocalizesInvalidCollectionInterval(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Collection.Interval = "invalid"
	client := NewHTTPClient("https://agent.example.test", "agent-token")
	var output, errOutput bytes.Buffer

	if code := testAgent(context.Background(), client, cfg, "de", &output, &errOutput); code != 1 {
		t.Fatalf("testAgent() = %d, want 1", code)
	}
	if got, want := errOutput.String(), "Fehler: collection.interval muss eine positive Dauer sein\n"; got != want {
		t.Fatalf("testAgent error = %q, want %q", got, want)
	}
}

func TestRunAgentLocalizesStartupConfigurationErrors(t *testing.T) {
	tests := []struct {
		name       string
		serverURL  string
		token      string
		serverTTL  string
		collectTTL string
		want       string
	}{
		{name: "missing server", token: "agent-token", serverTTL: "30s", collectTTL: "60s", want: "no hay un servidor configurado"},
		{name: "missing token", serverURL: "https://example.test", serverTTL: "30s", collectTTL: "60s", want: "no hay un token de agente configurado"},
		{name: "invalid timeout", serverURL: "https://example.test", token: "agent-token", serverTTL: "invalid", collectTTL: "60s", want: "valor de server.timeout no válido"},
		{name: "invalid collection interval", serverURL: "https://example.test", token: "agent-token", serverTTL: "30s", collectTTL: "0s", want: "collection.interval debe ser una duración positiva"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.Timeout = test.serverTTL
			cfg.Collection.Interval = test.collectTTL
			var errOutput bytes.Buffer
			code := runAgent(context.Background(), NewHTTPClient(test.serverURL, test.token), cfg,
				mode.State{}, "es", nil, t.TempDir(), t.TempDir(), agentDHCPRelaySockets{}, nil, io.Discard, &errOutput)
			if code != 1 {
				t.Fatalf("runAgent exit = %d, want 1; output: %s", code, errOutput.String())
			}
			if !strings.Contains(errOutput.String(), test.want) {
				t.Fatalf("runAgent output %q does not contain translated text %q", errOutput.String(), test.want)
			}
		})
	}
}

func TestRegisterAgentSendsContractAndPersistsConfig(t *testing.T) {
	version.Set("1.2.3", "abc1234", "0", "redxt.us")
	privateKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, kid, err := security.AgentSigningPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	registrationData, err := json.Marshal(map[string]any{"agent_id": "id", "name": "edge-01", "scope": "admin", "signing_key": map[string]string{
		"kid": kid, "public_key": base64.RawURLEncoding.EncodeToString(publicKey),
	}})
	if err != nil {
		t.Fatal(err)
	}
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
		_, _ = w.Write(append(append([]byte(`{"ok":true,"data":`), registrationData...), '}'))
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.Identity.Hostname = "edge-01.example.test"
	cfg.Identity.Tags = []string{"dns"}
	cfg.Collection.Interval = "45s"
	path := filepath.Join(t.TempDir(), "agent.yml")
	err = registerAgent(context.Background(), NewHTTPClient(srv.URL, "adm_agent-token"), cfg, path)
	if err != nil {
		t.Fatalf("registerAgent: %v", err)
	}
	if gotPath != "/api/v1/server/administration/agents/register" {
		t.Errorf("registration path = %q", gotPath)
	}
	if gotToken != "Bearer adm_agent-token" {
		t.Errorf("authorization = %q", gotToken)
	}
	if gotBody["hostname"] != "edge-01.example.test" || gotBody["os"] != runtime.GOOS || gotBody["arch"] != runtime.GOARCH || gotBody["version"] != "1.2.3" || gotBody["interval_seconds"] != float64(45) {
		t.Errorf("registration body = %#v", gotBody)
	}
	if cfg.Identity.DisplayName != "edge-01" || cfg.Identity.AgentID != "id" || cfg.Auth.Token != "adm_agent-token" || cfg.Server.Primary != srv.URL {
		t.Errorf("updated config = %+v", cfg)
	}
	loaded, err := LoadConfig(path)
	if err != nil || loaded.Auth.Token != "adm_agent-token" || loaded.Server.Primary != srv.URL {
		t.Fatalf("persisted config = %+v, error = %v", loaded, err)
	}
	if loaded.Auth.TrustedSigningKeys[kid] != base64.RawURLEncoding.EncodeToString(publicKey) {
		t.Fatal("registration did not persist the pinned server signing key")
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
	if err := registerAgent(context.Background(), NewHTTPClient(srv.URL, "adm_agent-token"), cfg, path); err != nil {
		t.Fatalf("register existing agent: %v", err)
	}
	if requests != 2 {
		t.Errorf("request count = %d, want register conflict and heartbeat confirmation", requests)
	}
}

func TestPollAgentPolicyUsesSequenceAndRejectsUndeclaredInstructions(t *testing.T) {
	var requestPath, authorization string
	privateKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, kid, err := security.AgentSigningPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.RequestURI()
		authorization = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Redxt-Agent-Signing-Key-ID", kid)
		w.Header().Set("X-Redxt-Agent-Signing-Public-Key", encodedPublicKey)
		_, _ = w.Write([]byte(`{"ok":true,"data":[]}`))
	}))
	defer srv.Close()
	cfg := DefaultConfig()
	cfg.Auth.TrustedSigningKeys = map[string]string{kid: encodedPublicKey}
	client := NewHTTPClient(srv.URL, "adm_agent-token")
	cfg.Identity.AgentID = "agent-1"
	instructions, err := pollAgentPolicy(context.Background(), client, cfg, filepath.Join(t.TempDir(), "agent.yml"), 42)
	if err != nil || len(instructions) != 0 {
		t.Fatalf("pollAgentPolicy() = %#v, %v", instructions, err)
	}
	if requestPath != "/api/v1/server/administration/agents/policy?after_seq=42" || authorization != "Bearer adm_agent-token" {
		t.Fatalf("policy request = %q with %q", requestPath, authorization)
	}

	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Redxt-Agent-Signing-Key-ID", kid)
		w.Header().Set("X-Redxt-Agent-Signing-Public-Key", encodedPublicKey)
		_, _ = w.Write([]byte(`{"ok":true,"data":[{}]}`))
	})
	if _, err := pollAgentPolicy(context.Background(), client, cfg, filepath.Join(t.TempDir(), "agent.yml"), 42); err == nil {
		t.Fatal("pollAgentPolicy accepted an instruction absent from IDEA.md")
	}
}

func TestAgentInstructionPrivateKeyIsStableAndHeartbeatReportsItsPublicKey(t *testing.T) {
	cfg := DefaultConfig()
	privateKey, err := agentInstructionPrivateKey(cfg)
	if err != nil {
		t.Fatalf("agentInstructionPrivateKey: %v", err)
	}
	encodedPrivateKey := cfg.Auth.InstructionPrivateKey
	publicKey, err := security.AgentEncryptionPublicKey(privateKey)
	if err != nil {
		t.Fatalf("AgentEncryptionPublicKey: %v", err)
	}
	if encodedPrivateKey == "" || len(publicKey) != 32 {
		t.Fatalf("agent encryption key state = private %t, public length %d", encodedPrivateKey != "", len(publicKey))
	}

	payload := heartbeatPayloadWithPublicAddresses(cfg, time.Minute, 1, "", "", nil)
	if got := payload["instruction_public_key"]; got != base64.RawURLEncoding.EncodeToString(publicKey) {
		t.Fatalf("heartbeat instruction public key = %v", got)
	}
	reloadedPrivateKey, err := agentInstructionPrivateKey(cfg)
	if err != nil || !bytes.Equal(reloadedPrivateKey, privateKey) || cfg.Auth.InstructionPrivateKey != encodedPrivateKey {
		t.Fatalf("agent encryption key changed on reload: error=%v", err)
	}
}

func TestPollAgentPolicyAppliesSignedKeyRolloverAndRejectsReplay(t *testing.T) {
	oldPrivate, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	oldPublic, oldID, err := security.AgentSigningPublicKey(oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	newPrivate, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newID, err := security.AgentSigningPublicKey(newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	encodedOld := base64.RawURLEncoding.EncodeToString(oldPublic)
	encodedNew := base64.RawURLEncoding.EncodeToString(newPublic)
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := json.Marshal(agentPolicyPayload{
		AgentID: "agent-1", Sequence: 1, IssuedAt: now.Format(time.RFC3339),
		ExpiresAt: now.Add(2 * time.Minute).Format(time.RFC3339), Type: "key_rollover",
		Body: json.RawMessage(`{"kid":"` + newID + `","public_key":"` + encodedNew + `"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := security.SignAgentInstruction(oldPrivate, payload)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal([]security.SignedAgentInstruction{signed})
	if err != nil {
		t.Fatal(err)
	}
	revokePayload, err := json.Marshal(agentPolicyPayload{
		AgentID: "agent-1", Sequence: 2, IssuedAt: now.Format(time.RFC3339),
		ExpiresAt: now.Add(2 * time.Minute).Format(time.RFC3339), Type: "key_revoke",
		Body: json.RawMessage(`{"kid":"` + oldID + `"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	revokeInstruction, err := security.SignAgentInstruction(newPrivate, revokePayload)
	if err != nil {
		t.Fatal(err)
	}
	revokeData, err := json.Marshal([]security.SignedAgentInstruction{revokeInstruction})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Redxt-Agent-Signing-Key-ID", newID)
		w.Header().Set("X-Redxt-Agent-Signing-Public-Key", encodedNew)
		w.Header().Set("Content-Type", "application/json")
		responseData := data
		if strings.Contains(r.URL.RawQuery, "after_seq=1") {
			responseData = revokeData
		}
		_, _ = w.Write(append(append([]byte(`{"ok":true,"data":`), responseData...), '}'))
	}))
	defer srv.Close()
	cfg := DefaultConfig()
	cfg.Identity.AgentID = "agent-1"
	cfg.Auth.TrustedSigningKeys = map[string]string{oldID: encodedOld}
	path := filepath.Join(t.TempDir(), "agent.yml")
	client := NewHTTPClient(srv.URL, "adm_agent-token")
	if _, err := pollAgentPolicy(context.Background(), client, cfg, path, 0); err != nil {
		t.Fatalf("apply signed rollover: %v", err)
	}
	if cfg.LastPolicySequence != 1 || cfg.Auth.TrustedSigningKeys[newID] != encodedNew || cfg.Auth.TrustedSigningKeys[oldID] != encodedOld {
		t.Fatalf("policy state was not updated: seq=%d keys=%v", cfg.LastPolicySequence, cfg.Auth.TrustedSigningKeys)
	}
	loaded, err := LoadConfig(path)
	if err != nil || loaded.LastPolicySequence != 1 || loaded.Auth.TrustedSigningKeys[newID] != encodedNew {
		t.Fatalf("persisted policy state = %+v, error=%v", loaded, err)
	}
	if _, err := pollAgentPolicy(context.Background(), client, cfg, path, 1); err != nil {
		t.Fatalf("apply signed key revocation: %v", err)
	}
	if cfg.LastPolicySequence != 2 || cfg.Auth.TrustedSigningKeys[oldID] != "" || cfg.Auth.TrustedSigningKeys[newID] != encodedNew {
		t.Fatalf("key revocation state = seq %d keys %v", cfg.LastPolicySequence, cfg.Auth.TrustedSigningKeys)
	}
	if _, err := pollAgentPolicy(context.Background(), client, cfg, path, 1); err == nil {
		t.Fatal("replayed signed instruction was accepted")
	}
}

func TestPollAgentPolicyRejectsInvalidInstructionsWithoutStateChanges(t *testing.T) {
	privateKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, kid, err := security.AgentSigningPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
	tests := []struct {
		name           string
		mutatePayload  func(*agentPolicyPayload)
		mutateEnvelope func(*security.SignedAgentInstruction)
	}{
		{name: "wrong agent", mutatePayload: func(p *agentPolicyPayload) { p.AgentID = "other" }},
		{name: "expired", mutatePayload: func(p *agentPolicyPayload) {
			p.IssuedAt = time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339)
			p.ExpiresAt = time.Now().UTC().Add(-8 * time.Minute).Format(time.RFC3339)
		}},
		{name: "repeated sequence", mutatePayload: func(p *agentPolicyPayload) { p.Sequence = 2 }},
		{name: "unknown type", mutatePayload: func(p *agentPolicyPayload) { p.Type = "unknown" }},
		{name: "invalid body", mutatePayload: func(p *agentPolicyPayload) {
			p.Type = "key_rollover"
			p.Body = json.RawMessage(`{"kid":"bad","public_key":"bad","unknown":true}`)
		}},
		{name: "tampered payload", mutateEnvelope: func(signed *security.SignedAgentInstruction) {
			signed.Payload = base64.RawURLEncoding.EncodeToString([]byte(`{"agent_id":"other"}`))
		}},
		{name: "wrong key ID", mutateEnvelope: func(signed *security.SignedAgentInstruction) { signed.KeyID = "0000000000000000" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			payload := agentPolicyPayload{
				AgentID: "agent-1", Sequence: 3, IssuedAt: now.Format(time.RFC3339),
				ExpiresAt: now.Add(2 * time.Minute).Format(time.RFC3339), Type: "key_revoke",
				Body: json.RawMessage(`{"kid":"another-key"}`),
			}
			if test.mutatePayload != nil {
				test.mutatePayload(&payload)
			}
			payloadBytes, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := security.SignAgentInstruction(privateKey, payloadBytes)
			if err != nil {
				t.Fatal(err)
			}
			if test.mutateEnvelope != nil {
				test.mutateEnvelope(&signed)
			}
			data, err := json.Marshal([]security.SignedAgentInstruction{signed})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Redxt-Agent-Signing-Key-ID", kid)
				w.Header().Set("X-Redxt-Agent-Signing-Public-Key", encodedPublicKey)
				_, _ = w.Write(append(append([]byte(`{"ok":true,"data":`), data...), '}'))
			}))
			defer srv.Close()
			cfg := DefaultConfig()
			cfg.Identity.AgentID = "agent-1"
			cfg.LastPolicySequence = 2
			cfg.Auth.TrustedSigningKeys = map[string]string{kid: encodedPublicKey}
			path := filepath.Join(t.TempDir(), "agent.yml")
			if _, err := pollAgentPolicy(context.Background(), NewHTTPClient(srv.URL, "adm_agent-token"), cfg, path, 2); err == nil {
				t.Fatal("invalid instruction was accepted")
			}
			if cfg.LastPolicySequence != 2 || len(cfg.Auth.TrustedSigningKeys) != 1 || cfg.Auth.TrustedSigningKeys[kid] != encodedPublicKey {
				t.Fatalf("rejected instruction changed state: sequence=%d keys=%v", cfg.LastPolicySequence, cfg.Auth.TrustedSigningKeys)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("rejected instruction persisted policy state: stat err=%v", err)
			}
		})
	}
}

func TestAgentAPIBaseRejectsInvalidAdminPath(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.AdminPath = "../admin"
	if _, err := agentAPIBase(cfg, "adm_test"); err == nil {
		t.Fatal("agentAPIBase accepted a path traversal segment")
	}
}

func TestAgentAPIBaseRoutesByTokenScope(t *testing.T) {
	cfg := DefaultConfig()
	tests := []struct {
		name, token, org, want string
		wantErr                bool
	}{
		{name: "admin", token: "adm_test", want: "/api/v1/server/administration/agents"},
		{name: "user", token: "usr_test", want: "/api/v1/users/agents"},
		{name: "organization", token: "org_test", org: "acme-team", want: "/api/v1/orgs/acme-team/agents"},
		{name: "organization missing slug", token: "org_test", wantErr: true},
		{name: "organization invalid slug", token: "org_test", org: "../admin", wantErr: true},
		{name: "unknown", token: "bad_test", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg.Auth.Org = tt.org
			got, err := agentAPIBase(cfg, tt.token)
			if (err != nil) != tt.wantErr {
				t.Fatalf("agentAPIBase() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Fatalf("agentAPIBase() = %q, want %q", got, tt.want)
			}
		})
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
	if client.BaseURL != srv.URL || cfg.Server.Primary != "" {
		t.Fatalf("primary = %q, client = %q", cfg.Server.Primary, client.BaseURL)
	}
	if len(cfg.Server.Cluster) != 2 || cfg.Server.Cluster[0] != "https://primary.example.test" || cfg.Server.Cluster[1] != "https://secondary.example.test" {
		t.Fatalf("cluster nodes = %#v", cfg.Server.Cluster)
	}
	loaded, err := LoadConfig(path)
	if err != nil || loaded.Server.Primary != "" || len(loaded.Server.Cluster) != 2 {
		t.Fatalf("persisted cluster = %+v, error = %v", loaded, err)
	}
}

func TestRefreshAgentClusterWithFailoverSwitchesToHealthyNode(t *testing.T) {
	var serverURL string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("health path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"healthy","cluster":{"primary":%q,"nodes":[%q]}}`, serverURL, serverURL)
	}))
	defer server.Close()
	serverURL = server.URL

	cfg := DefaultConfig()
	cfg.Server.Primary = "https://127.0.0.1:1"
	cfg.Server.Cluster = []string{serverURL}
	cfg.Server.ReconnectDelay = "1ms"
	cfg.Server.RetryDelay = "1ms"
	cfg.Server.Retry = 1
	client := NewHTTPClient(cfg.Server.Primary, "agent-token")
	client.client = server.Client()
	configPath := filepath.Join(t.TempDir(), "agent.yml")

	if err := refreshAgentClusterWithFailover(context.Background(), client, cfg, configPath); err != nil {
		t.Fatalf("refreshAgentClusterWithFailover: %v", err)
	}
	if client.BaseURL != serverURL || cfg.Server.Primary != serverURL || len(cfg.Server.Cluster) != 1 || cfg.Server.Cluster[0] != serverURL {
		t.Fatalf("failover state: client=%q primary=%q cluster=%#v", client.BaseURL, cfg.Server.Primary, cfg.Server.Cluster)
	}
	loaded, err := LoadConfig(configPath)
	if err != nil || loaded.Server.Primary != serverURL {
		t.Fatalf("persisted failover primary = %q, error %v", loaded.Server.Primary, err)
	}
}

func TestHeartbeatPayloadReportsRequiredMinimumVersion(t *testing.T) {
	privateKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, kid, err := security.AgentSigningPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.Auth.TrustedSigningKeys = map[string]string{kid: base64.RawURLEncoding.EncodeToString(publicKey)}
	payload := heartbeatPayload(cfg, 30*time.Second, 15, "1.2.0", "1.1.0")
	if payload["update_available"] != "1.2.0" || payload["update_required"] != "1.1.0" {
		t.Fatalf("heartbeat update fields = %#v", payload)
	}
	if payload["policy_state"] != "ok" {
		t.Fatalf("heartbeat policy state = %#v, want ok", payload["policy_state"])
	}
	if got := heartbeatPayload(&Config{}, 30*time.Second, 15, "", "")["policy_state"]; got != "key_unknown" {
		t.Fatalf("empty trusted keys policy state = %#v, want key_unknown", got)
	}
}
