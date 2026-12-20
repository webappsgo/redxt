package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func makeAgentDNSZonePolicy(t *testing.T, agentID string, zoneID int64, zoneName, secretContext string) (string, json.RawMessage) {
	t.Helper()
	privateKey, _, err := security.GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("c2VjcmV0")
	envelope, err := security.EncryptAgentSecret(mustAgentPublicKey(t, privateKey), secretContext, secret)
	clear(secret)
	if err != nil {
		t.Fatal(err)
	}
	assignment := AgentDNSZoneAssignment{
		ZoneID: zoneID, ZoneName: zoneName, Primaries: []string{"192.0.2.53:53"},
		RefreshSecond: 3600, RetrySecond: 600, ExpireSecond: 86400,
		TransferKey: AgentDNSZoneTransferKey{Name: "transfer.example.test.", Algorithm: "hmac-sha256", Secret: envelope},
	}
	body, err := json.Marshal(agentDNSZonePolicy{Assignments: &[]AgentDNSZoneAssignment{assignment}})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(privateKey), body
}

func mustAgentPublicKey(t *testing.T, privateKey []byte) []byte {
	t.Helper()
	publicKey, err := security.AgentEncryptionPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey
}

func TestDecodeAgentDNSZonePolicyAuthenticatesEncryptedSecret(t *testing.T) {
	agentID := "agent-1"
	privateKey, body := makeAgentDNSZonePolicy(t, agentID, 9, "example.test.", agentDNSZoneSecretContext(agentID, 9, "example.test."))
	assignments, err := decodeAgentDNSZonePolicy(body, agentID, privateKey)
	if err != nil {
		t.Fatalf("decode DNS zone policy: %v", err)
	}
	if len(assignments) != 1 || assignments[0].ZoneID != 9 || assignments[0].ZoneName != "example.test." {
		t.Fatalf("decoded assignments = %#v", assignments)
	}
	key, err := base64.RawURLEncoding.DecodeString(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := security.DecryptAgentSecret(key, agentDNSZoneSecretContext(agentID, 9, "example.test."), assignments[0].TransferKey.Secret)
	if err != nil || string(decrypted) != "c2VjcmV0" {
		t.Fatalf("decrypted transfer secret = %q, error = %v", decrypted, err)
	}
	clear(decrypted)
}

func TestDecodeAgentDNSZonePolicyRejectsInvalidBodies(t *testing.T) {
	agentID := "agent-1"
	privateKey, valid := makeAgentDNSZonePolicy(t, agentID, 9, "example.test.", agentDNSZoneSecretContext(agentID, 9, "example.test."))
	var object map[string]json.RawMessage
	if err := json.Unmarshal(valid, &object); err != nil {
		t.Fatal(err)
	}
	var assignments []AgentDNSZoneAssignment
	if err := json.Unmarshal(object["assignments"], &assignments); err != nil {
		t.Fatal(err)
	}
	assignments[0].ZoneName = "Example.test."
	unknownName, _ := json.Marshal(map[string]any{"assignments": assignments, "command": "not-allowed"})
	wrongContextKey, wrongContextBody := makeAgentDNSZonePolicy(t, agentID, 9, "example.test.", "other-context")
	duplicateBody, _ := json.Marshal(agentDNSZonePolicy{Assignments: &[]AgentDNSZoneAssignment{assignments[0], assignments[0]}})
	nullList := json.RawMessage(`{"assignments":null}`)
	tests := []struct {
		name string
		body json.RawMessage
		key  string
	}{
		{name: "unknown field", body: unknownName, key: privateKey},
		{name: "noncanonical name", body: mustAgentDNSBody(t, assignments), key: privateKey},
		{name: "wrong secret context", body: wrongContextBody, key: wrongContextKey},
		{name: "duplicate zone", body: duplicateBody, key: privateKey},
		{name: "null assignment list", body: nullList, key: privateKey},
		{name: "trailing data", body: append(append([]byte(nil), valid...), []byte(` {}`)...), key: privateKey},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decodeAgentDNSZonePolicy(test.body, agentID, test.key); err == nil {
				t.Fatal("decodeAgentDNSZonePolicy accepted invalid input")
			}
		})
	}
}

func mustAgentDNSBody(t *testing.T, assignments []AgentDNSZoneAssignment) json.RawMessage {
	t.Helper()
	body, err := json.Marshal(agentDNSZonePolicy{Assignments: &assignments})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestApplyAgentDNSZonePolicyPersistsOnlyEncryptedSecret(t *testing.T) {
	agentID := "agent-1"
	privateKey, body := makeAgentDNSZonePolicy(t, agentID, 9, "example.test.", agentDNSZoneSecretContext(agentID, 9, "example.test."))
	cfg := DefaultConfig()
	cfg.Identity.AgentID = agentID
	cfg.Auth.InstructionPrivateKey = privateKey
	path := filepath.Join(t.TempDir(), "agent.yml")
	payload := agentPolicyPayload{Sequence: 7, Type: "dns.zone_assignment", Body: body}
	if err := applyAgentPolicyInstruction(cfg, "trusted-key", payload, path); err != nil {
		t.Fatalf("apply DNS zone assignment: %v", err)
	}
	if cfg.LastPolicySequence != 7 || len(cfg.DNSZones) != 1 {
		t.Fatalf("updated policy state: sequence=%d zones=%#v", cfg.LastPolicySequence, cfg.DNSZones)
	}
	loaded, err := LoadConfig(path)
	if err != nil || loaded.LastPolicySequence != 7 || len(loaded.DNSZones) != 1 {
		t.Fatalf("persisted DNS zone policy: config=%#v error=%v", loaded, err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "c2VjcmV0") || !strings.Contains(string(encoded), "ephemeral_public_key:") {
		t.Fatal("agent.yml did not preserve only the encrypted TSIG secret")
	}
	removeBody := json.RawMessage(`{"assignments":[]}`)
	if err := applyAgentPolicyInstruction(cfg, "trusted-key", agentPolicyPayload{Sequence: 8, Type: "dns.zone_assignment", Body: removeBody}, path); err != nil {
		t.Fatalf("apply empty DNS zone assignment: %v", err)
	}
	loaded, err = LoadConfig(path)
	if err != nil || len(loaded.DNSZones) != 0 || loaded.LastPolicySequence != 8 {
		t.Fatalf("empty replacement was not persisted: config=%#v error=%v", loaded, err)
	}
}
