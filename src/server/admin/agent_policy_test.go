package admin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestAgentSigningKeyRolloverAndRevocationAreSeparateInstructions(t *testing.T) {
	ctx := context.Background()
	_, db := newTestService(t)
	for _, agent := range []struct {
		id     string
		status string
		token  int
	}{
		{id: "active-agent", status: "online", token: 101},
		{id: "offline-agent", status: "offline", token: 102},
		{id: "pending-agent", status: "pending", token: 103},
	} {
		if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
			`INSERT INTO agents (id, name, scope, token_id, status) VALUES (?, ?, 'admin', ?, ?)`,
			agent.id, agent.id, agent.token, agent.status); err != nil {
			t.Fatalf("insert %s: %v", agent.id, err)
		}
	}
	oldKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	oldPublic, oldKeyID, err := security.AgentSigningPublicKey(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newKeyID, err := security.AgentSigningPublicKey(newKey)
	if err != nil {
		t.Fatal(err)
	}
	rollover, err := BuildAgentSigningKeyRollover(ctx, db, oldKey, newKey)
	if err != nil || len(rollover) != 2 {
		t.Fatalf("BuildAgentSigningKeyRollover = %d batches, %v; want two enrolled agents", len(rollover), err)
	}
	if err := database.AppendAgentInstructionBatches(ctx, db, rollover); err != nil {
		t.Fatalf("append rollover instructions: %v", err)
	}
	for _, agentID := range []string{"active-agent", "offline-agent"} {
		instructions, err := database.ReadAgentInstructions(ctx, db, agentID, 0)
		if err != nil || len(instructions) != 1 {
			t.Fatalf("ReadAgentInstructions(%s) = %q, %v", agentID, instructions, err)
		}
		trusted := map[string]string{oldKeyID: encodeAgentPublicKey(oldPublic)}
		var envelope security.SignedAgentInstruction
		if err := json.Unmarshal(instructions[0], &envelope); err != nil {
			t.Fatalf("decode %s rollover: %v", agentID, err)
		}
		payloadBytes, err := security.VerifyAgentInstruction(envelope, trusted)
		if err != nil {
			t.Fatalf("verify %s rollover: %v", agentID, err)
		}
		var payload struct {
			AgentID   string          `json:"agent_id"`
			Sequence  uint64          `json:"seq"`
			Type      string          `json:"type"`
			ExpiresAt string          `json:"expires_at"`
			Body      json.RawMessage `json:"body"`
		}
		if err := json.Unmarshal(payloadBytes, &payload); err != nil {
			t.Fatalf("decode %s rollover payload: %v", agentID, err)
		}
		if payload.AgentID != agentID || payload.Sequence != 1 || payload.Type != "key_rollover" {
			t.Fatalf("%s rollover payload = %+v", agentID, payload)
		}
		expiresAt, err := time.Parse(time.RFC3339, payload.ExpiresAt)
		if err != nil || time.Until(expiresAt) < 29*24*time.Hour || time.Until(expiresAt) > 30*24*time.Hour {
			t.Fatalf("%s rollover expiry = %s, %v; want 30 days", agentID, payload.ExpiresAt, err)
		}
		var body map[string]string
		if err := json.Unmarshal(payload.Body, &body); err != nil {
			t.Fatalf("decode %s rollover body: %v", agentID, err)
		}
		if body["kid"] != newKeyID || body["public_key"] != encodeAgentPublicKey(newPublic) {
			t.Fatalf("rollover body = %v", body)
		}
	}
	revocation, err := BuildAgentSigningKeyRevocation(ctx, db, newKey, oldKeyID)
	if err != nil || len(revocation) != 2 {
		t.Fatalf("BuildAgentSigningKeyRevocation = %d batches, %v; want two enrolled agents", len(revocation), err)
	}
	if err := database.AppendAgentInstructionBatches(ctx, db, revocation); err != nil {
		t.Fatalf("append revocation instructions: %v", err)
	}
	for _, agentID := range []string{"active-agent", "offline-agent"} {
		instructions, err := database.ReadAgentInstructions(ctx, db, agentID, 0)
		if err != nil || len(instructions) != 2 {
			t.Fatalf("instructions after separate revocation for %s = %d, %v", agentID, len(instructions), err)
		}
		var envelope security.SignedAgentInstruction
		if err := json.Unmarshal(instructions[1], &envelope); err != nil {
			t.Fatalf("decode %s revocation: %v", agentID, err)
		}
		if envelope.KeyID != newKeyID {
			t.Fatalf("revocation signed by %s; want new key %s", envelope.KeyID, newKeyID)
		}
	}
	pending, err := database.ReadAgentInstructions(ctx, db, "pending-agent", 0)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending agent instructions = %q, %v; want none", pending, err)
	}
}

func encodeAgentPublicKey(public []byte) string {
	return base64.RawURLEncoding.EncodeToString(public)
}

func TestValidateAgentInstructionBodyDHCPRelayIsClosedAndBounded(t *testing.T) {
	valid := json.RawMessage(`{"assignments":[{"scope_id":7,"family":"ipv4","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"eth0"}]}`)
	if err := validateAgentInstructionBody("dhcp.relay", valid, "key-id"); err != nil {
		t.Fatalf("validateAgentInstructionBody accepted valid relay policy: %v", err)
	}
	for _, body := range []json.RawMessage{
		json.RawMessage(`{}`),
		json.RawMessage(`{"assignments":null}`),
		json.RawMessage(`{"assignments":[{"scope_id":7,"family":"ipv4","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"eth0","script":"bad"}]}`),
		json.RawMessage(`{"assignments":[{"scope_id":7,"family":"ipv6","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"eth0"}]}`),
		json.RawMessage(`{"assignments":[{"scope_id":7,"family":"ipv4","subnet":"192.168.2.1/24","site_id":"site-a","interface_name":"eth0"}]}`),
		json.RawMessage(`{"assignments":[{"scope_id":7,"family":"ipv4","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"eth0"},{"scope_id":7,"family":"ipv4","subnet":"192.168.2.0/24","site_id":"site-a","interface_name":"eth0"}]}`),
	} {
		if err := validateAgentInstructionBody("dhcp.relay", body, "key-id"); err == nil {
			t.Errorf("validateAgentInstructionBody accepted %s", body)
		}
	}
}

func TestValidateAgentInstructionBodyDNSZoneAssignment(t *testing.T) {
	_, publicKey, err := security.GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := security.EncryptAgentSecret(publicKey, "agent-1\x009\x00example.test.", []byte("c2VjcmV0"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(struct {
		Assignments []agentDNSZoneAssignment `json:"assignments"`
	}{Assignments: []agentDNSZoneAssignment{{
		ZoneID: 9, ZoneName: "example.test.", Primaries: []string{"192.0.2.53:53"},
		RefreshSecond: 3600, RetrySecond: 600, ExpireSecond: 86400,
		TransferKey: agentDNSZoneTransferKey{Name: "transfer.example.test.", Algorithm: "hmac-sha256", Secret: envelope},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAgentInstructionBody("dns.zone_assignment", body, "key-id"); err != nil {
		t.Fatalf("validateAgentInstructionBody rejected valid DNS assignment: %v", err)
	}
	for _, invalid := range []json.RawMessage{
		json.RawMessage(`{}`),
		json.RawMessage(`{"assignments":null}`),
		json.RawMessage(`{"assignments":[],"command":"bad"}`),
		json.RawMessage(`{"assignments":[{"zone_id":9,"zone_name":"Example.test.","primaries":["192.0.2.53:53"],"refresh_seconds":3600,"retry_seconds":600,"expire_seconds":86400,"transfer_key":{"name":"transfer.example.test.","algorithm":"hmac-sha256","secret":{"ephemeral_public_key":"bad","nonce":"bad","ciphertext":"bad"}}}]}`),
	} {
		if err := validateAgentInstructionBody("dns.zone_assignment", invalid, "key-id"); err == nil {
			t.Errorf("validateAgentInstructionBody accepted %s", invalid)
		}
	}
}

func TestQueueAgentInstructionsCommitsRelayPoliciesAtomically(t *testing.T) {
	ctx := context.Background()
	_, db := newTestService(t)
	for index, agentID := range []string{"agent-a", "agent-b"} {
		if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
			`INSERT INTO agents (id, name, scope, token_id, status) VALUES (?, ?, 'admin', ?, 'online')`,
			agentID, agentID, 101+index); err != nil {
			t.Fatalf("insert %s: %v", agentID, err)
		}
	}
	privateKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	validBody := json.RawMessage(`{"assignments":[]}`)
	requests := []AgentInstructionRequest{
		{AgentID: "agent-a", Type: "dhcp.relay", Body: validBody, ExpiresAt: time.Now().UTC().Add(time.Hour)},
		{AgentID: "agent-b", Type: "dhcp.relay", Body: json.RawMessage(`{"assignments":null}`), ExpiresAt: time.Now().UTC().Add(time.Hour)},
	}
	if err := QueueAgentInstructions(ctx, db, privateKey, requests); err == nil {
		t.Fatal("QueueAgentInstructions accepted an invalid member")
	}
	for _, agentID := range []string{"agent-a", "agent-b"} {
		instructions, err := database.ReadAgentInstructions(ctx, db, agentID, 0)
		if err != nil || len(instructions) != 0 {
			t.Fatalf("invalid batch left instructions for %s: %q, %v", agentID, instructions, err)
		}
	}
	requests[1].Body = validBody
	if err := QueueAgentInstructions(ctx, db, privateKey, requests); err != nil {
		t.Fatalf("QueueAgentInstructions valid batch: %v", err)
	}
	for _, agentID := range []string{"agent-a", "agent-b"} {
		instructions, err := database.ReadAgentInstructions(ctx, db, agentID, 0)
		if err != nil || len(instructions) != 1 {
			t.Fatalf("valid batch for %s = %q, %v", agentID, instructions, err)
		}
	}
}
