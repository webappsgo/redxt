package security

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestAgentSigningKeyGenerationAndPublicKey(t *testing.T) {
	privateKey, err := GenerateAgentSigningKey()
	if err != nil {
		t.Fatalf("GenerateAgentSigningKey: %v", err)
	}
	publicKey, kid, err := AgentSigningPublicKey(privateKey)
	if err != nil {
		t.Fatalf("AgentSigningPublicKey: %v", err)
	}
	if len(publicKey) != ed25519.PublicKeySize || len(kid) != 16 || kid != AgentSigningKeyID(publicKey) {
		t.Fatalf("public key metadata = length %d, kid %q", len(publicKey), kid)
	}
	decoded, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		t.Fatalf("generated private key is invalid: length=%d error=%v", len(decoded), err)
	}
}

func TestAgentSigningPublicKeyRejectsInvalidPrivateKey(t *testing.T) {
	for _, value := range []string{"", "not-base64", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, _, err := AgentSigningPublicKey(value); err != ErrInvalidAgentSigningKey {
			t.Errorf("AgentSigningPublicKey(%q) error = %v, want ErrInvalidAgentSigningKey", value, err)
		}
	}
}

func TestSignedAgentInstructionVerification(t *testing.T) {
	privateKey, err := GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, kid, err := AgentSigningPublicKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"agent_id":"agent-1","seq":1,"type":"key_revoke"}`)
	instruction, err := SignAgentInstruction(privateKey, payload)
	if err != nil {
		t.Fatalf("SignAgentInstruction: %v", err)
	}
	decoded, err := VerifyAgentInstruction(instruction, map[string]string{kid: base64.RawURLEncoding.EncodeToString(publicKey)})
	if err != nil || string(decoded) != string(payload) {
		t.Fatalf("VerifyAgentInstruction = %s, %v", decoded, err)
	}
	encoded, err := json.Marshal(instruction)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &instruction); err != nil {
		t.Fatal(err)
	}
	instruction.Payload = base64.RawURLEncoding.EncodeToString([]byte(`{"agent_id":"other"}`))
	if _, err := VerifyAgentInstruction(instruction, map[string]string{kid: base64.RawURLEncoding.EncodeToString(publicKey)}); err == nil {
		t.Fatal("tampered instruction payload verified")
	}
	if _, err := VerifyAgentInstruction(instruction, map[string]string{}); err == nil {
		t.Fatal("instruction with unknown key verified")
	}
}
