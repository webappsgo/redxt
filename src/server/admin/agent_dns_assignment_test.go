package admin

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestSyncOrgAgentDNSZonePolicyQueuesEncryptedReplacementOnChange(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	var ownerID, orgID, zoneID int64
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&ownerID)
	}, `INSERT INTO users (username,email,password_hash) VALUES ('dns-agent-owner','dns-agent@example.test','test') RETURNING id`); err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&orgID)
	}, `INSERT INTO organizations (slug,name,owner_id) VALUES ('dns-agent-team','DNS Agent Team',?) RETURNING id`, ownerID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&zoneID)
	}, `INSERT INTO zones (org_id,name,kind,status,serial,primaries,refresh,retry,expire)
		VALUES (?,'example.test.','secondary','active',7,'["192.0.2.53:53"]',3600,600,86400) RETURNING id`, orgID); err != nil {
		t.Fatalf("insert secondary zone: %v", err)
	}
	encryptionKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher(encryptionKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSecurityKeyRing(security.NewKeyRing(cipher))
	storedSecret, err := cipher.EncryptString("c2VjcmV0")
	if err != nil {
		t.Fatal(err)
	}
	grants := `[{"zone":"example.test.","actions":["transfer"]}]`
	if _, err := svc.store.db.Exec(`INSERT INTO tsig_keys (org_id,name,algorithm,secret_encrypted,key_version,grants,deprecated)
		VALUES (?, 'transfer.example.test.', 'hmac-md5', ?, 1, ?, 1)`, orgID, storedSecret, grants); err != nil {
		t.Fatalf("insert TSIG key: %v", err)
	}
	agentPrivate, agentPublic, err := security.GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	encodedPublic := base64.RawURLEncoding.EncodeToString(agentPublic)
	if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite,
		`INSERT INTO agents (id,name,scope,owner_id,token_id,status,instruction_public_key,zone_scope,zone_ids)
		 VALUES ('dns-edge','dns-edge','org',?,71,'online',?,'selected',?)`,
		orgID, encodedPublic, mustJSONZoneIDs(t, zoneID)); err != nil {
		t.Fatalf("insert server agent: %v", err)
	}
	signingKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	agent := OrgAgent{ID: "dns-edge", ZoneScope: "selected", ZoneIDs: []int64{zoneID}}
	if err := svc.SyncOrgAgentDNSZonePolicy(ctx, orgID, agent, signingKey); err != nil {
		t.Fatalf("sync DNS zone policy: %v", err)
	}
	read := func(want int) [][]byte {
		t.Helper()
		instructions, err := database.ReadAgentInstructions(ctx, serverDB, agent.ID, 0)
		if err != nil || len(instructions) != want {
			t.Fatalf("read instructions = %d, %v; want %d", len(instructions), err, want)
		}
		return instructions
	}
	instructions := read(1)
	var signed security.SignedAgentInstruction
	if err := json.Unmarshal(instructions[0], &signed); err != nil {
		t.Fatal(err)
	}
	publicSigningKey, signingKeyID, err := security.AgentSigningPublicKey(signingKey)
	if err != nil {
		t.Fatal(err)
	}
	payloadBytes, err := security.VerifyAgentInstruction(signed, map[string]string{signingKeyID: base64.RawURLEncoding.EncodeToString(publicSigningKey)})
	if err != nil {
		t.Fatalf("verify signed zone assignment: %v", err)
	}
	var payload struct {
		Type string `json:"type"`
		Body struct {
			Assignments []agentDNSZoneAssignment `json:"assignments"`
		} `json:"body"`
	}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil || payload.Type != "dns.zone_assignment" || len(payload.Body.Assignments) != 1 {
		t.Fatalf("signed payload = %+v, error = %v", payload, err)
	}
	if strings.Contains(string(payloadBytes), "c2VjcmV0") {
		t.Fatal("signed instruction payload contains the plaintext TSIG secret")
	}
	decrypted, err := security.DecryptAgentSecret(agentPrivate,
		"wrong-agent\x00"+strconv.FormatInt(zoneID, 10)+"\x00example.test.", payload.Body.Assignments[0].TransferKey.Secret)
	if err == nil {
		clear(decrypted)
		t.Fatal("transfer-secret envelope accepted the wrong agent context")
	}
	decrypted, err = security.DecryptAgentSecret(agentPrivate, agentDNSZoneSecretContextForTest("dns-edge", zoneID), payload.Body.Assignments[0].TransferKey.Secret)
	if err != nil || string(decrypted) != "c2VjcmV0" {
		t.Fatalf("decrypt assigned transfer key = %q, %v", decrypted, err)
	}
	clear(decrypted)
	if err := svc.SyncOrgAgentDNSZonePolicy(ctx, orgID, agent, signingKey); err != nil {
		t.Fatalf("repeat unchanged DNS sync: %v", err)
	}
	read(1)
	if _, err := svc.store.db.Exec(`UPDATE zones SET serial=8 WHERE org_id=? AND id=?`, orgID, zoneID); err != nil {
		t.Fatal(err)
	}
	if err := svc.SyncOrgAgentDNSZonePolicy(ctx, orgID, agent, signingKey); err != nil {
		t.Fatalf("sync changed DNS zone: %v", err)
	}
	read(2)
	if _, err := svc.store.db.Exec(`UPDATE zones SET status='inactive' WHERE org_id=? AND id=?`, orgID, zoneID); err != nil {
		t.Fatal(err)
	}
	if err := svc.SyncOrgAgentDNSZonePolicy(ctx, orgID, agent, signingKey); err != nil {
		t.Fatalf("sync removed DNS zone: %v", err)
	}
	instructions = read(3)
	if err := json.Unmarshal(instructions[2], &signed); err != nil {
		t.Fatal(err)
	}
	payloadBytes, err = security.VerifyAgentInstruction(signed, map[string]string{signingKeyID: base64.RawURLEncoding.EncodeToString(publicSigningKey)})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil || len(payload.Body.Assignments) != 0 {
		t.Fatalf("removed-zone replacement = %+v, error = %v", payload.Body.Assignments, err)
	}
}

func mustJSONZoneIDs(t *testing.T, zoneID int64) string {
	t.Helper()
	encoded, err := json.Marshal([]int64{zoneID})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func agentDNSZoneSecretContextForTest(agentID string, zoneID int64) string {
	return agentID + "\x00" + strconv.FormatInt(zoneID, 10) + "\x00example.test."
}
