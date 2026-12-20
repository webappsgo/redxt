package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
)

func TestClusterJoinTokenIsHashedBoundAndConsumedOnce(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	created, err := CreateClusterJoinToken(ctx, db, " Node2.Example.Test ", "worker", "admin-1", "node-1")
	if err != nil {
		t.Fatalf("CreateClusterJoinToken: %v", err)
	}
	if created.Hostname != "node2.example.test" || len(created.Token) != 37 || created.ExpiresAt.IsZero() {
		t.Fatalf("created token metadata = %+v", created)
	}
	digest := sha256.Sum256([]byte(created.Token))
	var stored string
	if err := db.QueryRow(`SELECT token_hash FROM cluster_join_tokens WHERE id = ?`, created.ID).Scan(&stored); err != nil || stored != hex.EncodeToString(digest[:]) {
		t.Fatalf("stored token hash = %q, %v", stored, err)
	}
	if _, err := ConsumeClusterJoinToken(ctx, db, created.Token, "wrong.example.test", true); !errors.Is(err, ErrClusterJoinTokenInvalid) {
		t.Fatalf("hostname mismatch error = %v", err)
	}
	validatedID, err := ValidateClusterJoinToken(ctx, db, created.Token, created.Hostname)
	if err != nil || validatedID != created.ID {
		t.Fatalf("ValidateClusterJoinToken = %q, %v", validatedID, err)
	}
	if exists, err := ClusterJoinHostnameExists(ctx, db, created.Hostname); err != nil || exists {
		t.Fatalf("new join hostname exists = %v, %v", exists, err)
	}
	if err := Heartbeat(ctx, db, Node{ID: "node-2", Hostname: created.Hostname, Address: "https://node2.example.test"}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if exists, err := ClusterJoinHostnameExists(ctx, db, created.Hostname); err != nil || !exists {
		t.Fatalf("registered join hostname exists = %v, %v", exists, err)
	}
	if _, err := db.Exec(`DELETE FROM cluster_nodes WHERE node_id = ?`, "node-2"); err != nil {
		t.Fatalf("remove test node: %v", err)
	}
	if _, err := ConsumeClusterJoinToken(ctx, db, created.Token, created.Hostname, false); !errors.Is(err, ErrClusterJoinVersion) {
		t.Fatalf("version mismatch error = %v", err)
	}
	var used int
	if err := db.QueryRow(`SELECT used_at IS NOT NULL FROM cluster_join_tokens WHERE id = ?`, created.ID).Scan(&used); err != nil || used != 0 {
		t.Fatalf("token used after a rejected request = %d, %v", used, err)
	}
	id, err := ConsumeClusterJoinToken(ctx, db, created.Token, created.Hostname, true)
	if err != nil || id != created.ID {
		t.Fatalf("ConsumeClusterJoinToken = %q, %v", id, err)
	}
	if err := RegisterClusterJoinNode(ctx, db, id, Node{ID: "node-2", Hostname: created.Hostname, Address: "https://node2.example.test"}); err != nil {
		t.Fatalf("RegisterClusterJoinNode: %v", err)
	}
	var usedBy string
	if err := db.QueryRow(`SELECT used_by FROM cluster_join_tokens WHERE id = ?`, id).Scan(&usedBy); err != nil || usedBy != "node-2" {
		t.Fatalf("registered token owner = %q, %v", usedBy, err)
	}
	if _, err := ConsumeClusterJoinToken(ctx, db, created.Token, created.Hostname, true); !errors.Is(err, ErrClusterJoinTokenInvalid) {
		t.Fatalf("second consume error = %v", err)
	}
}

func TestRegisterAutomatedClusterNodeStoresNodeIdentityWithoutToken(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	node := Node{
		ID: "node-two", DisplayName: "Node Two", Hostname: "node2.example.test",
		PublicURL: "https://node2.example.test", AppVersion: "1.2.3", CommitHash: "abcdef0",
	}
	if err := RegisterAutomatedClusterNode(ctx, db, node); err != nil {
		t.Fatalf("RegisterAutomatedClusterNode: %v", err)
	}
	nodes, err := ListNodes(ctx, db)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(nodes) != 1 || nodes[0].ID != node.ID || nodes[0].DisplayName != node.DisplayName || nodes[0].Hostname != node.Hostname || nodes[0].PublicURL != node.PublicURL || nodes[0].State != NodeHealthy || nodes[0].JoinedAt.IsZero() {
		t.Fatalf("registered automated node = %+v", nodes)
	}
	if err := RegisterAutomatedClusterNode(ctx, db, node); err == nil {
		t.Fatal("RegisterAutomatedClusterNode accepted a duplicate node ID")
	}
}

func TestCreateClusterJoinTokenInvalidatesPreviousUnusedHostToken(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	first, err := CreateClusterJoinToken(ctx, db, "node2.example.test", "first", "admin-1", "node-1")
	if err != nil {
		t.Fatalf("first CreateClusterJoinToken: %v", err)
	}
	second, err := CreateClusterJoinToken(ctx, db, "node2.example.test", "second", "admin-1", "node-1")
	if err != nil {
		t.Fatalf("second CreateClusterJoinToken: %v", err)
	}
	if _, err := ConsumeClusterJoinToken(ctx, db, first.Token, first.Hostname, true); !errors.Is(err, ErrClusterJoinTokenInvalid) {
		t.Fatalf("superseded token consume error = %v", err)
	}
	if _, err := ConsumeClusterJoinToken(ctx, db, second.Token, second.Hostname, true); err != nil {
		t.Fatalf("current token consume: %v", err)
	}
}

func TestCreateClusterJoinTokenSerializesConcurrentGeneration(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	const count = 4
	var wait sync.WaitGroup
	errCh := make(chan error, count)
	wait.Add(count)
	for range count {
		go func() {
			defer wait.Done()
			_, err := CreateClusterJoinToken(ctx, db, "node2.example.test", "parallel", "admin-1", "node-1")
			errCh <- err
		}()
	}
	wait.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent CreateClusterJoinToken: %v", err)
		}
	}
	var active int
	if err := db.QueryRow(`SELECT COUNT(*) FROM cluster_join_tokens WHERE hostname = ? AND used_at IS NULL AND expires_at > CURRENT_TIMESTAMP`, "node2.example.test").Scan(&active); err != nil || active != 1 {
		t.Fatalf("active same-host token count = %d, %v; want 1", active, err)
	}
}
