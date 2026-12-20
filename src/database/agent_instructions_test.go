package database

import (
	"context"
	"errors"
	"strconv"
	"testing"
)

func TestAppendAndReadAgentInstructions(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if _, err := ExecContext(ctx, db, TimeoutWrite,
		`INSERT INTO agents (id, name, scope, token_id) VALUES (?, ?, ?, ?)`, "agent-1", "edge", "admin", 17); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	for want := uint64(1); want <= 3; want++ {
		sequence, err := AppendAgentInstruction(ctx, db, "agent-1", func(got uint64) ([]byte, error) {
			if got != want {
				t.Fatalf("builder sequence = %d, want %d", got, want)
			}
			return []byte(`{"seq":` + strconv.FormatUint(got, 10) + `}`), nil
		})
		if err != nil || sequence != want {
			t.Fatalf("AppendAgentInstruction = %d, %v; want %d", sequence, err, want)
		}
	}
	instructions, err := ReadAgentInstructions(ctx, db, "agent-1", 1)
	if err != nil || len(instructions) != 2 || string(instructions[0]) != `{"seq":2}` || string(instructions[1]) != `{"seq":3}` {
		t.Fatalf("ReadAgentInstructions = %q, %v", instructions, err)
	}
	if _, err := AppendAgentInstruction(ctx, db, "agent-1", func(uint64) ([]byte, error) {
		return nil, errors.New("signing failed")
	}); err == nil {
		t.Fatal("AppendAgentInstruction accepted a failed signer")
	}
	sequence, err := AppendAgentInstruction(ctx, db, "agent-1", func(got uint64) ([]byte, error) {
		if got != 4 {
			t.Fatalf("sequence after rolled-back append = %d, want 4", got)
		}
		return []byte(`{"seq":4}`), nil
	})
	if err != nil || sequence != 4 {
		t.Fatalf("append after rollback = %d, %v", sequence, err)
	}
}

func TestAppendAgentInstructionIfChangedPersistsDesiredStateAtomically(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if _, err := ExecContext(ctx, db, TimeoutWrite,
		`INSERT INTO agents (id, name, scope, token_id) VALUES (?, ?, ?, ?)`, "agent-1", "edge", "admin", 17); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	build := func(sequence uint64) ([]byte, error) {
		return []byte(`{"seq":` + strconv.FormatUint(sequence, 10) + `}`), nil
	}
	firstHash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sequence, changed, err := AppendAgentInstructionIfChanged(ctx, db, "agent-1", "dns.zone_assignment", firstHash, build)
	if err != nil || !changed || sequence != 1 {
		t.Fatalf("first desired-state append = (%d, %v, %v)", sequence, changed, err)
	}
	sequence, changed, err = AppendAgentInstructionIfChanged(ctx, db, "agent-1", "dns.zone_assignment", firstHash, build)
	if err != nil || changed || sequence != 0 {
		t.Fatalf("unchanged desired-state append = (%d, %v, %v)", sequence, changed, err)
	}
	secondHash := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	if _, changed, err = AppendAgentInstructionIfChanged(ctx, db, "agent-1", "dns.zone_assignment", secondHash, func(uint64) ([]byte, error) {
		return nil, errors.New("signing failed")
	}); err == nil || changed {
		t.Fatalf("failed signer result = changed %v, error %v", changed, err)
	}
	sequence, changed, err = AppendAgentInstructionIfChanged(ctx, db, "agent-1", "dns.zone_assignment", firstHash, build)
	if err != nil || changed || sequence != 0 {
		t.Fatalf("failed append did not roll back desired state: (%d, %v, %v)", sequence, changed, err)
	}
	sequence, changed, err = AppendAgentInstructionIfChanged(ctx, db, "agent-1", "dns.zone_assignment", secondHash, build)
	if err != nil || !changed || sequence != 2 {
		t.Fatalf("changed desired-state append = (%d, %v, %v)", sequence, changed, err)
	}
	instructions, err := ReadAgentInstructions(ctx, db, "agent-1", 0)
	if err != nil || len(instructions) != 2 {
		t.Fatalf("stored desired-state instructions = %q, %v", instructions, err)
	}
}

func TestAppendAgentInstructionRejectsInvalidEnvelope(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if _, err := ExecContext(ctx, db, TimeoutWrite,
		`INSERT INTO agents (id, name, scope, token_id) VALUES (?, ?, ?, ?)`, "agent-1", "edge", "admin", 17); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	if _, err := AppendAgentInstruction(ctx, db, "agent-1", func(uint64) ([]byte, error) { return []byte("not-json"), nil }); !errors.Is(err, ErrInvalidAgentInstruction) {
		t.Fatalf("invalid envelope error = %v", err)
	}
	if _, err := ReadAgentInstructions(ctx, db, "agent-1", ^uint64(0)); !errors.Is(err, ErrInvalidAgentInstruction) {
		t.Fatalf("out-of-range sequence error = %v", err)
	}
}

func TestAppendAgentInstructionBatchesCommitOrRollbackTogether(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	for id, tokenID := range map[string]int64{"agent-1": 17, "agent-2": 18} {
		if _, err := ExecContext(ctx, db, TimeoutWrite,
			`INSERT INTO agents (id, name, scope, token_id) VALUES (?, ?, 'admin', ?)`, id, id, tokenID); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	build := func(agentID string) AgentInstructionBuilder {
		return func(sequence uint64) ([]byte, error) {
			return []byte(`{"agent":"` + agentID + `","seq":` + strconv.FormatUint(sequence, 10) + `}`), nil
		}
	}
	batches := []AgentInstructionBatch{
		{AgentID: "agent-1", Build: []AgentInstructionBuilder{build("agent-1"), build("agent-1")}},
		{AgentID: "agent-2", Build: []AgentInstructionBuilder{build("agent-2"), build("agent-2")}},
	}
	if err := AppendAgentInstructionBatches(ctx, db, batches); err != nil {
		t.Fatalf("AppendAgentInstructionBatches: %v", err)
	}
	for _, id := range []string{"agent-1", "agent-2"} {
		instructions, err := ReadAgentInstructions(ctx, db, id, 0)
		if err != nil || len(instructions) != 2 {
			t.Fatalf("ReadAgentInstructions(%s) = %q, %v", id, instructions, err)
		}
	}
	rollback := []AgentInstructionBatch{
		{AgentID: "agent-1", Build: []AgentInstructionBuilder{build("agent-1")}},
		{AgentID: "agent-2", Build: []AgentInstructionBuilder{func(uint64) ([]byte, error) {
			return nil, errors.New("signing failed")
		}}},
	}
	if err := AppendAgentInstructionBatches(ctx, db, rollback); err == nil {
		t.Fatal("AppendAgentInstructionBatches accepted a failed builder")
	}
	for _, id := range []string{"agent-1", "agent-2"} {
		instructions, err := ReadAgentInstructions(ctx, db, id, 0)
		if err != nil || len(instructions) != 2 {
			t.Fatalf("failed batch partially changed %s: instructions=%q err=%v", id, instructions, err)
		}
	}
}
