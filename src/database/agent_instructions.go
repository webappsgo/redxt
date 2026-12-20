package database

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const maxAgentInstructionsPerPoll = 100

// ErrInvalidAgentInstruction reports an invalid agent ID, sequence, or envelope.
var ErrInvalidAgentInstruction = errors.New("database: invalid agent instruction")

// AgentInstructionBuilder builds a signed envelope after sequence assignment.
type AgentInstructionBuilder func(sequence uint64) ([]byte, error)

// AgentInstructionBatch groups ordered instructions for one agent into a
// single transaction with the other batches supplied to the call.
type AgentInstructionBatch struct {
	AgentID string
	Build   []AgentInstructionBuilder
}

// AppendAgentInstructionBatchesFrom builds and appends batches in one transaction.
func AppendAgentInstructionBatchesFrom(ctx context.Context, db *DB, factory AgentInstructionBatchFactory) error {
	if db == nil || factory == nil {
		return errors.New("database: agent instruction batch factory is required")
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		batches, err := factory(ctx, tx)
		if err != nil {
			return err
		}
		return appendAgentInstructionBatchesTx(ctx, tx, batches)
	})
}

// AppendAgentInstruction assigns the next per-agent sequence and stores the
// signed envelope in the same transaction.
func AppendAgentInstruction(ctx context.Context, db *DB, agentID string, build AgentInstructionBuilder) (uint64, error) {
	if db == nil || db.DB == nil || agentID == "" || build == nil {
		return 0, ErrInvalidAgentInstruction
	}
	var sequence uint64
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_policy_state (agent_id, seq)
			VALUES (?, 0) ON CONFLICT (agent_id) DO NOTHING`, agentID); err != nil {
			return fmt.Errorf("database: initialize agent policy sequence: %w", err)
		}
		var storedSequence int64
		if err := tx.QueryRowContext(ctx, `UPDATE agent_policy_state SET seq = seq + 1
			WHERE agent_id = ? RETURNING seq`, agentID).Scan(&storedSequence); err != nil {
			return fmt.Errorf("database: advance agent policy sequence: %w", err)
		}
		if storedSequence < 1 {
			return ErrInvalidAgentInstruction
		}
		sequence = uint64(storedSequence)
		envelope, err := build(sequence)
		if err != nil {
			return fmt.Errorf("database: build agent instruction: %w", err)
		}
		if !json.Valid(envelope) {
			return ErrInvalidAgentInstruction
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_instructions (agent_id, seq, envelope)
			VALUES (?, ?, ?)`, agentID, storedSequence, string(envelope)); err != nil {
			return fmt.Errorf("database: store agent instruction: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return sequence, nil
}

// AppendAgentInstructionIfChanged appends a signed declarative replacement
// only when its stable desired-state hash differs from the last queued state.
func AppendAgentInstructionIfChanged(ctx context.Context, db *DB, agentID, instructionType, desiredHash string, build AgentInstructionBuilder) (uint64, bool, error) {
	decodedHash, hashErr := hex.DecodeString(desiredHash)
	if db == nil || db.DB == nil || agentID == "" || instructionType == "" || hashErr != nil ||
		len(decodedHash) != 32 || hex.EncodeToString(decodedHash) != desiredHash || build == nil {
		return 0, false, ErrInvalidAgentInstruction
	}
	var sequence uint64
	changed := false
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_instruction_state (agent_id, instruction_type, desired_hash)
			VALUES (?, ?, '') ON CONFLICT (agent_id, instruction_type) DO NOTHING`, agentID, instructionType); err != nil {
			return fmt.Errorf("database: initialize agent instruction desired state: %w", err)
		}
		var updated int
		err := tx.QueryRowContext(ctx, `UPDATE agent_instruction_state SET desired_hash = ?, updated_at = CURRENT_TIMESTAMP
			WHERE agent_id = ? AND instruction_type = ? AND desired_hash <> ? RETURNING 1`, desiredHash, agentID, instructionType, desiredHash).Scan(&updated)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("database: update agent instruction desired state: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_policy_state (agent_id, seq)
			VALUES (?, 0) ON CONFLICT (agent_id) DO NOTHING`, agentID); err != nil {
			return fmt.Errorf("database: initialize agent policy sequence: %w", err)
		}
		var storedSequence int64
		if err := tx.QueryRowContext(ctx, `UPDATE agent_policy_state SET seq = seq + 1
			WHERE agent_id = ? RETURNING seq`, agentID).Scan(&storedSequence); err != nil {
			return fmt.Errorf("database: advance agent policy sequence: %w", err)
		}
		if storedSequence < 1 {
			return ErrInvalidAgentInstruction
		}
		sequence = uint64(storedSequence)
		envelope, err := build(sequence)
		if err != nil {
			return fmt.Errorf("database: build agent instruction: %w", err)
		}
		if !json.Valid(envelope) {
			return ErrInvalidAgentInstruction
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_instructions (agent_id, seq, envelope)
			VALUES (?, ?, ?)`, agentID, storedSequence, string(envelope)); err != nil {
			return fmt.Errorf("database: store agent instruction: %w", err)
		}
		changed = true
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return sequence, changed, nil
}

// AppendAgentInstructionBatches assigns each agent's next sequences and
// stores every built envelope atomically across all agents in the batch.
func AppendAgentInstructionBatches(ctx context.Context, db *DB, batches []AgentInstructionBatch) error {
	if db == nil || db.DB == nil {
		return ErrInvalidAgentInstruction
	}
	if len(batches) == 0 {
		return nil
	}
	for _, batch := range batches {
		if batch.AgentID == "" || len(batch.Build) == 0 {
			return ErrInvalidAgentInstruction
		}
		for _, build := range batch.Build {
			if build == nil {
				return ErrInvalidAgentInstruction
			}
		}
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		return appendAgentInstructionBatchesTx(ctx, tx, batches)
	})
}

func appendAgentInstructionBatchesTx(ctx context.Context, tx *sql.Tx, batches []AgentInstructionBatch) error {
	for _, batch := range batches {
		if batch.AgentID == "" || len(batch.Build) == 0 {
			return ErrInvalidAgentInstruction
		}
		for _, build := range batch.Build {
			if build == nil {
				return ErrInvalidAgentInstruction
			}
		}
	}
	for _, batch := range batches {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_policy_state (agent_id, seq)
				VALUES (?, 0) ON CONFLICT (agent_id) DO NOTHING`, batch.AgentID); err != nil {
			return fmt.Errorf("database: initialize agent policy sequence: %w", err)
		}
		for _, build := range batch.Build {
			var sequence int64
			if err := tx.QueryRowContext(ctx, `UPDATE agent_policy_state SET seq = seq + 1
					WHERE agent_id = ? RETURNING seq`, batch.AgentID).Scan(&sequence); err != nil {
				return fmt.Errorf("database: advance agent policy sequence: %w", err)
			}
			if sequence < 1 {
				return ErrInvalidAgentInstruction
			}
			envelope, err := build(uint64(sequence))
			if err != nil {
				return fmt.Errorf("database: build agent instruction: %w", err)
			}
			if !json.Valid(envelope) {
				return ErrInvalidAgentInstruction
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO agent_instructions (agent_id, seq, envelope)
					VALUES (?, ?, ?)`, batch.AgentID, sequence, string(envelope)); err != nil {
				return fmt.Errorf("database: store agent instruction: %w", err)
			}
		}
	}
	return nil
}

// ReadAgentInstructions returns up to 100 envelopes after the supplied
// sequence in their assigned order.
func ReadAgentInstructions(ctx context.Context, db *DB, agentID string, afterSequence uint64) ([][]byte, error) {
	if db == nil || db.DB == nil || agentID == "" || afterSequence > uint64(^uint64(0)>>1) {
		return nil, ErrInvalidAgentInstruction
	}
	rows, cancel, err := QueryContext(ctx, db, TimeoutSimple, `SELECT envelope FROM agent_instructions
		WHERE agent_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?`, agentID, int64(afterSequence), maxAgentInstructionsPerPoll)
	if err != nil {
		return nil, fmt.Errorf("database: read agent instructions: %w", err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var instructions [][]byte
	for rows.Next() {
		var envelope string
		if err := rows.Scan(&envelope); err != nil {
			return nil, fmt.Errorf("database: scan agent instruction: %w", err)
		}
		if !json.Valid([]byte(envelope)) {
			return nil, ErrInvalidAgentInstruction
		}
		instructions = append(instructions, []byte(envelope))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: read agent instruction rows: %w", err)
	}
	return instructions, nil
}
