package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

type agentInstructionPayload struct {
	AgentID   string          `json:"agent_id"`
	Sequence  uint64          `json:"seq"`
	IssuedAt  string          `json:"issued_at"`
	ExpiresAt string          `json:"expires_at"`
	Type      string          `json:"type"`
	Body      json.RawMessage `json:"body"`
}

const maxAgentDHCPRelayAssignments = 256
const maxAgentDHCPRelayPolicyBytes = 64 << 10

var agentDHCPRelaySiteIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type agentDHCPRelayAssignment struct {
	ScopeID       int64  `json:"scope_id"`
	Family        string `json:"family"`
	Subnet        string `json:"subnet"`
	SiteID        string `json:"site_id"`
	InterfaceName string `json:"interface_name"`
}

type agentDNSZoneAssignment struct {
	ZoneID        int64                   `json:"zone_id"`
	ZoneName      string                  `json:"zone_name"`
	Primaries     []string                `json:"primaries"`
	RefreshSecond uint32                  `json:"refresh_seconds"`
	RetrySecond   uint32                  `json:"retry_seconds"`
	ExpireSecond  uint32                  `json:"expire_seconds"`
	TransferKey   agentDNSZoneTransferKey `json:"transfer_key"`
}

type agentDNSZoneTransferKey struct {
	Name      string                       `json:"name"`
	Algorithm string                       `json:"algorithm"`
	Secret    security.AgentSecretEnvelope `json:"secret"`
}

// AgentInstructionRequest describes one independently sequenced instruction
// to append as part of an atomic multi-agent policy update.
type AgentInstructionRequest struct {
	AgentID   string
	Type      string
	Body      json.RawMessage
	ExpiresAt time.Time
}

// QueueAgentInstruction signs and stores one bounded built-in agent instruction.
func (h *Handler) QueueAgentInstruction(ctx context.Context, agentID, instructionType string, body json.RawMessage, expiresAt time.Time) (uint64, error) {
	if h == nil || h.svc == nil || h.config == nil {
		return 0, fmt.Errorf("admin: agent instruction service is unavailable")
	}
	return QueueAgentInstruction(ctx, h.svc.serverDB, h.config.Server.Agents.SigningKey, agentID, instructionType, body, expiresAt)
}

// QueueAgentInstruction signs and stores one bounded instruction through the
// service database for server handlers that do not own an admin panel.
func QueueAgentInstruction(ctx context.Context, db *database.DB, signingKey, agentID, instructionType string, body json.RawMessage, expiresAt time.Time) (uint64, error) {
	publicKey, signingKeyID, err := security.AgentSigningPublicKey(signingKey)
	if err != nil {
		return 0, err
	}
	if err := validateAgentInstructionBody(instructionType, body, signingKeyID); err != nil {
		return 0, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	expiresAt = expiresAt.UTC().Truncate(time.Second)
	if !expiresAt.After(now) || len(publicKey) != 32 {
		return 0, fmt.Errorf("admin: invalid agent instruction expiry")
	}
	return database.AppendAgentInstruction(ctx, db, agentID, func(sequence uint64) ([]byte, error) {
		payload, err := json.Marshal(agentInstructionPayload{
			AgentID: agentID, Sequence: sequence, IssuedAt: now.Format(time.RFC3339),
			ExpiresAt: expiresAt.Format(time.RFC3339), Type: instructionType, Body: body,
		})
		if err != nil {
			return nil, fmt.Errorf("admin: encode agent instruction: %w", err)
		}
		envelope, err := security.SignAgentInstruction(signingKey, payload)
		if err != nil {
			return nil, err
		}
		return json.Marshal(envelope)
	})
}

// QueueAgentInstructionIfChanged appends a signed replacement only when its
// stable desired-state hash differs from the last queued instruction of type.
func QueueAgentInstructionIfChanged(ctx context.Context, db *database.DB, signingKey, agentID, instructionType string, body json.RawMessage, expiresAt time.Time, desiredHash string) (bool, error) {
	publicKey, signingKeyID, err := security.AgentSigningPublicKey(signingKey)
	if err != nil || len(publicKey) != 32 {
		return false, fmt.Errorf("admin: invalid agent signing key")
	}
	if err := validateAgentInstructionBody(instructionType, body, signingKeyID); err != nil {
		return false, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	expiresAt = expiresAt.UTC().Truncate(time.Second)
	if !expiresAt.After(now) {
		return false, fmt.Errorf("admin: invalid agent instruction expiry")
	}
	_, changed, err := database.AppendAgentInstructionIfChanged(ctx, db, agentID, instructionType, desiredHash,
		buildSignedAgentInstruction(agentID, signingKey, instructionType, body, now, expiresAt))
	return changed, err
}

// QueueAgentInstructions validates and atomically queues instructions for
// multiple agents, assigning each agent its next sequence in one transaction.
func QueueAgentInstructions(ctx context.Context, db *database.DB, signingKey string, requests []AgentInstructionRequest) error {
	if db == nil || db.DB == nil || len(requests) == 0 {
		return fmt.Errorf("admin: invalid agent instruction batch")
	}
	publicKey, signingKeyID, err := security.AgentSigningPublicKey(signingKey)
	if err != nil || len(publicKey) != 32 {
		return fmt.Errorf("admin: invalid agent signing key")
	}
	now := time.Now().UTC().Truncate(time.Second)
	batches := make([]database.AgentInstructionBatch, 0, len(requests))
	seen := make(map[string]struct{}, len(requests))
	for _, request := range requests {
		if request.AgentID == "" {
			return fmt.Errorf("admin: invalid agent instruction batch")
		}
		if _, exists := seen[request.AgentID]; exists {
			return fmt.Errorf("admin: duplicate agent in instruction batch")
		}
		seen[request.AgentID] = struct{}{}
		if err := validateAgentInstructionBody(request.Type, request.Body, signingKeyID); err != nil {
			return err
		}
		expiresAt := request.ExpiresAt.UTC().Truncate(time.Second)
		if !expiresAt.After(now) {
			return fmt.Errorf("admin: invalid agent instruction expiry")
		}
		body := append(json.RawMessage(nil), request.Body...)
		instructionType, agentID := request.Type, request.AgentID
		batches = append(batches, database.AgentInstructionBatch{
			AgentID: agentID,
			Build: []database.AgentInstructionBuilder{func(sequence uint64) ([]byte, error) {
				payload, err := json.Marshal(agentInstructionPayload{
					AgentID: agentID, Sequence: sequence, IssuedAt: now.Format(time.RFC3339),
					ExpiresAt: expiresAt.Format(time.RFC3339), Type: instructionType, Body: body,
				})
				if err != nil {
					return nil, fmt.Errorf("admin: encode agent instruction: %w", err)
				}
				envelope, err := security.SignAgentInstruction(signingKey, payload)
				if err != nil {
					return nil, err
				}
				return json.Marshal(envelope)
			}},
		})
	}
	return database.AppendAgentInstructionBatches(ctx, db, batches)
}

// BuildAgentSigningKeyRollover returns a 30-day rollover under the current key
// for each registered agent without persisting it.
func BuildAgentSigningKeyRollover(ctx context.Context, db *database.DB, currentKey, nextKey string) ([]database.AgentInstructionBatch, error) {
	builder, err := agentSigningKeyRolloverBuilder(currentKey, nextKey)
	if err != nil {
		return nil, err
	}
	return buildAgentInstructionBatches(ctx, db, "signing key rollover", builder)
}

// BuildAgentSigningKeyRolloverTx enumerates agents within the secret-write transaction.
func BuildAgentSigningKeyRolloverTx(ctx context.Context, tx *sql.Tx, currentKey, nextKey string) ([]database.AgentInstructionBatch, error) {
	builder, err := agentSigningKeyRolloverBuilder(currentKey, nextKey)
	if err != nil {
		return nil, err
	}
	return buildAgentInstructionBatchesTx(ctx, tx, "signing key rollover", builder)
}

func agentSigningKeyRolloverBuilder(currentKey, nextKey string) (func(string) []database.AgentInstructionBuilder, error) {
	if currentKey == "" || nextKey == "" || currentKey == nextKey {
		return nil, fmt.Errorf("admin: invalid agent signing key rollover")
	}
	currentPublicKey, currentKeyID, err := security.AgentSigningPublicKey(currentKey)
	if err != nil || len(currentPublicKey) != 32 {
		return nil, fmt.Errorf("admin: invalid current agent signing key")
	}
	nextPublicKey, nextKeyID, err := security.AgentSigningPublicKey(nextKey)
	if err != nil || len(nextPublicKey) != 32 || currentKeyID == nextKeyID {
		return nil, fmt.Errorf("admin: invalid next agent signing key")
	}
	body, err := json.Marshal(struct {
		KeyID     string `json:"kid"`
		PublicKey string `json:"public_key"`
	}{KeyID: nextKeyID, PublicKey: base64.RawURLEncoding.EncodeToString(nextPublicKey)})
	if err != nil {
		return nil, err
	}
	if err := validateAgentInstructionBody("key_rollover", body, currentKeyID); err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	expiresAt := now.Add(30 * 24 * time.Hour)
	return func(agentID string) []database.AgentInstructionBuilder {
		return []database.AgentInstructionBuilder{buildSignedAgentInstruction(agentID, currentKey, "key_rollover", body, now, expiresAt)}
	}, nil
}

// BuildAgentSigningKeyRevocation returns a revocation signed by the current
// key for each registered agent without persisting it.
func BuildAgentSigningKeyRevocation(ctx context.Context, db *database.DB, currentKey, revokedKeyID string) ([]database.AgentInstructionBatch, error) {
	builder, err := agentSigningKeyRevocationBuilder(currentKey, revokedKeyID)
	if err != nil {
		return nil, err
	}
	return buildAgentInstructionBatches(ctx, db, "signing key revocation", builder)
}

// BuildAgentSigningKeyRevocationTx enumerates agents within its transaction.
func BuildAgentSigningKeyRevocationTx(ctx context.Context, tx *sql.Tx, currentKey, revokedKeyID string) ([]database.AgentInstructionBatch, error) {
	builder, err := agentSigningKeyRevocationBuilder(currentKey, revokedKeyID)
	if err != nil {
		return nil, err
	}
	return buildAgentInstructionBatchesTx(ctx, tx, "signing key revocation", builder)
}

func agentSigningKeyRevocationBuilder(currentKey, revokedKeyID string) (func(string) []database.AgentInstructionBuilder, error) {
	if currentKey == "" || !agentSigningKeyIDPattern.MatchString(revokedKeyID) {
		return nil, fmt.Errorf("admin: invalid agent signing key revocation")
	}
	_, currentKeyID, err := security.AgentSigningPublicKey(currentKey)
	if err != nil || currentKeyID == revokedKeyID {
		return nil, fmt.Errorf("admin: invalid agent signing key revocation")
	}
	body, err := json.Marshal(struct {
		KeyID string `json:"kid"`
	}{KeyID: revokedKeyID})
	if err != nil {
		return nil, err
	}
	if err := validateAgentInstructionBody("key_revoke", body, currentKeyID); err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	expiresAt := now.Add(30 * 24 * time.Hour)
	return func(agentID string) []database.AgentInstructionBuilder {
		return []database.AgentInstructionBuilder{buildSignedAgentInstruction(agentID, currentKey, "key_revoke", body, now, expiresAt)}
	}, nil
}

var agentSigningKeyIDPattern = regexp.MustCompile(`^[a-f0-9]{16}$`)

func buildAgentInstructionBatches(ctx context.Context, db *database.DB, operation string, builders func(string) []database.AgentInstructionBuilder) ([]database.AgentInstructionBatch, error) {
	if db == nil || db.DB == nil {
		return nil, fmt.Errorf("admin: agent instruction database is unavailable")
	}
	rows, cancel, err := database.QueryContext(ctx, db, database.TimeoutSimple,
		`SELECT id FROM agents WHERE status <> 'pending' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("admin: list enrolled agents for %s: %w", operation, err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	batches := make([]database.AgentInstructionBatch, 0)
	for rows.Next() {
		var agentID string
		if err := rows.Scan(&agentID); err != nil {
			return nil, fmt.Errorf("admin: scan enrolled agent for %s: %w", operation, err)
		}
		batches = append(batches, database.AgentInstructionBatch{AgentID: agentID, Build: builders(agentID)})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("admin: read enrolled agents for %s: %w", operation, err)
	}
	return batches, nil
}

func buildAgentInstructionBatchesTx(ctx context.Context, tx *sql.Tx, operation string, builders func(string) []database.AgentInstructionBuilder) ([]database.AgentInstructionBatch, error) {
	if tx == nil {
		return nil, fmt.Errorf("admin: agent instruction transaction is unavailable")
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM agents WHERE status <> 'pending' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("admin: list enrolled agents for %s: %w", operation, err)
	}
	defer func() { _ = rows.Close() }()
	batches := make([]database.AgentInstructionBatch, 0)
	for rows.Next() {
		var agentID string
		if err := rows.Scan(&agentID); err != nil {
			return nil, fmt.Errorf("admin: scan enrolled agent for %s: %w", operation, err)
		}
		batches = append(batches, database.AgentInstructionBatch{AgentID: agentID, Build: builders(agentID)})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("admin: read enrolled agents for %s: %w", operation, err)
	}
	return batches, nil
}

func buildSignedAgentInstruction(agentID, signingKey, instructionType string, body json.RawMessage, issuedAt, expiresAt time.Time) database.AgentInstructionBuilder {
	return func(sequence uint64) ([]byte, error) {
		payload, err := json.Marshal(agentInstructionPayload{
			AgentID: agentID, Sequence: sequence, IssuedAt: issuedAt.Format(time.RFC3339),
			ExpiresAt: expiresAt.Format(time.RFC3339), Type: instructionType, Body: body,
		})
		if err != nil {
			return nil, fmt.Errorf("admin: encode agent instruction: %w", err)
		}
		envelope, err := security.SignAgentInstruction(signingKey, payload)
		if err != nil {
			return nil, err
		}
		return json.Marshal(envelope)
	}
}

func validateAgentInstructionBody(instructionType string, body json.RawMessage, signingKeyID string) error {
	switch instructionType {
	case "key_rollover":
		var value struct {
			KeyID     string `json:"kid"`
			PublicKey string `json:"public_key"`
		}
		if err := decodeStrictAgentBody(body, &value); err != nil {
			return fmt.Errorf("admin: invalid key_rollover body")
		}
		publicKey, err := base64.RawURLEncoding.DecodeString(value.PublicKey)
		if err != nil || len(publicKey) != 32 || value.KeyID != security.AgentSigningKeyID(publicKey) || value.KeyID == signingKeyID {
			return fmt.Errorf("admin: invalid key_rollover body")
		}
	case "key_revoke":
		var value struct {
			KeyID string `json:"kid"`
		}
		if err := decodeStrictAgentBody(body, &value); err != nil || value.KeyID == "" || value.KeyID == signingKeyID {
			return fmt.Errorf("admin: invalid key_revoke body")
		}
	case "dhcp.relay":
		if len(body) == 0 || len(body) > maxAgentDHCPRelayPolicyBytes {
			return fmt.Errorf("admin: invalid dhcp.relay body")
		}
		var value struct {
			Assignments *[]agentDHCPRelayAssignment `json:"assignments"`
		}
		if err := decodeStrictAgentBody(body, &value); err != nil || value.Assignments == nil || len(*value.Assignments) > maxAgentDHCPRelayAssignments {
			return fmt.Errorf("admin: invalid dhcp.relay body")
		}
		seen := make(map[string]struct{}, len(*value.Assignments))
		for _, assignment := range *value.Assignments {
			prefix, err := netip.ParsePrefix(assignment.Subnet)
			if err != nil || prefix != prefix.Masked() || assignment.ScopeID < 1 ||
				!agentDHCPRelaySiteIDPattern.MatchString(assignment.SiteID) ||
				strings.TrimSpace(assignment.InterfaceName) != assignment.InterfaceName ||
				assignment.InterfaceName == "" || len(assignment.InterfaceName) > 255 ||
				(assignment.Family == "ipv4" && !prefix.Addr().Is4()) ||
				(assignment.Family == "ipv6" && (!prefix.Addr().Is6() || prefix.Addr().Is4In6())) ||
				(assignment.Family != "ipv4" && assignment.Family != "ipv6") {
				return fmt.Errorf("admin: invalid dhcp.relay assignment")
			}
			for _, char := range assignment.InterfaceName {
				if char < 0x20 || char == 0x7f {
					return fmt.Errorf("admin: invalid dhcp.relay interface")
				}
			}
			key := fmt.Sprintf("%d\x00%s\x00%s", assignment.ScopeID, assignment.SiteID, assignment.InterfaceName)
			if _, exists := seen[key]; exists {
				return fmt.Errorf("admin: duplicate dhcp.relay assignment")
			}
			seen[key] = struct{}{}
		}
	case "dns.zone_assignment":
		if len(body) == 0 || len(body) > 64<<10 {
			return fmt.Errorf("admin: invalid dns.zone_assignment body")
		}
		var value struct {
			Assignments *[]agentDNSZoneAssignment `json:"assignments"`
		}
		if err := decodeStrictAgentBody(body, &value); err != nil || value.Assignments == nil || len(*value.Assignments) > 256 {
			return fmt.Errorf("admin: invalid dns.zone_assignment body")
		}
		seenIDs := make(map[int64]struct{}, len(*value.Assignments))
		seenNames := make(map[string]struct{}, len(*value.Assignments))
		for _, assignment := range *value.Assignments {
			if assignment.ZoneID < 1 || assignment.ZoneName == "." || assignment.ZoneName != mdns.CanonicalName(assignment.ZoneName) {
				return fmt.Errorf("admin: invalid DNS zone identity")
			}
			if _, valid := mdns.IsDomainName(assignment.ZoneName); !valid {
				return fmt.Errorf("admin: invalid DNS zone name")
			}
			if _, exists := seenIDs[assignment.ZoneID]; exists {
				return fmt.Errorf("admin: duplicate DNS zone ID")
			}
			if _, exists := seenNames[assignment.ZoneName]; exists {
				return fmt.Errorf("admin: duplicate DNS zone name")
			}
			seenIDs[assignment.ZoneID], seenNames[assignment.ZoneName] = struct{}{}, struct{}{}
			if len(assignment.Primaries) == 0 || len(assignment.Primaries) > 16 || assignment.RefreshSecond == 0 || assignment.RetrySecond == 0 || assignment.ExpireSecond == 0 {
				return fmt.Errorf("admin: invalid DNS zone transfer settings")
			}
			seenPrimaries := make(map[string]struct{}, len(assignment.Primaries))
			for _, primary := range assignment.Primaries {
				host, portText, err := net.SplitHostPort(primary)
				port, portErr := strconv.Atoi(portText)
				if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 || strings.TrimSpace(primary) != primary {
					return fmt.Errorf("admin: invalid DNS transfer primary")
				}
				canonical := net.JoinHostPort(strings.ToLower(strings.TrimSuffix(host, ".")), strconv.Itoa(port))
				if _, exists := seenPrimaries[canonical]; exists {
					return fmt.Errorf("admin: duplicate DNS transfer primary")
				}
				seenPrimaries[canonical] = struct{}{}
			}
			keyName := mdns.CanonicalName(assignment.TransferKey.Name)
			if keyName == "." || keyName != assignment.TransferKey.Name {
				return fmt.Errorf("admin: invalid DNS transfer key name")
			}
			if _, valid := mdns.IsDomainName(keyName); !valid {
				return fmt.Errorf("admin: invalid DNS transfer key name")
			}
			switch strings.ToLower(assignment.TransferKey.Algorithm) {
			case "hmac-sha512", "hmac-sha384", "hmac-sha256", "hmac-sha224", "hmac-sha1", "hmac-md5":
			default:
				return fmt.Errorf("admin: unsupported DNS transfer key algorithm")
			}
			ephemeral, valid := decodeCanonicalAgentBase64(assignment.TransferKey.Secret.EphemeralPublicKey, 32, 32)
			if !valid || security.ValidateAgentEncryptionPublicKey(ephemeral) != nil {
				return fmt.Errorf("admin: invalid DNS transfer secret recipient envelope")
			}
			if _, valid := decodeCanonicalAgentBase64(assignment.TransferKey.Secret.Nonce, 12, 12); !valid {
				return fmt.Errorf("admin: invalid DNS transfer secret nonce")
			}
			if _, valid := decodeCanonicalAgentBase64(assignment.TransferKey.Secret.Ciphertext, 16, 4112); !valid {
				return fmt.Errorf("admin: invalid DNS transfer secret ciphertext")
			}
		}
	default:
		return fmt.Errorf("admin: unsupported agent instruction type")
	}
	return nil
}

func decodeCanonicalAgentBase64(value string, minimum, maximum int) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) < minimum || len(decoded) > maximum || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, false
	}
	return decoded, true
}

func decodeStrictAgentBody(body json.RawMessage, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("admin: agent instruction body contains trailing data")
	}
	return nil
}
