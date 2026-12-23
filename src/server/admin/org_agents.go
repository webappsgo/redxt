package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
)

// OrgAgent is the organization-owned view of an enrolled external agent.
type OrgAgent struct {
	ID               string    `json:"agent_id"`
	TokenID          int64     `json:"-"`
	Name             string    `json:"name"`
	Hostname         string    `json:"hostname"`
	OS               string    `json:"os"`
	Arch             string    `json:"arch"`
	Version          string    `json:"version"`
	Tags             []string  `json:"tags"`
	Status           string    `json:"status"`
	Health           string    `json:"health"`
	UptimeSeconds    int64     `json:"uptime_seconds"`
	IntervalSeconds  int       `json:"interval_seconds"`
	UpdateAvailable  string    `json:"update_available"`
	UpdateRequired   string    `json:"update_required"`
	PolicyState      string    `json:"-"`
	IPAddress        string    `json:"ip_address"`
	NetworkAddresses []string  `json:"network_addresses"`
	PublicAddresses  []string  `json:"public_addresses"`
	ConnectedAt      time.Time `json:"connected_at"`
	LastSeenAt       time.Time `json:"last_seen_at"`
	CreatedAt        time.Time `json:"created_at"`
	ZoneScope        string    `json:"zone_scope"`
	ZoneIDs          []int64   `json:"zone_ids"`
	PolicyIDs        []int64   `json:"policy_ids"`
}

// OrgAgentInput defines settings accepted when creating an organization agent.
type OrgAgentInput struct {
	Name               string   `json:"name"`
	Tags               []string `json:"tags"`
	ZoneScope          string   `json:"zone_scope"`
	ZoneIDs            []int64  `json:"zone_ids"`
	PolicyIDs          []int64  `json:"policy_ids"`
	RegistrationWindow string   `json:"registration_window"`
}

// OrgAgentPatch contains fields that can be changed after enrollment.
type OrgAgentPatch struct {
	Name      *string   `json:"name"`
	Tags      *[]string `json:"tags"`
	ZoneScope *string   `json:"zone_scope"`
	ZoneIDs   *[]int64  `json:"zone_ids"`
	PolicyIDs *[]int64  `json:"policy_ids"`
}

// OrgAgentCreated returns the one-time agent credential with its metadata.
type OrgAgentCreated struct {
	Agent             OrgAgent  `json:"agent"`
	Token             string    `json:"token"`
	ExpiresAt         time.Time `json:"expires_at,omitempty"`
	Command           string    `json:"command,omitempty"`
	PowerShellCommand string    `json:"powershell_command,omitempty"`
}

// ListOrgAgents returns agents owned by one organization.
func (s *Service) ListOrgAgents(ctx context.Context, orgID int64) ([]OrgAgent, error) {
	rows, cancel, err := database.QueryContext(ctx, s.serverDB, database.TimeoutComplex,
		`SELECT id, name, hostname, os, arch, version, tags, status, uptime_seconds,
		 interval_seconds, update_available, update_required_version, policy_state, ip_address, network_addresses, public_addresses, connected_at,
		 last_seen_at, created_at, zone_scope, zone_ids, policy_ids, token_id
		 FROM agents WHERE scope = 'org' AND owner_id = ? ORDER BY name, id`, strconv.FormatInt(orgID, 10))
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgAgent, 0)
	for rows.Next() {
		item, scanErr := scanOrgAgent(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		item.Status = derivedAgentStatus(agentHealthProjection(item), time.Now().UTC())
		base := Agent{ID: item.ID, Status: item.Status, IntervalSeconds: item.IntervalSeconds, LastSeenAt: item.LastSeenAt}
		item.Health, err = s.agentHealth(ctx, base)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ListOrgAgentsPage returns a bounded page of one organization's agents and total.
func (s *Service) ListOrgAgentsPage(ctx context.Context, orgID int64, limit, offset int) ([]OrgAgent, int, error) {
	if orgID < 1 || limit < 1 || offset < 0 {
		return nil, 0, ErrAgentInvalid
	}
	ownerID := strconv.FormatInt(orgID, 10)
	var total int
	if err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM agents WHERE scope = 'org' AND owner_id = ?`, ownerID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.serverDB, database.TimeoutComplex,
		`SELECT id, name, hostname, os, arch, version, tags, status, uptime_seconds,
		 interval_seconds, update_available, update_required_version, policy_state, ip_address, network_addresses, public_addresses, connected_at,
		 last_seen_at, created_at, zone_scope, zone_ids, policy_ids, token_id
		 FROM agents WHERE scope = 'org' AND owner_id = ? ORDER BY name, id LIMIT ? OFFSET ?`, ownerID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgAgent, 0, limit)
	for rows.Next() {
		item, scanErr := scanOrgAgent(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		item.Status = derivedAgentStatus(agentHealthProjection(item), time.Now().UTC())
		item.Health, err = s.agentHealth(ctx, Agent{ID: item.ID, Status: item.Status, IntervalSeconds: item.IntervalSeconds, LastSeenAt: item.LastSeenAt})
		if err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// OrgAgentByID returns one agent only when it belongs to the requested org.
func (s *Service) OrgAgentByID(ctx context.Context, orgID int64, agentID string) (OrgAgent, error) {
	item, err := s.orgAgentByID(ctx, orgID, agentID)
	if err != nil {
		return OrgAgent{}, err
	}
	item.Status = derivedAgentStatus(agentHealthProjection(item), time.Now().UTC())
	item.Health, err = s.agentHealth(ctx, Agent{ID: item.ID, Status: item.Status, IntervalSeconds: item.IntervalSeconds, LastSeenAt: item.LastSeenAt})
	return item, err
}

// OrgAgentMetrics returns metric history only for an agent owned by orgID.
func (s *Service) OrgAgentMetrics(ctx context.Context, orgID int64, agentID string, limit int) ([]AgentMetricRecord, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrAgentInvalid
	}
	if _, err := s.OrgAgentByID(ctx, orgID, agentID); err != nil {
		return nil, err
	}
	return s.agentMetrics(ctx, agentID, limit)
}

// RegenerateOrgAgentToken rotates the organization agent credential and revokes its predecessor.
func (s *Service) RegenerateOrgAgentToken(ctx context.Context, orgID int64, agentID string) (AgentToken, error) {
	var name string
	var oldID int64
	if err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&name, &oldID) },
		`SELECT name, token_id FROM agents WHERE id = ? AND scope = 'org' AND owner_id = ?`, agentID, strconv.FormatInt(orgID, 10)); err != nil {
		return AgentToken{}, ErrAgentNotFound
	}
	secret, err := security.GenerateToken(security.PrefixOrg)
	if err != nil {
		return AgentToken{}, err
	}
	result, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, agent_id, role, org_id)
		 SELECT owner_type, owner_id, name || ':rotated:' || ?, ?, ?, ?, scope, agent_id, role, org_id
		 FROM tokens WHERE id = ? AND owner_type = ? AND owner_id = ? AND scope = ? AND revoked_at IS NULL`,
		strconv.FormatInt(time.Now().UTC().UnixNano(), 10), security.HashToken(secret), security.TokenPrefixDisplay(secret),
		security.TokenLast4(secret), oldID, string(security.OwnerOrg), orgID, string(security.ScopeAgent))
	if err != nil {
		return AgentToken{}, err
	}
	inserted, err := result.RowsAffected()
	if err != nil || inserted != 1 {
		return AgentToken{}, ErrAgentNotFound
	}
	newID, err := result.LastInsertId()
	if err != nil {
		return AgentToken{}, err
	}
	result, err = database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET token_id = ?, updated_at = ? WHERE id = ? AND scope = 'org' AND owner_id = ? AND token_id = ?`,
		newID, database.FormatTime(time.Now().UTC()), agentID, strconv.FormatInt(orgID, 10), oldID)
	if err != nil {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE id = ?`, newID)
		return AgentToken{}, err
	}
	if changed, e := result.RowsAffected(); e != nil || changed != 1 {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE id = ?`, newID)
		return AgentToken{}, ErrAgentConflict
	}
	if _, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, database.FormatTime(time.Now().UTC()), oldID); err != nil {
		return AgentToken{}, err
	}
	return AgentToken{ID: newID, AgentID: agentID, Name: name, Secret: secret}, nil
}

// CreateOrgAgent creates a pending org agent and stores only the token hash.
func (s *Service) CreateOrgAgent(ctx context.Context, orgID, actorID int64, in OrgAgentInput) (OrgAgentCreated, error) {
	if orgID < 1 || validateAgentTags(in.Tags) != nil {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name != "" && (len(in.Name) > 100 || strings.ContainsAny(in.Name, "/\x00\r\n")) {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	if in.ZoneScope == "" {
		in.ZoneScope = "all"
	}
	if in.ZoneScope != "all" && in.ZoneScope != "selected" {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	if in.ZoneScope == "all" && len(in.ZoneIDs) != 0 {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	if in.ZoneScope == "selected" && len(in.ZoneIDs) == 0 {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	if err := s.validateOrgAgentAssignments(ctx, orgID, in.ZoneScope, in.ZoneIDs, in.PolicyIDs); err != nil {
		return OrgAgentCreated{}, err
	}
	for i := range in.Tags {
		in.Tags[i] = strings.TrimSpace(in.Tags[i])
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		suffix, err := security.RandomString(8)
		if err != nil {
			return OrgAgentCreated{}, err
		}
		name = "agent-" + strings.ToLower(suffix)
	}
	name, err := s.uniqueOrgAgentName(ctx, orgID, name, "")
	if err != nil {
		return OrgAgentCreated{}, err
	}
	window := in.RegistrationWindow
	if window == "" {
		window = "24h"
	}
	var expires time.Time
	switch window {
	case "1h":
		expires = time.Now().UTC().Add(time.Hour)
	case "24h":
		expires = time.Now().UTC().Add(24 * time.Hour)
	case "7d":
		expires = time.Now().UTC().Add(7 * 24 * time.Hour)
	case "no_limit":
	default:
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	tags, err := json.Marshal(in.Tags)
	if err != nil {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	zoneIDs, _ := json.Marshal(in.ZoneIDs)
	policyIDs, _ := json.Marshal(in.PolicyIDs)
	secret, err := security.GenerateToken(security.PrefixOrg)
	if err != nil {
		return OrgAgentCreated{}, err
	}
	agentID := uuid.NewString()
	result, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, agent_id, role, org_id, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, string(security.OwnerOrg), orgID, "agent:"+name,
		security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret),
		string(security.ScopeAgent), agentID, "viewer", orgID, nullTime(expires))
	if err != nil {
		return OrgAgentCreated{}, err
	}
	tokenID, err := result.LastInsertId()
	if err != nil {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE token_hash = ?`, security.HashToken(secret))
		return OrgAgentCreated{}, err
	}
	_, err = database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`INSERT INTO agents (id, name, scope, owner_id, token_id, tags, status, interval_seconds, zone_scope, zone_ids, policy_ids)
		 VALUES (?, ?, 'org', ?, ?, ?, 'pending', 60, ?, ?, ?)`, agentID, name, strconv.FormatInt(orgID, 10), tokenID, string(tags), in.ZoneScope, string(zoneIDs), string(policyIDs))
	if err != nil {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE id = ?`, tokenID)
		return OrgAgentCreated{}, err
	}
	item, err := s.orgAgentByID(ctx, orgID, agentID)
	if err != nil {
		return OrgAgentCreated{}, err
	}
	_ = s.auditOrgAgent(ctx, orgID, actorID, tokenID, "org.agent.created", map[string]any{"agent_id": agentID, "name": name})
	return OrgAgentCreated{Agent: item, Token: secret, ExpiresAt: expires}, nil
}

// RegisterOrgAgent consumes one organization-owned agent enrollment token.
func (s *Service) RegisterOrgAgent(ctx context.Context, orgID, tokenID int64, in AgentRegistration, ip string) (OrgAgent, error) {
	if orgID < 1 || tokenID < 1 || validateAgentRegistration(in) != nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	var ownerID int64
	var agentID sql.NullString
	var revoked, expires any
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&ownerID, &agentID, &revoked, &expires) },
		`SELECT owner_id, agent_id, revoked_at, expires_at FROM tokens
		 WHERE id = ? AND owner_type = ? AND scope = ?`, tokenID,
		string(security.OwnerOrg), string(security.ScopeAgent))
	if err != nil || ownerID != orgID || !agentID.Valid || !database.ScanTime(revoked).IsZero() {
		return OrgAgent{}, ErrAgentConflict
	}
	if expiry := database.ScanTime(expires); !expiry.IsZero() && !time.Now().Before(expiry) {
		return OrgAgent{}, ErrAgentConflict
	}
	item, err := s.orgAgentByID(ctx, orgID, agentID.String)
	if err != nil || item.TokenID != tokenID || !item.ConnectedAt.IsZero() || item.Status != "pending" {
		return OrgAgent{}, ErrAgentConflict
	}
	name := item.Name
	if name == "" {
		name = strings.TrimSpace(in.DisplayName)
	}
	if name == "" {
		name = strings.SplitN(strings.TrimSuffix(in.Hostname, "."), ".", 2)[0]
	}
	name, err = s.uniqueOrgAgentName(ctx, orgID, name, item.ID)
	if err != nil {
		return OrgAgent{}, err
	}
	tags := in.Tags
	if len(tags) == 0 {
		tags = item.Tags
	}
	for index := range tags {
		tags[index] = strings.TrimSpace(tags[index])
	}
	if err := validateAgentTags(tags); err != nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	encodedTags, err := json.Marshal(tags)
	if err != nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	now := time.Now().UTC().Truncate(time.Second)
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET name=?, hostname=?, os=?, arch=?, version=?, tags=?, interval_seconds=?, instruction_public_key=?,
		 status='online', ip_address=?, connected_at=?, last_seen_at=?, updated_at=?
		 WHERE id=? AND scope='org' AND owner_id=? AND token_id=? AND connected_at IS NULL AND status='pending'`,
		name, in.Hostname, in.OS, in.Arch, in.Version, string(encodedTags), in.IntervalSeconds, in.InstructionPublicKey,
		normalizeIP(ip), database.FormatTime(now), database.FormatTime(now), database.FormatTime(now),
		item.ID, strconv.FormatInt(orgID, 10), tokenID)
	if err != nil {
		return OrgAgent{}, err
	}
	updated, err := result.RowsAffected()
	if err != nil || updated != 1 {
		return OrgAgent{}, ErrAgentConflict
	}
	_ = s.auditOrgAgentToken(ctx, orgID, tokenID, "org.agent.connected", map[string]any{"agent_id": item.ID, "name": name})
	return s.OrgAgentByID(ctx, orgID, item.ID)
}

// HeartbeatOrgAgent refreshes liveness for the organization agent bound to tokenID.
func (s *Service) HeartbeatOrgAgent(ctx context.Context, orgID, tokenID int64, in AgentHeartbeat, ip string) (OrgAgent, error) {
	policyState, policyErr := normalizeAgentPolicyState(in.PolicyState)
	encodedAddresses, addressErr := encodeAgentNetworkAddresses(in.NetworkAddresses)
	encodedPublicAddresses, publicAddressErr := encodeAgentPublicAddresses(in.PublicAddresses)
	instructionPublicKey, instructionKeyErr := canonicalAgentInstructionPublicKey(in.InstructionPublicKey)
	if policyErr != nil || addressErr != nil || publicAddressErr != nil || instructionKeyErr != nil || orgID < 1 || tokenID < 1 || in.UptimeSeconds < 0 || !validAgentInterval(in.IntervalSeconds) || len(in.Version) > 100 || len(in.UpdateAvailable) > 100 {
		return OrgAgent{}, ErrAgentInvalid
	}
	var agentID string
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&agentID) },
		`SELECT agent_id FROM tokens WHERE id = ? AND owner_type = ? AND owner_id = ? AND scope = ?
		 AND revoked_at IS NULL AND agent_id IS NOT NULL`, tokenID, string(security.OwnerOrg), orgID, string(security.ScopeAgent))
	if err != nil {
		return OrgAgent{}, ErrAgentNotFound
	}
	now := time.Now().UTC().Truncate(time.Second)
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET uptime_seconds = ?, interval_seconds = ?, version = CASE WHEN ? = '' THEN version ELSE ? END,
			 update_available = ?, update_required_version = ?, policy_state = ?, ip_address = ?, network_addresses = COALESCE(?, network_addresses), public_addresses = COALESCE(?, public_addresses),
			 instruction_public_key = CASE WHEN instruction_public_key = '' AND ? <> '' THEN ? ELSE instruction_public_key END, status = 'online', last_seen_at = ?, updated_at = ?
		 WHERE id = ? AND scope = 'org' AND owner_id = ? AND token_id = ? AND connected_at IS NOT NULL`,
		in.UptimeSeconds, in.IntervalSeconds, in.Version, in.Version, in.UpdateAvailable, in.UpdateRequired, policyState,
		normalizeIP(ip), encodedAddresses, encodedPublicAddresses, instructionPublicKey, instructionPublicKey,
		database.FormatTime(now), database.FormatTime(now), agentID, strconv.FormatInt(orgID, 10), tokenID)
	if err != nil {
		return OrgAgent{}, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return OrgAgent{}, ErrAgentNotFound
	}
	return s.OrgAgentByID(ctx, orgID, agentID)
}

// ReportOrgAgent stores a bounded batch for the organization agent bound to tokenID.
func (s *Service) ReportOrgAgent(ctx context.Context, orgID, tokenID int64, samples []AgentMetric, ip string) error {
	if orgID < 1 || tokenID < 1 || len(samples) == 0 || len(samples) > maxAgentReportSamples || !slices.IsSortedFunc(samples, func(a, b AgentMetric) int {
		if a.RecordedAt.Before(b.RecordedAt) {
			return -1
		}
		if a.RecordedAt.After(b.RecordedAt) {
			return 1
		}
		return 0
	}) {
		return ErrAgentInvalid
	}
	var agentID string
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&agentID) },
		`SELECT agent_id FROM tokens WHERE id = ? AND owner_type = ? AND owner_id = ? AND scope = ?
		 AND revoked_at IS NULL AND agent_id IS NOT NULL`, tokenID, string(security.OwnerOrg), orgID, string(security.ScopeAgent))
	if err != nil {
		return ErrAgentNotFound
	}
	now := time.Now().UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.serverDB, func(tx *sql.Tx) error {
		for _, sample := range samples {
			if err := validateAgentMetric(sample, now); err != nil {
				return err
			}
			custom := ""
			if sample.CustomMetrics != nil {
				data, err := json.Marshal(sample.CustomMetrics)
				if err != nil || len(data) > 16<<10 {
					return ErrAgentInvalid
				}
				custom = string(data)
			}
			_, err := tx.ExecContext(ctx,
				`INSERT INTO agent_metrics (agent_id, cpu_percent, memory_percent, memory_used_bytes, memory_total_bytes,
				 disk_percent, disk_used_bytes, disk_total_bytes, network_rx_bytes, network_tx_bytes, load_1, load_5, load_15,
				 custom_metrics, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				agentID, sample.CPUPercent, sample.MemoryPercent, sample.MemoryUsedBytes, sample.MemoryTotalBytes,
				sample.DiskPercent, sample.DiskUsedBytes, sample.DiskTotalBytes, sample.NetworkRXBytes, sample.NetworkTXBytes,
				sample.Load1, sample.Load5, sample.Load15, custom, database.FormatTime(sample.RecordedAt.UTC()))
			if err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE agents SET ip_address = ?, status = 'online', last_seen_at = ?, updated_at = ?
			 WHERE id = ? AND scope = 'org' AND owner_id = ? AND token_id = ? AND connected_at IS NOT NULL`,
			normalizeIP(ip), database.FormatTime(now), database.FormatTime(now), agentID, strconv.FormatInt(orgID, 10), tokenID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrAgentNotFound
		}
		return nil
	})
}

// OrgAgentByToken returns the organization agent associated with a live enrollment credential.
func (s *Service) OrgAgentByToken(ctx context.Context, orgID, tokenID int64) (OrgAgent, error) {
	var agentID string
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&agentID) },
		`SELECT agent_id FROM tokens WHERE id = ? AND owner_type = ? AND owner_id = ? AND scope = ?
		 AND revoked_at IS NULL AND agent_id IS NOT NULL`, tokenID, string(security.OwnerOrg), orgID, string(security.ScopeAgent))
	if err != nil {
		return OrgAgent{}, ErrAgentNotFound
	}
	return s.OrgAgentByID(ctx, orgID, agentID)
}

// OrgAgentInstructions returns only instructions belonging to the registered credential.
func (s *Service) OrgAgentInstructions(ctx context.Context, orgID, tokenID int64, after uint64, signingKey string) ([][]byte, error) {
	agent, err := s.OrgAgentByToken(ctx, orgID, tokenID)
	if err != nil || agent.ConnectedAt.IsZero() {
		return nil, ErrAgentNotFound
	}
	if err := s.SyncOrgAgentDNSZonePolicy(ctx, orgID, agent, signingKey); err != nil {
		return nil, err
	}
	return database.ReadAgentInstructions(ctx, s.serverDB, agent.ID, after)
}

// UpdateOrgAgent changes only org-scoped metadata and assignment lists.
func (s *Service) UpdateOrgAgent(ctx context.Context, orgID, actorID int64, agentID string, in OrgAgentPatch) (OrgAgent, error) {
	item, err := s.orgAgentByID(ctx, orgID, agentID)
	if err != nil {
		return OrgAgent{}, err
	}
	if in.Name == nil && in.Tags == nil && in.ZoneScope == nil && in.ZoneIDs == nil && in.PolicyIDs == nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	if in.Name != nil {
		item.Name = strings.TrimSpace(*in.Name)
	}
	if in.Tags != nil {
		item.Tags = *in.Tags
	}
	if in.ZoneScope != nil {
		item.ZoneScope = strings.TrimSpace(*in.ZoneScope)
	}
	if in.ZoneIDs != nil {
		item.ZoneIDs = *in.ZoneIDs
		if in.ZoneScope == nil {
			item.ZoneScope = "selected"
		}
	}
	if item.Name == "" || len(item.Name) > 100 || strings.ContainsAny(item.Name, "/\x00\r\n") || validateAgentTags(item.Tags) != nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	if item.ZoneScope != "all" && item.ZoneScope != "selected" || item.ZoneScope == "all" && len(item.ZoneIDs) > 0 || item.ZoneScope == "selected" && len(item.ZoneIDs) == 0 {
		return OrgAgent{}, ErrAgentInvalid
	}
	if in.PolicyIDs != nil {
		item.PolicyIDs = *in.PolicyIDs
	}
	if err := s.validateOrgAgentAssignments(ctx, orgID, item.ZoneScope, item.ZoneIDs, item.PolicyIDs); err != nil {
		return OrgAgent{}, err
	}
	if _, err := s.uniqueOrgAgentName(ctx, orgID, item.Name, agentID); err != nil {
		return OrgAgent{}, err
	}
	tags, _ := json.Marshal(item.Tags)
	zones, _ := json.Marshal(item.ZoneIDs)
	policies, _ := json.Marshal(item.PolicyIDs)
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET name=?, tags=?, zone_scope=?, zone_ids=?, policy_ids=?, updated_at=? WHERE id=? AND scope='org' AND owner_id=?`,
		item.Name, string(tags), item.ZoneScope, string(zones), string(policies), database.FormatTime(time.Now().UTC()), agentID, strconv.FormatInt(orgID, 10))
	if err != nil {
		return OrgAgent{}, err
	}
	if count, e := result.RowsAffected(); e != nil || count != 1 {
		return OrgAgent{}, ErrAgentNotFound
	}
	_ = s.auditOrgAgent(ctx, orgID, actorID, item.TokenID, "org.agent.updated", map[string]any{"agent_id": agentID, "name": item.Name})
	return s.OrgAgentByID(ctx, orgID, agentID)
}

// RemoveOrgAgent deletes the scoped agent record and its machine credential.
func (s *Service) RemoveOrgAgent(ctx context.Context, orgID, actorID int64, agentID string) error {
	item, err := s.orgAgentByID(ctx, orgID, agentID)
	if err != nil {
		return err
	}
	if _, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE owner_type=? AND owner_id=? AND scope=? AND agent_id=?`, string(security.OwnerOrg), orgID, string(security.ScopeAgent), agentID); err != nil {
		return err
	}
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite, `DELETE FROM agents WHERE id=? AND scope='org' AND owner_id=?`, agentID, strconv.FormatInt(orgID, 10))
	if err != nil {
		return err
	}
	if count, e := result.RowsAffected(); e != nil || count != 1 {
		return ErrAgentNotFound
	}
	_ = s.auditOrgAgent(ctx, orgID, actorID, item.TokenID, "org.agent.deleted", map[string]any{"agent_id": agentID, "name": item.Name})
	return nil
}

func (s *Service) orgAgentByID(ctx context.Context, orgID int64, id string) (OrgAgent, error) {
	if orgID < 1 || strings.TrimSpace(id) == "" {
		return OrgAgent{}, ErrAgentNotFound
	}
	var item OrgAgent
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple, func(row *sql.Row) error { var e error; item, e = scanOrgAgent(row.Scan); return e },
		`SELECT id,name,hostname,os,arch,version,tags,status,uptime_seconds,interval_seconds,update_available,update_required_version,policy_state,ip_address,network_addresses,public_addresses,connected_at,last_seen_at,created_at,zone_scope,zone_ids,policy_ids,token_id FROM agents WHERE id=? AND scope='org' AND owner_id=?`, id, strconv.FormatInt(orgID, 10))
	if database.IsNotFound(err) {
		return OrgAgent{}, ErrAgentNotFound
	}
	return item, err
}

func scanOrgAgent(scan func(...any) error) (OrgAgent, error) {
	var a OrgAgent
	var hostname, osName, arch, version, ip sql.NullString
	var tags, zoneIDs, policyIDs string
	var networkAddresses, publicAddresses string
	var connected, seen, created any
	err := scan(&a.ID, &a.Name, &hostname, &osName, &arch, &version, &tags, &a.Status, &a.UptimeSeconds, &a.IntervalSeconds, &a.UpdateAvailable, &a.UpdateRequired, &a.PolicyState, &ip, &networkAddresses, &publicAddresses, &connected, &seen, &created, &a.ZoneScope, &zoneIDs, &policyIDs, &a.TokenID)
	if err != nil {
		return OrgAgent{}, err
	}
	a.Hostname, a.OS, a.Arch, a.Version, a.IPAddress = hostname.String, osName.String, arch.String, version.String, ip.String
	if err = json.Unmarshal([]byte(networkAddresses), &a.NetworkAddresses); err != nil {
		return OrgAgent{}, err
	}
	if err = json.Unmarshal([]byte(publicAddresses), &a.PublicAddresses); err != nil {
		return OrgAgent{}, err
	}
	if tags != "" {
		if err = json.Unmarshal([]byte(tags), &a.Tags); err != nil {
			return OrgAgent{}, err
		}
	}
	if zoneIDs != "" {
		if err = json.Unmarshal([]byte(zoneIDs), &a.ZoneIDs); err != nil {
			return OrgAgent{}, err
		}
	}
	if policyIDs != "" {
		if err = json.Unmarshal([]byte(policyIDs), &a.PolicyIDs); err != nil {
			return OrgAgent{}, err
		}
	}
	a.ConnectedAt, a.LastSeenAt, a.CreatedAt = database.ScanTime(connected), database.ScanTime(seen), database.ScanTime(created)
	return a, nil
}

func agentHealthProjection(a OrgAgent) Agent {
	return Agent{ID: a.ID, Status: a.Status, IntervalSeconds: a.IntervalSeconds, PolicyState: a.PolicyState, ConnectedAt: a.ConnectedAt, LastSeenAt: a.LastSeenAt}
}

func (s *Service) uniqueOrgAgentName(ctx context.Context, orgID int64, name, exclude string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 || strings.ContainsAny(name, "/\x00\r\n") {
		return "", ErrAgentInvalid
	}
	var exists bool
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&exists) }, `SELECT EXISTS(SELECT 1 FROM agents WHERE scope='org' AND owner_id=? AND name=? AND id<>?)`, strconv.FormatInt(orgID, 10), name, exclude)
	if err != nil {
		return "", err
	}
	if exists {
		return "", ErrAgentConflict
	}
	return name, nil
}

func (s *Service) validateOrgAgentAssignments(ctx context.Context, orgID int64, scope string, zones, policies []int64) error {
	seen := map[int64]bool{}
	for _, id := range zones {
		if id < 1 || seen[id] {
			return ErrAgentInvalid
		}
		seen[id] = true
		var found bool
		err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&found) }, `SELECT EXISTS(SELECT 1 FROM zones WHERE id=? AND org_id=?)`, id, orgID)
		if err != nil || !found {
			return ErrAgentInvalid
		}
	}
	seen = map[int64]bool{}
	for _, id := range policies {
		if id < 1 || seen[id] {
			return ErrAgentInvalid
		}
		seen[id] = true
		var found bool
		err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&found) }, `SELECT EXISTS(SELECT 1 FROM org_dns_policies WHERE id=? AND org_id=?)`, id, orgID)
		if err != nil || !found {
			return ErrAgentInvalid
		}
	}
	if scope == "all" && len(zones) > 0 {
		return ErrAgentInvalid
	}
	return nil
}

func (s *Service) auditOrgAgent(ctx context.Context, orgID, actorID, targetID int64, event string, details map[string]any) error {
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `INSERT INTO organization_audit (org_id,event,actor_type,actor_id,target_id,details,created_at) VALUES (?,?,?,?,?,?,?)`, orgID, event, "user", actorID, targetID, string(encoded), database.FormatTime(time.Now().UTC()))
	return err
}

func (s *Service) auditOrgAgentToken(ctx context.Context, orgID, tokenID int64, event string, details map[string]any) error {
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`INSERT INTO organization_audit (org_id,event,actor_type,actor_id,target_id,details,created_at)
		 VALUES (?,?,?,?,?,?,?)`, orgID, event, model.ActorToken, tokenID, tokenID, string(encoded), database.FormatTime(time.Now().UTC()))
	return err
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return database.FormatTime(t.UTC())
}
