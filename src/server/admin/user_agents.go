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
)

func (s *Service) ListUserAgents(ctx context.Context, userID int64) ([]OrgAgent, error) {
	if userID < 1 {
		return nil, ErrAgentInvalid
	}
	rows, cancel, err := database.QueryContext(ctx, s.serverDB, database.TimeoutComplex,
		`SELECT id, name, hostname, os, arch, version, tags, status, uptime_seconds,
		 interval_seconds, update_available, update_required_version, policy_state, ip_address, network_addresses, public_addresses, connected_at,
		 last_seen_at, created_at, zone_scope, zone_ids, policy_ids, token_id
		 FROM agents WHERE scope = 'user' AND owner_id = ? ORDER BY name, id`, strconv.FormatInt(userID, 10))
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
		item.Health, err = s.agentHealth(ctx, agentHealthProjection(item))
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ListUserAgentsPage returns a bounded page of one user's agents and total.
func (s *Service) ListUserAgentsPage(ctx context.Context, userID int64, limit, offset int) ([]OrgAgent, int, error) {
	if userID < 1 || limit < 1 || offset < 0 {
		return nil, 0, ErrAgentInvalid
	}
	ownerID := strconv.FormatInt(userID, 10)
	var total int
	if err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM agents WHERE scope = 'user' AND owner_id = ?`, ownerID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.serverDB, database.TimeoutComplex,
		`SELECT id, name, hostname, os, arch, version, tags, status, uptime_seconds,
		 interval_seconds, update_available, update_required_version, policy_state, ip_address, network_addresses, public_addresses, connected_at,
		 last_seen_at, created_at, zone_scope, zone_ids, policy_ids, token_id
		 FROM agents WHERE scope = 'user' AND owner_id = ? ORDER BY name, id LIMIT ? OFFSET ?`, ownerID, limit, offset)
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
		item.Health, err = s.agentHealth(ctx, agentHealthProjection(item))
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

func (s *Service) UserAgentByID(ctx context.Context, userID int64, agentID string) (OrgAgent, error) {
	item, err := s.userAgentByID(ctx, userID, agentID)
	if err != nil {
		return OrgAgent{}, err
	}
	item.Status = derivedAgentStatus(agentHealthProjection(item), time.Now().UTC())
	item.Health, err = s.agentHealth(ctx, agentHealthProjection(item))
	return item, err
}

func (s *Service) UserAgentMetrics(ctx context.Context, userID int64, agentID string, limit int) ([]AgentMetricRecord, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrAgentInvalid
	}
	if _, err := s.UserAgentByID(ctx, userID, agentID); err != nil {
		return nil, err
	}
	return s.agentMetrics(ctx, agentID, limit)
}

func (s *Service) CreateUserAgent(ctx context.Context, userID int64, in OrgAgentInput) (OrgAgentCreated, error) {
	if userID < 1 || validateAgentTags(in.Tags) != nil {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	personalOrgID, err := s.userPersonalOrgID(ctx, userID)
	if err != nil {
		return OrgAgentCreated{}, err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name != "" && !validUserAgentName(in.Name) {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	if in.ZoneScope == "" {
		in.ZoneScope = "all"
	}
	if in.ZoneScope != "all" && in.ZoneScope != "selected" || in.ZoneScope == "all" && len(in.ZoneIDs) != 0 || in.ZoneScope == "selected" && len(in.ZoneIDs) == 0 {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	if err := s.validateOrgAgentAssignments(ctx, personalOrgID, in.ZoneScope, in.ZoneIDs, in.PolicyIDs); err != nil {
		return OrgAgentCreated{}, err
	}
	if in.Name != "" {
		if _, err := s.uniqueUserAgentName(ctx, userID, in.Name, ""); err != nil {
			return OrgAgentCreated{}, err
		}
	}
	in.Tags = slices.Clone(in.Tags)
	for i := range in.Tags {
		in.Tags[i] = strings.TrimSpace(in.Tags[i])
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
	zoneIDs, err := json.Marshal(in.ZoneIDs)
	if err != nil {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	policyIDs, err := json.Marshal(in.PolicyIDs)
	if err != nil {
		return OrgAgentCreated{}, ErrAgentInvalid
	}
	secret, err := security.GenerateToken(security.PrefixUser)
	if err != nil {
		return OrgAgentCreated{}, err
	}
	agentID := uuid.NewString()
	result, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, agent_id, role, org_id, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'owner', ?, ?)`, string(security.OwnerUser), userID, "agent:"+userAgentTokenName(in.Name, agentID),
		security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret), string(security.ScopeAgent), agentID, personalOrgID, nullTime(expires))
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
		 VALUES (?, ?, 'user', ?, ?, ?, 'pending', 60, ?, ?, ?)`, agentID, in.Name, strconv.FormatInt(userID, 10), tokenID, string(tags), in.ZoneScope, string(zoneIDs), string(policyIDs))
	if err != nil {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE id = ?`, tokenID)
		return OrgAgentCreated{}, err
	}
	item, err := s.userAgentByID(ctx, userID, agentID)
	if err != nil {
		return OrgAgentCreated{}, err
	}
	_ = s.auditOrgAgent(ctx, personalOrgID, userID, tokenID, "user.agent.created", map[string]any{"agent_id": agentID, "name": in.Name})
	return OrgAgentCreated{Agent: item, Token: secret, ExpiresAt: expires}, nil
}

func (s *Service) RegisterUserAgent(ctx context.Context, userID, tokenID int64, in AgentRegistration, ip string) (OrgAgent, error) {
	if userID < 1 || tokenID < 1 || validateAgentRegistration(in) != nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	var ownerID int64
	var agentID sql.NullString
	var revoked, expires any
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&ownerID, &agentID, &revoked, &expires) },
		`SELECT owner_id, agent_id, revoked_at, expires_at FROM tokens WHERE id = ? AND owner_type = ? AND scope = ?`,
		tokenID, string(security.OwnerUser), string(security.ScopeAgent))
	if err != nil || ownerID != userID || !agentID.Valid || !database.ScanTime(revoked).IsZero() {
		return OrgAgent{}, ErrAgentConflict
	}
	if expiry := database.ScanTime(expires); !expiry.IsZero() && !time.Now().Before(expiry) {
		return OrgAgent{}, ErrAgentConflict
	}
	item, err := s.userAgentByID(ctx, userID, agentID.String)
	if err != nil || item.TokenID != tokenID || !item.ConnectedAt.IsZero() || item.Status != "pending" {
		return OrgAgent{}, ErrAgentConflict
	}
	name := item.Name
	if name == "" {
		displayName := strings.TrimSpace(in.DisplayName)
		if validUserAgentName(displayName) {
			if _, nameErr := s.uniqueUserAgentName(ctx, userID, displayName, item.ID); nameErr == nil {
				name = displayName
			}
		}
	}
	if name == "" {
		shortHost := strings.SplitN(strings.TrimSuffix(in.Hostname, "."), ".", 2)[0]
		if validUserAgentName(shortHost) {
			name, err = s.uniqueUserAgentNameWithSuffix(ctx, userID, shortHost, item.ID)
		} else {
			name = "agent-" + strings.ToLower(strings.ReplaceAll(uuid.NewString(), "-", "")[:8])
			name, err = s.uniqueUserAgentName(ctx, userID, name, item.ID)
		}
		if err != nil {
			return OrgAgent{}, err
		}
	}
	tags := slices.Clone(in.Tags)
	if len(tags) == 0 {
		tags = slices.Clone(item.Tags)
	}
	for i := range tags {
		tags[i] = strings.TrimSpace(tags[i])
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
		 WHERE id=? AND scope='user' AND owner_id=? AND token_id=? AND connected_at IS NULL AND status='pending'`,
		name, in.Hostname, in.OS, in.Arch, in.Version, string(encodedTags), in.IntervalSeconds, in.InstructionPublicKey,
		normalizeIP(ip), database.FormatTime(now), database.FormatTime(now), database.FormatTime(now),
		item.ID, strconv.FormatInt(userID, 10), tokenID)
	if err != nil {
		return OrgAgent{}, err
	}
	if changed, e := result.RowsAffected(); e != nil || changed != 1 {
		return OrgAgent{}, ErrAgentConflict
	}
	tokenResult, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE tokens SET expires_at=NULL WHERE id=? AND owner_type=? AND owner_id=? AND scope=? AND revoked_at IS NULL`,
		tokenID, string(security.OwnerUser), userID, string(security.ScopeAgent))
	if err != nil {
		return OrgAgent{}, err
	}
	if changed, e := tokenResult.RowsAffected(); e != nil || changed != 1 {
		return OrgAgent{}, ErrAgentConflict
	}
	if orgID, orgErr := s.userPersonalOrgID(ctx, userID); orgErr == nil {
		_ = s.auditOrgAgentToken(ctx, orgID, tokenID, "user.agent.connected", map[string]any{"agent_id": item.ID, "name": name})
	}
	return s.UserAgentByID(ctx, userID, item.ID)
}

func (s *Service) HeartbeatUserAgent(ctx context.Context, userID, tokenID int64, in AgentHeartbeat, ip string) (OrgAgent, error) {
	policyState, policyErr := normalizeAgentPolicyState(in.PolicyState)
	encodedAddresses, addressErr := encodeAgentNetworkAddresses(in.NetworkAddresses)
	encodedPublicAddresses, publicAddressErr := encodeAgentPublicAddresses(in.PublicAddresses)
	instructionPublicKey, instructionKeyErr := canonicalAgentInstructionPublicKey(in.InstructionPublicKey)
	if policyErr != nil || addressErr != nil || publicAddressErr != nil || instructionKeyErr != nil || userID < 1 || tokenID < 1 || in.UptimeSeconds < 0 || !validAgentInterval(in.IntervalSeconds) || len(in.Version) > 100 || len(in.UpdateAvailable) > 100 || len(in.UpdateRequired) > 100 {
		return OrgAgent{}, ErrAgentInvalid
	}
	var agentID string
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&agentID) },
		`SELECT agent_id FROM tokens WHERE id=? AND owner_type=? AND owner_id=? AND scope=? AND revoked_at IS NULL AND agent_id IS NOT NULL`,
		tokenID, string(security.OwnerUser), userID, string(security.ScopeAgent))
	if err != nil {
		return OrgAgent{}, ErrAgentNotFound
	}
	now := time.Now().UTC().Truncate(time.Second)
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET uptime_seconds=?, interval_seconds=?, version=CASE WHEN ?='' THEN version ELSE ? END,
		 update_available=?, update_required_version=?, policy_state=?, ip_address=?, network_addresses=COALESCE(?, network_addresses), public_addresses=COALESCE(?, public_addresses),
		 instruction_public_key=CASE WHEN instruction_public_key='' AND ?<>'' THEN ? ELSE instruction_public_key END, status='online', last_seen_at=?, updated_at=?
		 WHERE id=? AND scope='user' AND owner_id=? AND token_id=? AND connected_at IS NOT NULL`,
		in.UptimeSeconds, in.IntervalSeconds, in.Version, in.Version, in.UpdateAvailable, in.UpdateRequired, policyState,
		normalizeIP(ip), encodedAddresses, encodedPublicAddresses, instructionPublicKey, instructionPublicKey,
		database.FormatTime(now), database.FormatTime(now), agentID, strconv.FormatInt(userID, 10), tokenID)
	if err != nil {
		return OrgAgent{}, err
	}
	if changed, e := result.RowsAffected(); e != nil || changed != 1 {
		return OrgAgent{}, ErrAgentNotFound
	}
	return s.UserAgentByID(ctx, userID, agentID)
}

func (s *Service) ReportUserAgent(ctx context.Context, userID, tokenID int64, samples []AgentMetric, ip string) error {
	if userID < 1 || tokenID < 1 || len(samples) == 0 || len(samples) > maxAgentReportSamples || !slices.IsSortedFunc(samples, func(a, b AgentMetric) int {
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
		`SELECT agent_id FROM tokens WHERE id=? AND owner_type=? AND owner_id=? AND scope=? AND revoked_at IS NULL AND agent_id IS NOT NULL`,
		tokenID, string(security.OwnerUser), userID, string(security.ScopeAgent))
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
				data, marshalErr := json.Marshal(sample.CustomMetrics)
				if marshalErr != nil || len(data) > 16<<10 {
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
			`UPDATE agents SET ip_address=?, status='online', last_seen_at=?, updated_at=?
			 WHERE id=? AND scope='user' AND owner_id=? AND token_id=? AND connected_at IS NOT NULL`,
			normalizeIP(ip), database.FormatTime(now), database.FormatTime(now), agentID, strconv.FormatInt(userID, 10), tokenID)
		if err != nil {
			return err
		}
		if changed, e := result.RowsAffected(); e != nil || changed != 1 {
			return ErrAgentNotFound
		}
		return nil
	})
}

func (s *Service) UserAgentByToken(ctx context.Context, userID, tokenID int64) (OrgAgent, error) {
	var agentID string
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&agentID) },
		`SELECT agent_id FROM tokens WHERE id=? AND owner_type=? AND owner_id=? AND scope=? AND revoked_at IS NULL AND agent_id IS NOT NULL`,
		tokenID, string(security.OwnerUser), userID, string(security.ScopeAgent))
	if err != nil {
		return OrgAgent{}, ErrAgentNotFound
	}
	return s.UserAgentByID(ctx, userID, agentID)
}

func (s *Service) UserAgentInstructions(ctx context.Context, userID, tokenID int64, after uint64, signingKey string) ([][]byte, error) {
	agent, err := s.UserAgentByToken(ctx, userID, tokenID)
	if err != nil || agent.ConnectedAt.IsZero() {
		return nil, ErrAgentNotFound
	}
	if err := s.SyncUserAgentDNSZonePolicy(ctx, userID, agent, signingKey); err != nil {
		return nil, err
	}
	return database.ReadAgentInstructions(ctx, s.serverDB, agent.ID, after)
}

func (s *Service) UpdateUserAgent(ctx context.Context, userID int64, agentID string, in OrgAgentPatch) (OrgAgent, error) {
	item, err := s.userAgentByID(ctx, userID, agentID)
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
		item.Tags = slices.Clone(*in.Tags)
	}
	if in.ZoneScope != nil {
		item.ZoneScope = strings.TrimSpace(*in.ZoneScope)
	}
	if in.ZoneIDs != nil {
		item.ZoneIDs = slices.Clone(*in.ZoneIDs)
		if in.ZoneScope == nil {
			item.ZoneScope = "selected"
		}
	}
	if item.Name == "" || !validUserAgentName(item.Name) || validateAgentTags(item.Tags) != nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	if item.ZoneScope != "all" && item.ZoneScope != "selected" || item.ZoneScope == "all" && len(item.ZoneIDs) > 0 || item.ZoneScope == "selected" && len(item.ZoneIDs) == 0 {
		return OrgAgent{}, ErrAgentInvalid
	}
	if in.PolicyIDs != nil {
		item.PolicyIDs = slices.Clone(*in.PolicyIDs)
	}
	personalOrgID, err := s.userPersonalOrgID(ctx, userID)
	if err != nil {
		return OrgAgent{}, err
	}
	if err := s.validateOrgAgentAssignments(ctx, personalOrgID, item.ZoneScope, item.ZoneIDs, item.PolicyIDs); err != nil {
		return OrgAgent{}, err
	}
	if _, err := s.uniqueUserAgentName(ctx, userID, item.Name, agentID); err != nil {
		return OrgAgent{}, err
	}
	tags, err := json.Marshal(item.Tags)
	if err != nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	zones, err := json.Marshal(item.ZoneIDs)
	if err != nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	policies, err := json.Marshal(item.PolicyIDs)
	if err != nil {
		return OrgAgent{}, ErrAgentInvalid
	}
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET name=?, tags=?, zone_scope=?, zone_ids=?, policy_ids=?, updated_at=? WHERE id=? AND scope='user' AND owner_id=?`,
		item.Name, string(tags), item.ZoneScope, string(zones), string(policies), database.FormatTime(time.Now().UTC()), agentID, strconv.FormatInt(userID, 10))
	if err != nil {
		return OrgAgent{}, err
	}
	if count, e := result.RowsAffected(); e != nil || count != 1 {
		return OrgAgent{}, ErrAgentNotFound
	}
	_ = s.auditOrgAgent(ctx, personalOrgID, userID, item.TokenID, "user.agent.updated", map[string]any{"agent_id": agentID, "name": item.Name})
	return s.UserAgentByID(ctx, userID, agentID)
}

func (s *Service) RegenerateUserAgentToken(ctx context.Context, userID int64, agentID string) (AgentToken, error) {
	var name string
	var oldID int64
	if userID < 1 || database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&name, &oldID) },
		`SELECT name, token_id FROM agents WHERE id=? AND scope='user' AND owner_id=?`, agentID, strconv.FormatInt(userID, 10)) != nil {
		return AgentToken{}, ErrAgentNotFound
	}
	secret, err := security.GenerateToken(security.PrefixUser)
	if err != nil {
		return AgentToken{}, err
	}
	result, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, agent_id, role, org_id, expires_at)
		 SELECT owner_type, owner_id, name || ':rotated:' || ?, ?, ?, ?, scope, agent_id, role, org_id, expires_at
		 FROM tokens WHERE id=? AND owner_type=? AND owner_id=? AND scope=? AND revoked_at IS NULL`,
		strconv.FormatInt(time.Now().UTC().UnixNano(), 10), security.HashToken(secret), security.TokenPrefixDisplay(secret),
		security.TokenLast4(secret), oldID, string(security.OwnerUser), userID, string(security.ScopeAgent))
	if err != nil {
		return AgentToken{}, err
	}
	if inserted, e := result.RowsAffected(); e != nil || inserted != 1 {
		return AgentToken{}, ErrAgentNotFound
	}
	newID, err := result.LastInsertId()
	if err != nil {
		return AgentToken{}, err
	}
	result, err = database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET token_id=?, updated_at=? WHERE id=? AND scope='user' AND owner_id=? AND token_id=?`,
		newID, database.FormatTime(time.Now().UTC()), agentID, strconv.FormatInt(userID, 10), oldID)
	if err != nil {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE id=?`, newID)
		return AgentToken{}, err
	}
	if changed, e := result.RowsAffected(); e != nil || changed != 1 {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE id=?`, newID)
		return AgentToken{}, ErrAgentConflict
	}
	if _, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL`, database.FormatTime(time.Now().UTC()), oldID); err != nil {
		return AgentToken{}, err
	}
	return AgentToken{ID: newID, AgentID: agentID, Name: name, Secret: secret}, nil
}

func (s *Service) RemoveUserAgent(ctx context.Context, userID int64, agentID string) error {
	item, err := s.userAgentByID(ctx, userID, agentID)
	if err != nil {
		return err
	}
	if _, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`DELETE FROM tokens WHERE owner_type=? AND owner_id=? AND scope=? AND agent_id=?`, string(security.OwnerUser), userID, string(security.ScopeAgent), agentID); err != nil {
		return err
	}
	if err := database.WithTransaction(ctx, s.serverDB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM agent_metrics WHERE agent_id=?`, agentID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx,
			`DELETE FROM agents WHERE id=? AND scope='user' AND owner_id=?`, agentID, strconv.FormatInt(userID, 10))
		if err != nil {
			return err
		}
		if count, e := result.RowsAffected(); e != nil || count != 1 {
			return ErrAgentNotFound
		}
		return nil
	}); err != nil {
		return err
	}
	if orgID, orgErr := s.userPersonalOrgID(ctx, userID); orgErr == nil {
		_ = s.auditOrgAgent(ctx, orgID, userID, item.TokenID, "user.agent.deleted", map[string]any{"agent_id": agentID, "name": item.Name})
	}
	return nil
}

func (s *Service) userAgentByID(ctx context.Context, userID int64, id string) (OrgAgent, error) {
	if userID < 1 || strings.TrimSpace(id) == "" {
		return OrgAgent{}, ErrAgentNotFound
	}
	var item OrgAgent
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { var e error; item, e = scanOrgAgent(row.Scan); return e },
		`SELECT id,name,hostname,os,arch,version,tags,status,uptime_seconds,interval_seconds,update_available,update_required_version,policy_state,ip_address,network_addresses,public_addresses,connected_at,last_seen_at,created_at,zone_scope,zone_ids,policy_ids,token_id
		 FROM agents WHERE id=? AND scope='user' AND owner_id=?`, id, strconv.FormatInt(userID, 10))
	if database.IsNotFound(err) {
		return OrgAgent{}, ErrAgentNotFound
	}
	return item, err
}

func (s *Service) userPersonalOrgID(ctx context.Context, userID int64) (int64, error) {
	if userID < 1 {
		return 0, ErrAgentInvalid
	}
	var orgID int64
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&orgID) },
		`SELECT id FROM organizations WHERE owner_id=? AND personal=1`, userID)
	if err != nil {
		return 0, ErrAgentNotFound
	}
	return orgID, nil
}

func (s *Service) uniqueUserAgentName(ctx context.Context, userID int64, name, exclude string) (string, error) {
	name = strings.TrimSpace(name)
	if userID < 1 || !validUserAgentName(name) {
		return "", ErrAgentInvalid
	}
	var exists bool
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&exists) },
		`SELECT EXISTS(SELECT 1 FROM agents WHERE scope='user' AND owner_id=? AND name=? AND id<>?)`, strconv.FormatInt(userID, 10), name, exclude)
	if err != nil {
		return "", err
	}
	if exists {
		return "", ErrAgentConflict
	}
	return name, nil
}

func (s *Service) uniqueUserAgentNameWithSuffix(ctx context.Context, userID int64, base, exclude string) (string, error) {
	for suffix := 1; suffix <= 1000; suffix++ {
		candidate := base
		if suffix > 1 {
			suffixText := strconv.Itoa(suffix)
			prefix := base
			maxPrefix := 100 - len(suffixText) - 1
			if len(prefix) > maxPrefix {
				prefix = strings.TrimRight(prefix[:maxPrefix], "-")
			}
			candidate = prefix + "-" + suffixText
		}
		if _, err := s.uniqueUserAgentName(ctx, userID, candidate, exclude); err == nil {
			return candidate, nil
		} else if err != ErrAgentConflict {
			return "", err
		}
	}
	return "", ErrAgentConflict
}

func validUserAgentName(name string) bool {
	return name != "" && len(name) <= 100 && !strings.ContainsAny(name, "/\x00\r\n")
}

func userAgentTokenName(name, id string) string {
	if name != "" {
		return name
	}
	return "pending-" + id
}
