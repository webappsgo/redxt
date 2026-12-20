package admin

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/urlvars"
)

const maxAgentReportSamples = 1000
const maxAgentNetworkAddresses = 8192

// AgentOfflineAfter is the heartbeat grace period used to derive online state.
const AgentOfflineAfter = 90 * time.Second

var (
	ErrAgentNotFound = errors.New("admin: agent not found")
	ErrAgentConflict = errors.New("admin: agent state conflict")
	ErrAgentInvalid  = errors.New("admin: invalid agent data")
)

type Agent struct {
	ID               string    `json:"agent_id"`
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
	TokenID          int64     `json:"-"`
}

type AgentToken struct {
	ID                int64
	AgentID           string
	Name              string
	Secret            string
	Expires           time.Time
	Command           string `json:"-"`
	PowerShellCommand string `json:"-"`
}

// AgentConnectionCommand returns a POSIX command that sends the token on
// standard input instead of exposing it in the agent process arguments.
func AgentConnectionCommand(serverURL, token string) string {
	return "printf '%s\\n' " + quoteAgentShell(token) + " | " + quoteAgentShell(paths.ProjectName()+"-agent") +
		" --server " + quoteAgentShell(serverURL) + " --token-file -"
}

// AgentPowerShellConnectionCommand returns the Windows PowerShell equivalent,
// passing the token through standard input instead of the process arguments.
func AgentPowerShellConnectionCommand(serverURL, token string) string {
	return quoteAgentPowerShell(token) + " | & " + quoteAgentPowerShell(paths.ProjectName()+"-agent.exe") +
		" --server " + quoteAgentPowerShell(serverURL) + " --token-file -"
}

// OrgAgentConnectionCommand adds the organization slug to a safe enrollment command.
func OrgAgentConnectionCommand(serverURL, token, orgSlug string) string {
	return AgentConnectionCommand(serverURL, token) + " --org " + quoteAgentShell(orgSlug)
}

// OrgAgentPowerShellConnectionCommand adds the organization slug to a PowerShell enrollment command.
func OrgAgentPowerShellConnectionCommand(serverURL, token, orgSlug string) string {
	return AgentPowerShellConnectionCommand(serverURL, token) + " --org " + quoteAgentPowerShell(orgSlug)
}

func quoteAgentShell(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func quoteAgentPowerShell(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

type AgentRegistration struct {
	Hostname             string   `json:"hostname"`
	OS                   string   `json:"os"`
	Arch                 string   `json:"arch"`
	Version              string   `json:"version"`
	IntervalSeconds      int      `json:"interval_seconds"`
	Tags                 []string `json:"tags"`
	DisplayName          string   `json:"display_name"`
	InstructionPublicKey string   `json:"instruction_public_key,omitempty"`
}

type AgentHeartbeat struct {
	UptimeSeconds        int64    `json:"uptime_seconds"`
	IntervalSeconds      int      `json:"interval_seconds"`
	Version              string   `json:"version"`
	UpdateAvailable      string   `json:"update_available"`
	UpdateRequired       string   `json:"update_required"`
	PolicyState          string   `json:"policy_state"`
	NetworkAddresses     []string `json:"network_addresses,omitempty"`
	PublicAddresses      []string `json:"public_addresses,omitempty"`
	InstructionPublicKey string   `json:"instruction_public_key,omitempty"`
}

func canonicalAgentInstructionPublicKey(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	key, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(key) != 32 || base64.RawURLEncoding.EncodeToString(key) != value || security.ValidateAgentEncryptionPublicKey(key) != nil {
		return "", ErrAgentInvalid
	}
	return value, nil
}

func encodeAgentPublicAddresses(values []string) (any, error) {
	if values == nil {
		return nil, nil
	}
	if len(values) > 2 {
		return nil, ErrAgentInvalid
	}
	unique := make(map[string]struct{}, len(values))
	familyAddress := make(map[int]string, len(values))
	for _, value := range values {
		ip := net.ParseIP(strings.TrimSpace(value))
		if !urlvars.IsPublicIP(ip) {
			return nil, ErrAgentInvalid
		}
		address := ip.String()
		family := 6
		if ip.To4() != nil {
			family = 4
		}
		if previous, exists := familyAddress[family]; exists && previous != address {
			return nil, ErrAgentInvalid
		}
		familyAddress[family] = address
		unique[address] = struct{}{}
	}
	addresses := make([]string, 0, len(unique))
	for address := range unique {
		addresses = append(addresses, address)
	}
	slices.Sort(addresses)
	encoded, err := json.Marshal(addresses)
	if err != nil {
		return nil, err
	}
	return string(encoded), nil
}

func normalizeAgentNetworkAddresses(values []string) ([]string, error) {
	if len(values) > maxAgentNetworkAddresses {
		return nil, ErrAgentInvalid
	}
	unique := make(map[string]struct{}, len(values))
	for _, value := range values {
		ip := net.ParseIP(strings.TrimSpace(value))
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, ErrAgentInvalid
		}
		unique[ip.String()] = struct{}{}
	}
	addresses := make([]string, 0, len(unique))
	for address := range unique {
		addresses = append(addresses, address)
	}
	slices.Sort(addresses)
	return addresses, nil
}

func encodeAgentNetworkAddresses(values []string) (any, error) {
	if values == nil {
		return nil, nil
	}
	addresses, err := normalizeAgentNetworkAddresses(values)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(addresses)
	if err != nil {
		return nil, ErrAgentInvalid
	}
	return string(encoded), nil
}

func normalizeAgentPolicyState(value string) (string, error) {
	if value == "" {
		return "ok", nil
	}
	if value != "ok" && value != "key_unknown" {
		return "", ErrAgentInvalid
	}
	return value, nil
}

type AgentMetric struct {
	RecordedAt       time.Time      `json:"recorded_at"`
	CPUPercent       *float64       `json:"cpu_percent"`
	MemoryPercent    *float64       `json:"memory_percent"`
	MemoryUsedBytes  *int64         `json:"memory_used_bytes"`
	MemoryTotalBytes *int64         `json:"memory_total_bytes"`
	DiskPercent      *float64       `json:"disk_percent"`
	DiskUsedBytes    *int64         `json:"disk_used_bytes"`
	DiskTotalBytes   *int64         `json:"disk_total_bytes"`
	NetworkRXBytes   *int64         `json:"network_rx_bytes"`
	NetworkTXBytes   *int64         `json:"network_tx_bytes"`
	Load1            *float64       `json:"load_1"`
	Load5            *float64       `json:"load_5"`
	Load15           *float64       `json:"load_15"`
	CustomMetrics    map[string]any `json:"custom_metrics"`
}

type AgentMetricRecord struct {
	ID int64 `json:"id"`
	AgentMetric
}

func (m AgentMetricRecord) CPU() string       { return formatMetricFloat(m.CPUPercent, "%") }
func (m AgentMetricRecord) Memory() string    { return formatMetricFloat(m.MemoryPercent, "%") }
func (m AgentMetricRecord) Disk() string      { return formatMetricFloat(m.DiskPercent, "%") }
func (m AgentMetricRecord) NetworkRX() string { return formatMetricInt(m.NetworkRXBytes) }
func (m AgentMetricRecord) NetworkTX() string { return formatMetricInt(m.NetworkTXBytes) }
func (m AgentMetricRecord) Load() string {
	return formatMetricFloat(m.Load1, "") + " / " + formatMetricFloat(m.Load5, "") + " / " + formatMetricFloat(m.Load15, "")
}

func formatMetricFloat(value *float64, suffix string) string {
	if value == nil {
		return "—"
	}
	return strconv.FormatFloat(*value, 'f', -1, 64) + suffix
}

func formatMetricInt(value *int64) string {
	if value == nil {
		return "—"
	}
	return strconv.FormatInt(*value, 10)
}

func (s *Service) UpdateAdminAgent(ctx context.Context, id, name string, tags []string) (Agent, error) {
	name = strings.TrimSpace(name)
	if id == "" || name == "" || len(name) > 100 || strings.ContainsAny(name, "\x00\r\n") || validateAgentTags(tags) != nil {
		return Agent{}, ErrAgentInvalid
	}
	name, err := s.uniqueAgentName(ctx, name, "", id)
	if err != nil {
		return Agent{}, err
	}
	for i := range tags {
		tags[i] = strings.TrimSpace(tags[i])
	}
	encoded, err := json.Marshal(tags)
	if err != nil {
		return Agent{}, ErrAgentInvalid
	}
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET name = ?, tags = ?, updated_at = ? WHERE id = ? AND scope = 'admin'`,
		name, string(encoded), database.FormatTime(time.Now().UTC()), id)
	if err != nil {
		return Agent{}, err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return Agent{}, ErrAgentNotFound
	}
	return s.AgentByID(ctx, id)
}

func (s *Service) RemoveAdminAgent(ctx context.Context, id string) error {
	var tokenID int64
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&tokenID) },
		`SELECT token_id FROM agents WHERE id = ? AND scope = 'admin'`, id)
	if err != nil {
		return ErrAgentNotFound
	}
	if _, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`DELETE FROM tokens WHERE id = ? AND scope = ?`, tokenID, string(security.ScopeAgent)); err != nil {
		return err
	}
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`DELETE FROM agents WHERE id = ? AND scope = 'admin'`, id)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return ErrAgentNotFound
	}
	return nil
}

func (s *Service) RegenerateAdminAgentToken(ctx context.Context, id string) (AgentToken, error) {
	var ownerID, oldID int64
	var name string
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&name, &oldID) },
		`SELECT name, token_id FROM agents WHERE id = ? AND scope = 'admin'`, id)
	if err != nil {
		return AgentToken{}, ErrAgentNotFound
	}
	if err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&ownerID) }, `SELECT owner_id FROM tokens WHERE id = ? AND scope = ?`, oldID, string(security.ScopeAgent)); err != nil {
		return AgentToken{}, ErrAgentNotFound
	}
	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		return AgentToken{}, err
	}
	result, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, agent_id)
		 SELECT owner_type, owner_id, name || ':rotated:' || ?, ?, ?, ?, scope, agent_id FROM tokens WHERE id = ? AND revoked_at IS NULL`,
		strconv.FormatInt(time.Now().UTC().UnixNano(), 10), security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret), oldID)
	if err != nil {
		return AgentToken{}, err
	}
	newID, err := result.LastInsertId()
	if err != nil {
		return AgentToken{}, err
	}
	result, err = database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET token_id = ?, updated_at = ? WHERE id = ? AND token_id = ?`,
		newID, database.FormatTime(time.Now().UTC()), id, oldID)
	if err != nil {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE id = ?`, newID)
		return AgentToken{}, err
	}
	if count, e := result.RowsAffected(); e != nil || count != 1 {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE id = ?`, newID)
		return AgentToken{}, ErrAgentConflict
	}
	if _, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, database.FormatTime(time.Now().UTC()), oldID); err != nil {
		return AgentToken{}, err
	}
	return AgentToken{ID: newID, AgentID: id, Name: name, Secret: secret}, nil
}

func (s *Service) AdminAgentMetrics(ctx context.Context, id string, limit int) ([]AgentMetricRecord, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrAgentInvalid
	}
	if _, err := s.AgentByID(ctx, id); err != nil {
		return nil, err
	}
	return s.agentMetrics(ctx, id, limit)
}

func (s *Service) agentMetrics(ctx context.Context, id string, limit int) ([]AgentMetricRecord, error) {
	rows, cancel, err := database.QueryContext(ctx, s.serverDB, database.TimeoutSimple,
		`SELECT id, recorded_at, cpu_percent, memory_percent, memory_used_bytes, memory_total_bytes,
		 disk_percent, disk_used_bytes, disk_total_bytes, network_rx_bytes, network_tx_bytes,
		 load_1, load_5, load_15, custom_metrics FROM agent_metrics WHERE agent_id = ? ORDER BY recorded_at DESC, id DESC LIMIT ?`, id, limit)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var records []AgentMetricRecord
	for rows.Next() {
		var record AgentMetricRecord
		var recorded any
		var cpu, memory, disk, load1, load5, load15 sql.NullFloat64
		var memUsed, memTotal, diskUsed, diskTotal, rx, tx sql.NullInt64
		var custom string
		if err := rows.Scan(&record.ID, &recorded, &cpu, &memory, &memUsed, &memTotal,
			&disk, &diskUsed, &diskTotal, &rx, &tx, &load1, &load5, &load15, &custom); err != nil {
			return nil, err
		}
		record.RecordedAt = database.ScanTime(recorded)
		record.CPUPercent, record.MemoryPercent, record.DiskPercent = nullFloat(cpu), nullFloat(memory), nullFloat(disk)
		record.MemoryUsedBytes, record.MemoryTotalBytes = nullInt(memUsed), nullInt(memTotal)
		record.DiskUsedBytes, record.DiskTotalBytes = nullInt(diskUsed), nullInt(diskTotal)
		record.NetworkRXBytes, record.NetworkTXBytes = nullInt(rx), nullInt(tx)
		record.Load1, record.Load5, record.Load15 = nullFloat(load1), nullFloat(load5), nullFloat(load15)
		if custom != "" {
			if err := json.Unmarshal([]byte(custom), &record.CustomMetrics); err != nil {
				return nil, err
			}
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func nullFloat(value sql.NullFloat64) *float64 {
	if !value.Valid {
		return nil
	}
	return &value.Float64
}

func nullInt(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	return &value.Int64
}

// CreateAgentToken makes the short-lived, one-use registration credential
// shown to an administrator. Once registered, the token remains active
// until it is revoked or regenerated.
func (s *Service) CreateAgentToken(ctx context.Context, adminID int64, name string, tags []string) (AgentToken, error) {
	name = strings.TrimSpace(name)
	if adminID < 1 || len(name) > 100 || strings.ContainsAny(name, "\x00\r\n") || validateAgentTags(tags) != nil {
		return AgentToken{}, ErrAgentInvalid
	}
	for i := range tags {
		tags[i] = strings.TrimSpace(tags[i])
	}
	if name == "" {
		suffix, err := security.RandomString(8)
		if err != nil {
			return AgentToken{}, err
		}
		name = "agent-" + strings.ToLower(suffix)
	}
	admin, err := s.store.AdminByID(ctx, adminID)
	if err != nil || admin.Disabled {
		return AgentToken{}, ErrAgentConflict
	}
	name, err = s.uniqueAgentName(ctx, name, name, "")
	if err != nil {
		return AgentToken{}, err
	}
	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		return AgentToken{}, err
	}
	agentID := uuid.NewString()
	encodedTags, err := json.Marshal(tags)
	if err != nil {
		return AgentToken{}, ErrAgentInvalid
	}
	expires := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	result, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, agent_id, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(security.OwnerAdmin), adminID, "agent:"+name, security.HashToken(secret),
		security.TokenPrefixDisplay(secret), security.TokenLast4(secret), string(security.ScopeAgent), agentID, database.FormatTime(expires))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return AgentToken{}, ErrAgentConflict
		}
		return AgentToken{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return AgentToken{}, err
	}
	_, err = database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`INSERT INTO agents (id, name, scope, owner_id, token_id, tags, status, interval_seconds)
		 VALUES (?, ?, 'admin', NULL, ?, ?, 'pending', 60)`, agentID, name, id, string(encodedTags))
	if err != nil {
		_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `DELETE FROM tokens WHERE id = ?`, id)
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return AgentToken{}, ErrAgentConflict
		}
		return AgentToken{}, err
	}
	return AgentToken{ID: id, AgentID: agentID, Name: name, Secret: secret, Expires: expires}, nil
}

// RegisterAdminAgent binds an unregistered admin agent token to one agent
// and keeps the two SQLite files consistent with compensating cleanup.
func (s *Service) RegisterAdminAgent(ctx context.Context, tokenID int64, in AgentRegistration, ip string) (Agent, error) {
	if tokenID < 1 || validateAgentRegistration(in) != nil {
		return Agent{}, ErrAgentInvalid
	}
	var ownerID int64
	var agentID sql.NullString
	var revoked, expires any
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&ownerID, &agentID, &revoked, &expires) },
		`SELECT owner_id, agent_id, revoked_at, expires_at FROM tokens
		 WHERE id = ? AND owner_type = ? AND scope = ?`, tokenID,
		string(security.OwnerAdmin), string(security.ScopeAgent))
	if err != nil || !agentID.Valid || !database.ScanTime(revoked).IsZero() {
		return Agent{}, ErrAgentConflict
	}
	if expiry := database.ScanTime(expires); !expiry.IsZero() && !time.Now().Before(expiry) {
		return Agent{}, ErrAgentConflict
	}
	admin, err := s.store.AdminByID(ctx, ownerID)
	if err != nil || admin.Disabled {
		return Agent{}, ErrAgentConflict
	}
	var connected any
	err = database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&connected) },
		`SELECT connected_at FROM agents WHERE id = ? AND token_id = ? AND scope = 'admin' AND status = 'pending'`,
		agentID.String, tokenID)
	if err != nil || !database.ScanTime(connected).IsZero() {
		return Agent{}, ErrAgentConflict
	}
	name, err := s.uniqueAgentName(ctx, in.DisplayName, in.Hostname, agentID.String)
	if err != nil {
		return Agent{}, err
	}
	for i := range in.Tags {
		in.Tags[i] = strings.TrimSpace(in.Tags[i])
	}
	tags, err := json.Marshal(in.Tags)
	if err != nil {
		return Agent{}, ErrAgentInvalid
	}
	now := time.Now().UTC().Truncate(time.Second)
	if len(in.Tags) == 0 {
		err = database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
			func(row *sql.Row) error { return row.Scan(&tags) }, `SELECT tags FROM agents WHERE id = ?`, agentID.String)
		if err != nil {
			return Agent{}, ErrAgentNotFound
		}
	}
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET name = ?, hostname = ?, os = ?, arch = ?, version = ?, tags = ?, interval_seconds = ?, instruction_public_key = ?,
		 status = 'online', ip_address = ?, connected_at = ?, last_seen_at = ?, updated_at = ?
		 WHERE id = ? AND token_id = ? AND scope = 'admin' AND connected_at IS NULL AND status = 'pending'`,
		name, in.Hostname, in.OS, in.Arch, in.Version, string(tags), in.IntervalSeconds, in.InstructionPublicKey, normalizeIP(ip),
		database.FormatTime(now), database.FormatTime(now), database.FormatTime(now), agentID.String, tokenID)
	if err != nil {
		return Agent{}, err
	}
	updated, err := result.RowsAffected()
	if err != nil || updated != 1 {
		return Agent{}, ErrAgentConflict
	}
	result, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE tokens SET expires_at = NULL, last_used_at = ?
		 WHERE id = ? AND owner_type = ? AND scope = ? AND agent_id = ? AND revoked_at IS NULL`,
		database.FormatTime(now), tokenID, string(security.OwnerAdmin), string(security.ScopeAgent), agentID.String)
	if err != nil {
		_, _ = database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
			`UPDATE agents SET status = 'pending', connected_at = NULL, last_seen_at = NULL WHERE id = ? AND token_id = ?`, agentID.String, tokenID)
		return Agent{}, err
	}
	claimed, err := result.RowsAffected()
	if err != nil || claimed != 1 {
		_, _ = database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
			`UPDATE agents SET status = 'pending', connected_at = NULL, last_seen_at = NULL WHERE id = ? AND token_id = ?`, agentID.String, tokenID)
		return Agent{}, ErrAgentConflict
	}
	return s.AgentByID(ctx, agentID.String)
}

func (s *Service) uniqueAgentName(ctx context.Context, displayName, hostname, excludeID string) (string, error) {
	base := strings.TrimSpace(displayName)
	if base == "" {
		base = hostname
	}
	if len(base) > 100 || strings.ContainsAny(base, "/\x00\r\n") {
		return "", ErrAgentInvalid
	}
	for suffix := 1; suffix < 10000; suffix++ {
		candidate := base
		if suffix > 1 {
			candidate = fmt.Sprintf("%s-%d", base, suffix)
		}
		var exists bool
		err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
			func(row *sql.Row) error { return row.Scan(&exists) },
			`SELECT EXISTS(SELECT 1 FROM agents WHERE scope = 'admin' AND owner_id IS NULL AND name = ? AND id <> ?)`, candidate, excludeID)
		if err != nil {
			return "", err
		}
		if !exists {
			return candidate, nil
		}
	}
	return "", ErrAgentConflict
}

// HeartbeatAdminAgent stores the timestamp and uptime for the agent bound to
// tokenID. Agent identity is resolved from the token row, never from a body ID.
func (s *Service) HeartbeatAdminAgent(ctx context.Context, tokenID int64, in AgentHeartbeat, ip string) (Agent, error) {
	policyState, policyErr := normalizeAgentPolicyState(in.PolicyState)
	encodedAddresses, addressErr := encodeAgentNetworkAddresses(in.NetworkAddresses)
	encodedPublicAddresses, publicAddressErr := encodeAgentPublicAddresses(in.PublicAddresses)
	instructionPublicKey, instructionKeyErr := canonicalAgentInstructionPublicKey(in.InstructionPublicKey)
	if policyErr != nil || addressErr != nil || publicAddressErr != nil || instructionKeyErr != nil || tokenID < 1 || in.UptimeSeconds < 0 || !validAgentInterval(in.IntervalSeconds) || len(in.Version) > 100 || len(in.UpdateAvailable) > 100 {
		return Agent{}, ErrAgentInvalid
	}
	var id string
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&id) },
		`SELECT agent_id FROM tokens WHERE id = ? AND owner_type = ? AND scope = ?
		 AND revoked_at IS NULL AND agent_id IS NOT NULL`,
		tokenID, string(security.OwnerAdmin), string(security.ScopeAgent))
	if err != nil {
		return Agent{}, ErrAgentNotFound
	}
	now := time.Now().UTC().Truncate(time.Second)
	result, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
		`UPDATE agents SET uptime_seconds = ?, interval_seconds = ?, version = CASE WHEN ? = '' THEN version ELSE ? END,
		 update_available = ?, update_required_version = ?, policy_state = ?, network_addresses = COALESCE(?, network_addresses), public_addresses = COALESCE(?, public_addresses),
		 instruction_public_key = CASE WHEN instruction_public_key = '' AND ? <> '' THEN ? ELSE instruction_public_key END,
		 ip_address = ?, status = 'online', last_seen_at = ?, updated_at = ?
		 WHERE id = ? AND scope = 'admin' AND token_id = ? AND connected_at IS NOT NULL`,
		in.UptimeSeconds, in.IntervalSeconds, in.Version, in.Version, in.UpdateAvailable, in.UpdateRequired, policyState, encodedAddresses, encodedPublicAddresses,
		instructionPublicKey, instructionPublicKey, normalizeIP(ip), database.FormatTime(now),
		database.FormatTime(now), id, tokenID)
	if err != nil {
		return Agent{}, err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return Agent{}, ErrAgentNotFound
	}
	return s.AgentByID(ctx, id)
}

// ReportAdminAgent inserts one bounded batch of samples and refreshes liveness.
func (s *Service) ReportAdminAgent(ctx context.Context, tokenID int64, samples []AgentMetric, ip string) error {
	if tokenID < 1 || len(samples) == 0 || len(samples) > maxAgentReportSamples {
		return ErrAgentInvalid
	}
	if !slices.IsSortedFunc(samples, func(a, b AgentMetric) int {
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
	var id string
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&id) },
		`SELECT agent_id FROM tokens WHERE id = ? AND owner_type = ? AND scope = ?
		 AND revoked_at IS NULL AND agent_id IS NOT NULL`,
		tokenID, string(security.OwnerAdmin), string(security.ScopeAgent))
	if err != nil {
		return ErrAgentNotFound
	}
	now := time.Now().UTC().Truncate(time.Second)
	err = database.WithTransaction(ctx, s.serverDB, func(tx *sql.Tx) error {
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
				`INSERT INTO agent_metrics (agent_id, cpu_percent, memory_percent, memory_used_bytes,
				 memory_total_bytes, disk_percent, disk_used_bytes, disk_total_bytes, network_rx_bytes,
				 network_tx_bytes, load_1, load_5, load_15, custom_metrics, recorded_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				id, sample.CPUPercent, sample.MemoryPercent, sample.MemoryUsedBytes,
				sample.MemoryTotalBytes, sample.DiskPercent, sample.DiskUsedBytes,
				sample.DiskTotalBytes, sample.NetworkRXBytes, sample.NetworkTXBytes,
				sample.Load1, sample.Load5, sample.Load15, custom, database.FormatTime(sample.RecordedAt.UTC()))
			if err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE agents SET ip_address = ?, status = 'online', last_seen_at = ?, updated_at = ?
			 WHERE id = ? AND scope = 'admin' AND token_id = ? AND connected_at IS NOT NULL`,
			normalizeIP(ip), database.FormatTime(now), database.FormatTime(now), id, tokenID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrAgentNotFound
		}
		return nil
	})
	return err
}

// ListAdminAgents returns registered agents owned by Server Admins.
func (s *Service) ListAdminAgents(ctx context.Context) ([]Agent, error) {
	rows, cancel, err := database.QueryContext(ctx, s.serverDB, database.TimeoutSimple,
		`SELECT id, name, hostname, os, arch, version, tags, status, uptime_seconds, interval_seconds, update_available, update_required_version, policy_state,
		 ip_address, network_addresses, public_addresses, connected_at, last_seen_at, created_at, token_id
		 FROM agents WHERE scope = 'admin' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var out []Agent
	for rows.Next() {
		var a Agent
		var hostname, osName, arch, version, ip sql.NullString
		var tags, networkAddresses, publicAddresses string
		var connected, seen, created any
		if err := rows.Scan(&a.ID, &a.Name, &hostname, &osName, &arch, &version,
			&tags, &a.Status, &a.UptimeSeconds, &a.IntervalSeconds, &a.UpdateAvailable, &a.UpdateRequired, &a.PolicyState, &ip, &networkAddresses, &publicAddresses, &connected, &seen,
			&created, &a.TokenID); err != nil {
			return nil, err
		}
		a.Hostname, a.OS, a.Arch, a.Version, a.IPAddress = hostname.String, osName.String, arch.String, version.String, ip.String
		if err := json.Unmarshal([]byte(networkAddresses), &a.NetworkAddresses); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(publicAddresses), &a.PublicAddresses); err != nil {
			return nil, err
		}
		if tags != "" {
			if err := json.Unmarshal([]byte(tags), &a.Tags); err != nil {
				return nil, err
			}
		}
		a.ConnectedAt, a.LastSeenAt, a.CreatedAt = database.ScanTime(connected), database.ScanTime(seen), database.ScanTime(created)
		a.Status = derivedAgentStatus(a, time.Now().UTC())
		a.Health, err = s.agentHealth(ctx, a)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AgentByID returns one agent without exposing token material.
func (s *Service) AgentByID(ctx context.Context, id string) (Agent, error) {
	var a Agent
	var hostname, osName, arch, version, ip sql.NullString
	var tags, networkAddresses, publicAddresses string
	var connected, seen, created any
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&a.ID, &a.Name, &hostname, &osName, &arch, &version,
				&tags, &a.Status, &a.UptimeSeconds, &a.IntervalSeconds, &a.UpdateAvailable, &a.UpdateRequired, &a.PolicyState, &ip, &networkAddresses, &publicAddresses, &connected, &seen,
				&created, &a.TokenID)
		},
		`SELECT id, name, hostname, os, arch, version, tags, status, uptime_seconds, interval_seconds, update_available, update_required_version, policy_state,
		 ip_address, network_addresses, public_addresses, connected_at, last_seen_at, created_at, token_id
			 FROM agents WHERE id = ? AND scope = 'admin'`, id)
	if err != nil {
		return Agent{}, ErrAgentNotFound
	}
	if tags != "" {
		if err := json.Unmarshal([]byte(tags), &a.Tags); err != nil {
			return Agent{}, err
		}
	}
	a.Hostname, a.OS, a.Arch, a.Version, a.IPAddress = hostname.String, osName.String, arch.String, version.String, ip.String
	if err := json.Unmarshal([]byte(networkAddresses), &a.NetworkAddresses); err != nil {
		return Agent{}, err
	}
	if err := json.Unmarshal([]byte(publicAddresses), &a.PublicAddresses); err != nil {
		return Agent{}, err
	}
	a.ConnectedAt, a.LastSeenAt, a.CreatedAt = database.ScanTime(connected), database.ScanTime(seen), database.ScanTime(created)
	a.Status = derivedAgentStatus(a, time.Now().UTC())
	a.Health, err = s.agentHealth(ctx, a)
	if err != nil {
		return Agent{}, err
	}
	return a, nil
}

func (s *Service) AgentByName(ctx context.Context, name string) (Agent, error) {
	var id string
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&id) },
		`SELECT id FROM agents WHERE name = ? AND scope = 'admin'`, name)
	if err != nil {
		return Agent{}, ErrAgentNotFound
	}
	return s.AgentByID(ctx, id)
}

func (s *Service) agentHealth(ctx context.Context, agent Agent) (string, error) {
	if agent.Status == "offline" {
		return "error", nil
	}
	if agent.PolicyState == "key_unknown" {
		return "warn", nil
	}
	var cpu, memory, disk sql.NullFloat64
	var recorded any
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&cpu, &memory, &disk, &recorded) },
		`SELECT cpu_percent, memory_percent, disk_percent, recorded_at FROM agent_metrics WHERE agent_id = ? ORDER BY recorded_at DESC, id DESC LIMIT 1`, agent.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return "warn", nil
	}
	if err != nil {
		return "", err
	}
	if time.Since(database.ScanTime(recorded)) > 3*time.Duration(agent.IntervalSeconds)*time.Second {
		return "warn", nil
	}
	for _, value := range []sql.NullFloat64{cpu, memory, disk} {
		if value.Valid && value.Float64 >= 95 {
			return "error", nil
		}
	}
	for _, value := range []sql.NullFloat64{cpu, memory, disk} {
		if value.Valid && value.Float64 >= 80 {
			return "warn", nil
		}
	}
	return "good", nil
}

func derivedAgentStatus(a Agent, now time.Time) string {
	if a.ConnectedAt.IsZero() {
		return "pending"
	}
	if a.LastSeenAt.IsZero() || now.Sub(a.LastSeenAt) > AgentOfflineAfter {
		return "offline"
	}
	return "online"
}

func validateAgentMetric(sample AgentMetric, now time.Time) error {
	if sample.RecordedAt.IsZero() || sample.RecordedAt.After(now.Add(5*time.Minute)) {
		return ErrAgentInvalid
	}
	for _, value := range []*float64{sample.CPUPercent, sample.MemoryPercent, sample.DiskPercent} {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0 || *value > 100) {
			return ErrAgentInvalid
		}
	}
	for _, value := range []*float64{sample.Load1, sample.Load5, sample.Load15} {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0) {
			return ErrAgentInvalid
		}
	}
	for _, value := range []*int64{sample.MemoryUsedBytes, sample.MemoryTotalBytes, sample.DiskUsedBytes, sample.DiskTotalBytes, sample.NetworkRXBytes, sample.NetworkTXBytes} {
		if value != nil && *value < 0 {
			return ErrAgentInvalid
		}
	}
	if sample.MemoryUsedBytes != nil && sample.MemoryTotalBytes != nil && *sample.MemoryUsedBytes > *sample.MemoryTotalBytes ||
		sample.DiskUsedBytes != nil && sample.DiskTotalBytes != nil && *sample.DiskUsedBytes > *sample.DiskTotalBytes {
		return ErrAgentInvalid
	}
	return nil
}

func validateAgentRegistration(in AgentRegistration) error {
	if !validAgentInterval(in.IntervalSeconds) || strings.TrimSpace(in.Hostname) == "" || len(in.Hostname) > 253 || strings.ContainsAny(in.Hostname, "\x00\r\n") ||
		len(in.Version) == 0 || len(in.Version) > 100 || strings.ContainsAny(in.Version, "\x00\r\n") {
		return ErrAgentInvalid
	}
	if net.ParseIP(in.Hostname) == nil {
		for _, label := range strings.Split(strings.TrimSuffix(in.Hostname, "."), ".") {
			if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return ErrAgentInvalid
			}
			for _, c := range label {
				switch {
				case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
				default:
					return ErrAgentInvalid
				}
			}
		}
	}
	switch in.OS {
	case "linux", "darwin", "windows", "freebsd":
	default:
		return ErrAgentInvalid
	}
	if in.Arch != "amd64" && in.Arch != "arm64" {
		return ErrAgentInvalid
	}
	if validateAgentTags(in.Tags) != nil || len(in.DisplayName) > 100 || strings.ContainsAny(in.DisplayName, "\x00\r\n") {
		return ErrAgentInvalid
	}
	if _, err := canonicalAgentInstructionPublicKey(in.InstructionPublicKey); err != nil {
		return ErrAgentInvalid
	}
	return nil
}

const maxAgentIntervalSeconds = int64((1<<63 - 1) / int64(time.Second) / 3)

func validAgentInterval(seconds int) bool {
	return seconds > 0 && int64(seconds) <= maxAgentIntervalSeconds
}

func validateAgentTags(tags []string) error {
	if len(tags) > 32 {
		return ErrAgentInvalid
	}
	seen := map[string]bool{}
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || len(tag) > 64 || strings.ContainsAny(tag, "\x00\r\n") || seen[tag] {
			return ErrAgentInvalid
		}
		seen[tag] = true
	}
	return nil
}

func normalizeIP(raw string) string {
	host, _, err := net.SplitHostPort(raw)
	if err == nil {
		raw = host
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return ""
}
