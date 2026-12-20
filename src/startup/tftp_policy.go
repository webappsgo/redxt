package startup

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/admin"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
)

func (s *Server) refreshTFTPPolicy(ctx context.Context) error {
	if s.TFTP == nil || !s.Config.TFTP.Enabled {
		return nil
	}
	policy, err := tftpservice.ParseSourcePolicy(s.Config.TFTP.AccessCIDRs)
	if err != nil {
		return err
	}
	return s.refreshTFTPPolicyWithBase(ctx, policy)
}

func (s *Server) refreshTFTPPolicyWithBase(ctx context.Context, base tftpservice.SourcePolicy) error {
	now := time.Now().UTC()
	addresses, err := activeAgentTFTPAddresses(ctx, s.ServerDB, s.UsersDB, now)
	if err != nil {
		return err
	}
	policy, err := tftpservice.WithExpiringAddresses(base, addresses)
	if err != nil {
		return err
	}
	networks, err := activeAgentTFTPClientNetworks(ctx, s.ServerDB, s.UsersDB, now)
	if err != nil {
		return err
	}
	policy, err = tftpservice.WithExpiringNetworks(policy, networks)
	if err != nil {
		return err
	}
	if s.TFTP != nil {
		s.TFTP.SetPolicy(policy)
	}
	return nil
}

type tftpAgentRelayIdentity struct {
	scope     string
	ownerID   string
	tokenID   int64
	expiresAt time.Time
	ipAddress sql.NullString
	networks  []byte
}

type tftpRelayAssignment struct {
	AgentID       string `json:"agent_id"`
	SiteID        string `json:"site_id"`
	InterfaceName string `json:"interface_name"`
}

type tftpRelayConfig struct {
	Assignments []tftpRelayAssignment `json:"assignments"`
}

func activeAgentTFTPClientNetworks(ctx context.Context, serverDB, usersDB *database.DB, now time.Time) ([]tftpservice.TimedNetwork, error) {
	if serverDB == nil || usersDB == nil {
		return nil, nil
	}
	activeAgents, err := activeTFTPAgents(ctx, serverDB, usersDB, now)
	if err != nil {
		return nil, err
	}
	if len(activeAgents) == 0 {
		return nil, nil
	}
	rows, cancelScopes, err := database.QueryContext(ctx, usersDB, database.TimeoutSimple,
		`SELECT scopes.org_id, scopes.subnet, scopes.relay, organizations.owner_id, organizations.personal
		 FROM org_dhcp_scopes AS scopes JOIN organizations ON organizations.id = scopes.org_id
		 WHERE scopes.enabled = 1`)
	if err != nil {
		return nil, fmt.Errorf("read DHCP relay client networks for TFTP: %w", err)
	}
	defer cancelScopes()
	result := make([]tftpservice.TimedNetwork, 0)
	for rows.Next() {
		var orgID, orgOwnerID int64
		var subnet string
		var relayJSON []byte
		var personal int
		if err := rows.Scan(&orgID, &subnet, &relayJSON, &orgOwnerID, &personal); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan DHCP relay client network for TFTP: %w", err)
		}
		var relay tftpRelayConfig
		if err := json.Unmarshal(relayJSON, &relay); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("decode DHCP relay assignment for TFTP: %w", err)
		}
		for _, assignment := range relay.Assignments {
			agent, ok := activeAgents[assignment.AgentID]
			if !ok || assignment.SiteID == "" || assignment.InterfaceName == "" || !relayAgentOwnsOrg(agent, orgID, orgOwnerID, personal != 0) {
				continue
			}
			result = append(result, tftpservice.TimedNetwork{
				Network: subnet, AgentID: assignment.AgentID, SiteID: assignment.SiteID,
				InterfaceName: assignment.InterfaceName, ExpiresAt: agent.expiresAt,
			})
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate DHCP relay client networks for TFTP: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close DHCP relay client networks for TFTP: %w", err)
	}
	return result, nil
}

func relayAgentOwnsOrg(agent tftpAgentRelayIdentity, orgID, orgOwnerID int64, personal bool) bool {
	switch agent.scope {
	case "org":
		return agent.ownerID == strconv.FormatInt(orgID, 10)
	case "user":
		return personal && agent.ownerID == strconv.FormatInt(orgOwnerID, 10)
	default:
		return false
	}
}

func activeTFTPAgents(ctx context.Context, serverDB, usersDB *database.DB, now time.Time) (map[string]tftpAgentRelayIdentity, error) {
	activeAgents := make(map[string]tftpAgentRelayIdentity)
	rows, cancel, err := database.QueryContext(ctx, serverDB, database.TimeoutSimple,
		`SELECT id, scope, owner_id, token_id, ip_address, network_addresses, connected_at, last_seen_at
		 FROM agents WHERE connected_at IS NOT NULL AND last_seen_at IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("read active agents for TFTP: %w", err)
	}
	defer cancel()
	for rows.Next() {
		var id, scope string
		var ownerID sql.NullString
		var tokenID int64
		var ipAddress sql.NullString
		var networkAddresses []byte
		var connectedValue, seenValue any
		if err := rows.Scan(&id, &scope, &ownerID, &tokenID, &ipAddress, &networkAddresses, &connectedValue, &seenValue); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan active agent for TFTP: %w", err)
		}
		connectedAt, lastSeenAt := database.ScanTime(connectedValue), database.ScanTime(seenValue)
		expiresAt := lastSeenAt.Add(admin.AgentOfflineAfter)
		if connectedAt.IsZero() || lastSeenAt.IsZero() || !now.Before(expiresAt) || !ownerID.Valid {
			continue
		}
		activeAgents[id] = tftpAgentRelayIdentity{
			scope: scope, ownerID: ownerID.String, expiresAt: expiresAt,
			tokenID: tokenID, ipAddress: ipAddress, networks: networkAddresses,
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate active agents for TFTP: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close active agents for TFTP: %w", err)
	}
	tokens, cancelTokens, err := database.QueryContext(ctx, usersDB, database.TimeoutSimple,
		`SELECT id, agent_id, revoked_at, expires_at FROM tokens WHERE scope = 'agent'`)
	if err != nil {
		return nil, fmt.Errorf("read agent credentials for TFTP: %w", err)
	}
	defer cancelTokens()
	validTokens := make(map[int64]string)
	for tokens.Next() {
		var id int64
		var agentID sql.NullString
		var revokedValue, expiresValue any
		if err := tokens.Scan(&id, &agentID, &revokedValue, &expiresValue); err != nil {
			_ = tokens.Close()
			return nil, fmt.Errorf("scan agent credential for TFTP: %w", err)
		}
		if !agentID.Valid || !database.ScanTime(revokedValue).IsZero() {
			continue
		}
		if expiry := database.ScanTime(expiresValue); !expiry.IsZero() && !now.Before(expiry) {
			continue
		}
		validTokens[id] = agentID.String
	}
	if err := tokens.Err(); err != nil {
		_ = tokens.Close()
		return nil, fmt.Errorf("iterate agent credentials for TFTP: %w", err)
	}
	if err := tokens.Close(); err != nil {
		return nil, fmt.Errorf("close agent credentials for TFTP: %w", err)
	}
	for id, agent := range activeAgents {
		if validTokens[agent.tokenID] != id {
			delete(activeAgents, id)
		}
	}
	return activeAgents, nil
}

func activeAgentTFTPAddresses(ctx context.Context, serverDB, usersDB *database.DB, now time.Time) ([]tftpservice.TimedAddress, error) {
	if serverDB == nil || usersDB == nil {
		return nil, nil
	}
	agents, err := activeTFTPAgents(ctx, serverDB, usersDB, now)
	if err != nil {
		return nil, err
	}
	byAddress := make(map[string]time.Time)
	for _, agent := range agents {
		addresses := make([]string, 0, 1)
		if agent.ipAddress.Valid {
			addresses = append(addresses, agent.ipAddress.String)
		}
		var reportedNetwork []string
		if err := json.Unmarshal(agent.networks, &reportedNetwork); err != nil {
			return nil, fmt.Errorf("decode agent interface addresses: %w", err)
		}
		addresses = append(addresses, reportedNetwork...)
		for _, value := range addresses {
			address := net.ParseIP(value)
			if address == nil || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
				continue
			}
			canonical := address.String()
			if previous, ok := byAddress[canonical]; !ok || agent.expiresAt.After(previous) {
				byAddress[canonical] = agent.expiresAt
			}
		}
	}
	result := make([]tftpservice.TimedAddress, 0, len(byAddress))
	for address, expiresAt := range byAddress {
		result = append(result, tftpservice.TimedAddress{Address: address, ExpiresAt: expiresAt})
	}
	return result, nil
}
