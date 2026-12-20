package startup

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/service"
)

type dhcpRelayScope struct {
	orgID    int64
	ownerID  int64
	family   string
	relay    []byte
	personal bool
}

type dhcpRelayAgent struct {
	scope           string
	ownerID         string
	tokenID         int64
	observedAddress string
	networks        []byte
}

func newOrgDHCPv4RelayResolver(serverDB, usersDB *database.DB, serverID netip.Addr, leaseSeconds uint32) service.OrgDHCPv4ScopeResolver {
	return func(ctx context.Context, request dhcpv4.Request) (service.OrgDHCPv4Assignment, error) {
		if request.PeerPort != dhcpv4.DHCPServerPort || request.Packet.GIAddr.To4() == nil ||
			!serverID.Is4() || !serverID.IsGlobalUnicast() || serverID.IsLoopback() || serverID.IsLinkLocalUnicast() {
			return service.OrgDHCPv4Assignment{}, service.ErrNotFound
		}
		identity, err := dhcpv4.ParseRelayAgentInformation(request.Packet.Options[dhcpv4.OptionRelayAgentInformation])
		if err != nil {
			return service.OrgDHCPv4Assignment{}, service.ErrNotFound
		}
		peer, ok := netip.AddrFromSlice(request.PeerIP)
		if !ok {
			return service.OrgDHCPv4Assignment{}, service.ErrNotFound
		}
		link, ok := netip.AddrFromSlice(request.Packet.GIAddr.To4())
		if !ok {
			return service.OrgDHCPv4Assignment{}, service.ErrNotFound
		}
		scope, identityFields, err := authorizeDHCPRelay(ctx, serverDB, usersDB,
			identity.AgentID, identity.ScopeID, "ipv4", peer.Unmap(), link.Unmap(), time.Now().UTC(), func(assignment tftpRelayAssignment) bool {
				return assignment.AgentID == identity.AgentID && identity.CircuitID == dhcpv4.RelayCircuitID(identity.ScopeID, assignment.SiteID, assignment.InterfaceName)
			})
		if err != nil {
			return service.OrgDHCPv4Assignment{}, service.ErrNotFound
		}
		return service.OrgDHCPv4Assignment{
			OrgID: scope.orgID, ScopeID: identity.ScopeID, ServerIdentifier: serverID,
			LeaseSeconds: leaseSeconds, RelayAgentID: identity.AgentID,
			RelaySiteID: identityFields.siteID, RelayInterface: identityFields.interfaceName,
		}, nil
	}
}

// NewOrgDHCPv4RelayResolver returns the authenticated relay-scope resolver used
// by the DHCPv4 service for agent-forwarded client packets.
func NewOrgDHCPv4RelayResolver(serverDB, usersDB *database.DB, serverID netip.Addr,
	leaseSeconds uint32) service.OrgDHCPv4ScopeResolver {
	return newOrgDHCPv4RelayResolver(serverDB, usersDB, serverID, leaseSeconds)
}

func newOrgDHCPv4ScopeResolver(serverDB, usersDB *database.DB, nodeID string, serverID netip.Addr,
	leaseSeconds uint32) service.OrgDHCPv4ScopeResolver {
	return newOrgDHCPv4ScopeResolverWithLookup(serverDB, usersDB, nodeID, serverID, leaseSeconds, systemDHCPInterfaceLookup)
}

func newOrgDHCPv4ScopeResolverWithLookup(serverDB, usersDB *database.DB, nodeID string, serverID netip.Addr,
	leaseSeconds uint32, lookup dhcpInterfaceLookup) service.OrgDHCPv4ScopeResolver {
	relayResolver := newOrgDHCPv4RelayResolver(serverDB, usersDB, serverID, leaseSeconds)
	return func(ctx context.Context, request dhcpv4.Request) (service.OrgDHCPv4Assignment, error) {
		if request.PeerPort != dhcpv4.DHCPClientPort {
			return relayResolver(ctx, request)
		}
		if request.Packet.GIAddr.To4() != nil && !request.Packet.GIAddr.To4().IsUnspecified() ||
			len(request.Packet.Options[dhcpv4.OptionRelayAgentInformation]) > 0 {
			return service.OrgDHCPv4Assignment{}, service.ErrNotFound
		}
		binding, err := resolveDirectOrgDHCPv4(ctx, usersDB, nodeID, request.PeerIP,
			request.PeerPort, request.InterfaceIndex, request.LocalIP, request.DestinationIP, lookup)
		if err != nil {
			return service.OrgDHCPv4Assignment{}, err
		}
		return service.OrgDHCPv4Assignment{
			OrgID: binding.orgID, ScopeID: binding.scopeID, ServerIdentifier: binding.serverAddress,
			LeaseSeconds: leaseSeconds,
		}, nil
	}
}

func newOrgDHCPv6RelayResolverWithAddress(serverDB, usersDB *database.DB, serverDUID []byte,
	serverAddress netip.Addr, leaseSeconds uint32) service.OrgDHCPv6ScopeResolver {
	return func(ctx context.Context, request dhcpv6.Request) (service.OrgDHCPv6Assignment, error) {
		if request.PeerPort != dhcpv6.ServerPort || len(request.RelayChain) == 0 {
			return service.OrgDHCPv6Assignment{}, service.ErrNotFound
		}
		for _, relay := range request.RelayChain {
			for _, option := range relay.Options {
				if option.Code != dhcpv6.OptionInterfaceID {
					continue
				}
				identity, err := dhcpv6.ParseRelayInterfaceID(option.Data)
				if err != nil {
					continue
				}
				peer := request.PeerIP.Unmap()
				link := relay.LinkAddress.Unmap()
				scope, _, authorizeErr := authorizeDHCPRelay(ctx, serverDB, usersDB,
					identity.AgentID, identity.ScopeID, "ipv6", peer, link, time.Now().UTC(), func(assignment tftpRelayAssignment) bool {
						return assignment.AgentID == identity.AgentID && assignment.SiteID == identity.SiteID && assignment.InterfaceName == identity.InterfaceName
					})
				if authorizeErr != nil {
					continue
				}
				return service.OrgDHCPv6Assignment{
					OrgID: scope.orgID, ScopeID: identity.ScopeID, ServerDUID: append([]byte(nil), serverDUID...),
					ServerAddress: serverAddress,
					LeaseSeconds:  leaseSeconds, RelayAgentID: identity.AgentID,
					RelaySiteID: identity.SiteID, RelayInterface: identity.InterfaceName,
				}, nil
			}
		}
		return service.OrgDHCPv6Assignment{}, service.ErrNotFound
	}
}

func newOrgDHCPv6ScopeResolver(serverDB, usersDB *database.DB, nodeID string, serverDUID []byte,
	leaseSeconds uint32) service.OrgDHCPv6ScopeResolver {
	return newOrgDHCPv6ScopeResolverWithServerAddress(serverDB, usersDB, nodeID, serverDUID, netip.Addr{}, leaseSeconds)
}

func newOrgDHCPv6ScopeResolverWithServerAddress(serverDB, usersDB *database.DB, nodeID string, serverDUID []byte,
	serverAddress netip.Addr, leaseSeconds uint32) service.OrgDHCPv6ScopeResolver {
	return newOrgDHCPv6ScopeResolverWithLookupAndAddress(serverDB, usersDB, nodeID, serverDUID,
		serverAddress, leaseSeconds, systemDHCPInterfaceLookup)
}

func newOrgDHCPv6ScopeResolverWithLookup(serverDB, usersDB *database.DB, nodeID string, serverDUID []byte,
	leaseSeconds uint32, lookup dhcpInterfaceLookup) service.OrgDHCPv6ScopeResolver {
	return newOrgDHCPv6ScopeResolverWithLookupAndAddress(serverDB, usersDB, nodeID, serverDUID,
		netip.Addr{}, leaseSeconds, lookup)
}

func newOrgDHCPv6ScopeResolverWithLookupAndAddress(serverDB, usersDB *database.DB, nodeID string,
	serverDUID []byte, serverAddress netip.Addr, leaseSeconds uint32, lookup dhcpInterfaceLookup) service.OrgDHCPv6ScopeResolver {
	relayResolver := newOrgDHCPv6RelayResolverWithAddress(serverDB, usersDB, serverDUID, serverAddress, leaseSeconds)
	return func(ctx context.Context, request dhcpv6.Request) (service.OrgDHCPv6Assignment, error) {
		if len(request.RelayChain) > 0 || request.PeerPort != dhcpv6.ClientPort {
			return relayResolver(ctx, request)
		}
		binding, err := resolveDirectOrgDHCPv6(ctx, usersDB, nodeID, request.PeerIP,
			request.PeerPort, request.InterfaceIndex, request.LocalIP, request.DestinationIP, lookup)
		if err != nil {
			return service.OrgDHCPv6Assignment{}, err
		}
		return service.OrgDHCPv6Assignment{
			OrgID: binding.orgID, ScopeID: binding.scopeID, ServerDUID: append([]byte(nil), serverDUID...),
			ServerAddress: binding.serverAddress, LeaseSeconds: leaseSeconds,
		}, nil
	}
}

type dhcpRelayIdentityFields struct {
	siteID        string
	interfaceName string
}

func authorizeDHCPRelay(ctx context.Context, serverDB, usersDB *database.DB, agentID string, scopeID int64, family string,
	peerIP, linkIP netip.Addr, now time.Time, matches func(tftpRelayAssignment) bool) (dhcpRelayScope, dhcpRelayIdentityFields, error) {
	if serverDB == nil || usersDB == nil || agentID == "" || scopeID < 1 || !peerIP.IsValid() || !linkIP.IsValid() {
		return dhcpRelayScope{}, dhcpRelayIdentityFields{}, service.ErrNotFound
	}
	scope, err := loadDHCPRelayScope(ctx, usersDB, scopeID, family)
	if err != nil {
		return dhcpRelayScope{}, dhcpRelayIdentityFields{}, service.ErrNotFound
	}
	var relay tftpRelayConfig
	decoder := json.NewDecoder(strings.NewReader(string(scope.relay)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&relay); err != nil || decoder.Decode(new(any)) != io.EOF || len(relay.Assignments) > 256 {
		return dhcpRelayScope{}, dhcpRelayIdentityFields{}, service.ErrNotFound
	}
	fields := make([]dhcpRelayIdentityFields, 0, 1)
	for _, assignment := range relay.Assignments {
		if assignment.AgentID == agentID && assignment.SiteID != "" && assignment.InterfaceName != "" && matches(assignment) {
			fields = append(fields, dhcpRelayIdentityFields{siteID: assignment.SiteID, interfaceName: assignment.InterfaceName})
		}
	}
	if len(fields) != 1 {
		return dhcpRelayScope{}, dhcpRelayIdentityFields{}, service.ErrNotFound
	}
	agent, tokenOwner, err := loadActiveDHCPRelayAgent(ctx, serverDB, usersDB, agentID, now)
	if err != nil || !relayAgentOwnsOrg(tftpAgentRelayIdentity{scope: agent.scope, ownerID: agent.ownerID}, scope.orgID, scope.ownerID, scope.personal) ||
		!relayTokenOwnsScope(tokenOwner, scope, agent) || !reportedDHCPRelayAddress(agent, peerIP, linkIP) {
		return dhcpRelayScope{}, dhcpRelayIdentityFields{}, service.ErrNotFound
	}
	return scope, fields[0], nil
}

func loadDHCPRelayScope(ctx context.Context, usersDB *database.DB, scopeID int64, family string) (dhcpRelayScope, error) {
	var scope dhcpRelayScope
	var personal int
	err := database.QueryRowContext(ctx, usersDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&scope.orgID, &scope.family, &scope.relay, &scope.ownerID, &personal)
	}, `SELECT scopes.org_id, scopes.family, scopes.relay, organizations.owner_id, organizations.personal
	   FROM org_dhcp_scopes AS scopes JOIN organizations ON organizations.id = scopes.org_id
	   WHERE scopes.id = ? AND scopes.enabled = 1`, scopeID)
	if err != nil || scope.family != family {
		return dhcpRelayScope{}, fmt.Errorf("startup: DHCP relay scope unavailable")
	}
	scope.personal = personal != 0
	return scope, nil
}

type dhcpRelayTokenOwner struct {
	ownerType string
	ownerID   int64
	orgID     int64
}

func loadActiveDHCPRelayAgent(ctx context.Context, serverDB, usersDB *database.DB, agentID string, now time.Time) (dhcpRelayAgent, dhcpRelayTokenOwner, error) {
	var agent dhcpRelayAgent
	var ownerID sql.NullString
	var connectedValue, seenValue any
	err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&agent.scope, &ownerID, &agent.tokenID, &agent.observedAddress, &agent.networks, &connectedValue, &seenValue)
	}, `SELECT scope, owner_id, token_id, ip_address, network_addresses, connected_at, last_seen_at
	   FROM agents WHERE id = ?`, agentID)
	if err != nil || !ownerID.Valid {
		return dhcpRelayAgent{}, dhcpRelayTokenOwner{}, service.ErrNotFound
	}
	agent.ownerID = ownerID.String
	connectedAt, lastSeenAt := database.ScanTime(connectedValue), database.ScanTime(seenValue)
	if connectedAt.IsZero() || lastSeenAt.IsZero() || !now.Before(lastSeenAt.Add(admin.AgentOfflineAfter)) {
		return dhcpRelayAgent{}, dhcpRelayTokenOwner{}, service.ErrNotFound
	}
	var tokenOwner dhcpRelayTokenOwner
	var tokenAgentID sql.NullString
	var revokedValue, expiresValue any
	err = database.QueryRowContext(ctx, usersDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&tokenOwner.ownerType, &tokenOwner.ownerID, &tokenOwner.orgID, &tokenAgentID, &revokedValue, &expiresValue)
	}, `SELECT owner_type, owner_id, org_id, agent_id, revoked_at, expires_at FROM tokens WHERE id = ? AND scope = 'agent'`, agent.tokenID)
	if err != nil || !tokenAgentID.Valid || tokenAgentID.String != agentID || !database.ScanTime(revokedValue).IsZero() {
		return dhcpRelayAgent{}, dhcpRelayTokenOwner{}, service.ErrNotFound
	}
	if expiry := database.ScanTime(expiresValue); !expiry.IsZero() && !now.Before(expiry) {
		return dhcpRelayAgent{}, dhcpRelayTokenOwner{}, service.ErrNotFound
	}
	return agent, tokenOwner, nil
}

func relayTokenOwnsScope(token dhcpRelayTokenOwner, scope dhcpRelayScope, agent dhcpRelayAgent) bool {
	switch agent.scope {
	case "org":
		return token.ownerType == string(security.OwnerOrg) && token.ownerID == scope.orgID &&
			agent.ownerID == strconv.FormatInt(scope.orgID, 10) && token.orgID == scope.orgID
	case "user":
		return scope.personal && token.ownerType == string(security.OwnerUser) && token.ownerID == scope.ownerID &&
			agent.ownerID == strconv.FormatInt(scope.ownerID, 10) && token.orgID == scope.orgID
	default:
		return false
	}
}

func reportedDHCPRelayAddress(agent dhcpRelayAgent, peerIP, linkIP netip.Addr) bool {
	var networks []string
	if json.Unmarshal(agent.networks, &networks) != nil {
		return false
	}
	hasLink := false
	hasPeer := false
	for _, value := range networks {
		address, err := netip.ParseAddr(value)
		if err != nil || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
			continue
		}
		address = address.Unmap()
		hasLink = hasLink || address == linkIP
		hasPeer = hasPeer || address == peerIP
	}
	if !hasPeer && agent.observedAddress != "" {
		observed := parseAgentObservedIP(agent.observedAddress)
		hasPeer = observed.IsValid() && observed.Unmap() == peerIP
	}
	return hasLink && hasPeer
}

func parseAgentObservedIP(value string) netip.Addr {
	if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
		return address
	}
	if address, err := netip.ParseAddrPort(strings.TrimSpace(value)); err == nil {
		return address.Addr()
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return address
}
