package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/store"
)

type orgDHCPRelayAgentAssignment struct {
	AgentID       string `json:"agent_id"`
	SiteID        string `json:"site_id"`
	InterfaceName string `json:"interface_name"`
}

type orgDHCPRelayPolicyAssignment struct {
	ScopeID       int64  `json:"scope_id"`
	Family        string `json:"family"`
	Subnet        string `json:"subnet"`
	SiteID        string `json:"site_id"`
	InterfaceName string `json:"interface_name"`
}

// refreshOrgDHCPRelayPolicies sends each assigned agent its complete current
// relay assignment set and sends an empty set to agents removed from a scope.
func (h *Handler) refreshOrgDHCPRelayPolicies(ctx context.Context, orgID, actorID int64, previous *store.OrgDHCPScope) error {
	if h == nil || h.svc == nil || orgID < 1 || actorID < 1 {
		return fmt.Errorf("handler: DHCP relay policy service is unavailable")
	}
	byAgent := make(map[string][]orgDHCPRelayPolicyAssignment)
	affected := make(map[string]struct{})
	if previous != nil {
		if err := collectOrgDHCPRelayAgentIDs(previous, affected); err != nil {
			return err
		}
	}
	for page := 1; ; page++ {
		scopes, total, err := h.svc.ListOrgDHCPScope(ctx, orgID, actorID, 200, (page-1)*200)
		if err != nil {
			return err
		}
		for _, scope := range scopes {
			var relay struct {
				Assignments []orgDHCPRelayAgentAssignment `json:"assignments"`
			}
			if err := json.Unmarshal(scope.Relay, &relay); err != nil {
				return fmt.Errorf("handler: decode DHCP relay assignments for scope %d: %w", scope.ID, err)
			}
			for _, assignment := range relay.Assignments {
				affected[assignment.AgentID] = struct{}{}
				byAgent[assignment.AgentID] = append(byAgent[assignment.AgentID], orgDHCPRelayPolicyAssignment{
					ScopeID: scope.ID, Family: scope.Family, Subnet: scope.Subnet,
					SiteID: assignment.SiteID, InterfaceName: assignment.InterfaceName,
				})
			}
		}
		if page*200 >= total {
			break
		}
	}
	agentIDs := make([]string, 0, len(affected))
	for agentID := range affected {
		agentIDs = append(agentIDs, agentID)
	}
	slices.Sort(agentIDs)
	if len(agentIDs) == 0 {
		return nil
	}
	if h.admin == nil || h.config == nil {
		return fmt.Errorf("handler: agent relay policy service is unavailable")
	}
	expiresAt := time.Now().UTC().AddDate(10, 0, 0)
	requests := make([]admin.AgentInstructionRequest, 0, len(agentIDs))
	for _, agentID := range agentIDs {
		assignments := byAgent[agentID]
		sort.Slice(assignments, func(i, j int) bool {
			left, right := assignments[i], assignments[j]
			if left.ScopeID != right.ScopeID {
				return left.ScopeID < right.ScopeID
			}
			if left.SiteID != right.SiteID {
				return left.SiteID < right.SiteID
			}
			return left.InterfaceName < right.InterfaceName
		})
		body, err := json.Marshal(struct {
			Assignments []orgDHCPRelayPolicyAssignment `json:"assignments"`
		}{Assignments: assignments})
		if err != nil {
			return fmt.Errorf("handler: encode DHCP relay policy: %w", err)
		}
		requests = append(requests, admin.AgentInstructionRequest{
			AgentID: agentID, Type: "dhcp.relay", Body: body, ExpiresAt: expiresAt,
		})
	}
	if err := admin.QueueAgentInstructions(ctx, h.admin.ServerDB(), h.config.Server.Agents.SigningKey, requests); err != nil {
		return fmt.Errorf("handler: queue DHCP relay policies: %w", err)
	}
	return nil
}

func collectOrgDHCPRelayAgentIDs(scope *store.OrgDHCPScope, target map[string]struct{}) error {
	var relay struct {
		Assignments []orgDHCPRelayAgentAssignment `json:"assignments"`
	}
	if err := json.Unmarshal(scope.Relay, &relay); err != nil {
		return fmt.Errorf("handler: decode DHCP relay assignments for scope %d: %w", scope.ID, err)
	}
	for _, assignment := range relay.Assignments {
		if assignment.AgentID != "" {
			target[assignment.AgentID] = struct{}{}
		}
	}
	return nil
}
