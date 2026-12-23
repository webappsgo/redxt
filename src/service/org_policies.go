package service

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

const maxOrgDNSPolicyJSONSize = 64 << 10

// OrgDNSPolicyInput carries policy metadata and JSON rule/scope documents.
type OrgDNSPolicyInput struct {
	Name        *string         `json:"name"`
	Description *string         `json:"description"`
	Rules       json.RawMessage `json:"rules"`
	Scope       json.RawMessage `json:"scope"`
}

// OrgDNSPolicyPatch contains the fields that may be changed by PATCH.
type OrgDNSPolicyPatch struct {
	Name        *string         `json:"name"`
	Description *string         `json:"description"`
	Rules       json.RawMessage `json:"rules"`
	Scope       json.RawMessage `json:"scope"`
}

// OrgDNSPolicies lists policies after checking organization membership.
func (s *Service) OrgDNSPolicies(ctx context.Context, orgID, actorID int64) ([]store.OrgDNSPolicy, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	items, err := s.store.OrgDNSPolicies(ctx, orgID)
	return items, mapStoreErr(err)
}

// OrgDNSPoliciesPage returns a bounded page of organization policies.
func (s *Service) OrgDNSPoliciesPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]store.OrgDNSPolicy, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	items, total, err := s.store.OrgDNSPoliciesPage(ctx, orgID, limit, offset)
	return items, total, mapStoreErr(err)
}

// OrgDNSPolicy reads one policy within a caller's organization.
func (s *Service) OrgDNSPolicy(ctx context.Context, orgID, actorID, id int64) (store.OrgDNSPolicy, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return store.OrgDNSPolicy{}, err
	}
	item, err := s.store.OrgDNSPolicyByID(ctx, orgID, id)
	return item, mapStoreErr(err)
}

// CreateOrgDNSPolicy creates a policy for an organization administrator.
func (s *Service) CreateOrgDNSPolicy(ctx context.Context, orgID, actorID int64, in OrgDNSPolicyInput) (store.OrgDNSPolicy, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgDNSPolicy{}, err
	}
	item, err := normalizeOrgDNSPolicy(orgID, in)
	if err != nil {
		return store.OrgDNSPolicy{}, err
	}
	created, err := s.store.CreateOrgDNSPolicy(ctx, item)
	if err != nil {
		return store.OrgDNSPolicy{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.dns_policy.created", model.ActorUser, actorID, created.ID, map[string]any{"name": created.Name})
	return created, nil
}

// UpdateOrgDNSPolicy updates a policy after checking org administration rights.
func (s *Service) UpdateOrgDNSPolicy(ctx context.Context, orgID, actorID, id int64, patch OrgDNSPolicyPatch) (store.OrgDNSPolicy, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgDNSPolicy{}, err
	}
	item, err := s.store.OrgDNSPolicyByID(ctx, orgID, id)
	if err != nil {
		return store.OrgDNSPolicy{}, mapStoreErr(err)
	}
	if patch.Name != nil {
		item.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.Description != nil {
		item.Description = strings.TrimSpace(*patch.Description)
	}
	if patch.Rules != nil {
		item.Rules = append(json.RawMessage(nil), patch.Rules...)
	}
	if patch.Scope != nil {
		item.Scope = append(json.RawMessage(nil), patch.Scope...)
	}
	if err := validateOrgDNSPolicy(item); err != nil {
		return store.OrgDNSPolicy{}, err
	}
	if err := s.store.UpdateOrgDNSPolicy(ctx, item); err != nil {
		return store.OrgDNSPolicy{}, mapStoreErr(err)
	}
	updated, err := s.store.OrgDNSPolicyByID(ctx, orgID, id)
	if err != nil {
		return store.OrgDNSPolicy{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.dns_policy.updated", model.ActorUser, actorID, updated.ID, map[string]any{"name": updated.Name})
	return updated, nil
}

// DeleteOrgDNSPolicy removes a policy after checking org administration rights.
func (s *Service) DeleteOrgDNSPolicy(ctx context.Context, orgID, actorID, id int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return err
	}
	item, err := s.store.OrgDNSPolicyByID(ctx, orgID, id)
	if err != nil {
		return mapStoreErr(err)
	}
	if err = s.store.DeleteOrgDNSPolicy(ctx, orgID, id); err != nil {
		return mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.dns_policy.deleted", model.ActorUser, actorID, id, map[string]any{"name": item.Name})
	return nil
}

func normalizeOrgDNSPolicy(orgID int64, in OrgDNSPolicyInput) (store.OrgDNSPolicy, error) {
	item := store.OrgDNSPolicy{OrgID: orgID, Rules: json.RawMessage(`[]`), Scope: json.RawMessage(`{}`)}
	if in.Name != nil {
		item.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		item.Description = strings.TrimSpace(*in.Description)
	}
	if in.Rules != nil {
		item.Rules = append(json.RawMessage(nil), in.Rules...)
	}
	if in.Scope != nil {
		item.Scope = append(json.RawMessage(nil), in.Scope...)
	}
	if err := validateOrgDNSPolicy(item); err != nil {
		return store.OrgDNSPolicy{}, err
	}
	return item, nil
}

func validateOrgDNSPolicy(item store.OrgDNSPolicy) error {
	if item.Name == "" || len(item.Name) > 120 {
		return validationError("policy name is required and must be at most 120 characters")
	}
	if len(item.Description) > 2000 {
		return validationError("policy description must be at most 2000 characters")
	}
	if !validOrgDNSPolicyJSON(item.Rules, '[') {
		return validationError("policy rules must be a JSON array no larger than 64 KiB")
	}
	if !validOrgDNSPolicyJSON(item.Scope, '{') {
		return validationError("policy scope must be a JSON object no larger than 64 KiB")
	}
	return nil
}

func validOrgDNSPolicyJSON(raw json.RawMessage, first byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && len(trimmed) <= maxOrgDNSPolicyJSONSize && trimmed[0] == first && json.Valid(trimmed)
}
