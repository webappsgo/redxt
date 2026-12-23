package service

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
	"golang.org/x/net/idna"
)

const maxOrgBlocklistScopeSize = 16 << 10

var orgBlocklistFormats = map[string]bool{
	"auto": true, "plain": true, "cidr": true, "hosts": true,
}

var orgBlocklistTypes = map[string]bool{"ip": true, "domain": true}

// OrgBlocklistInput contains settings accepted when subscribing to or
// updating an organization feed. Nil fields are omitted on PATCH.
type OrgBlocklistInput struct {
	URL         *string         `json:"url"`
	Type        *string         `json:"type"`
	Format      *string         `json:"format"`
	PolicyScope json.RawMessage `json:"policy_scope"`
	Enabled     *bool           `json:"enabled"`
}

// OrgBlocklists returns feed metadata after verifying organization membership.
func (s *Service) OrgBlocklists(ctx context.Context, orgID, actorID int64) ([]store.OrgBlocklist, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	items, err := s.store.OrgBlocklists(ctx, orgID)
	return items, mapStoreErr(err)
}

// OrgBlocklistsPage returns a bounded page of organization blocklists.
func (s *Service) OrgBlocklistsPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]store.OrgBlocklist, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	items, total, err := s.store.OrgBlocklistsPage(ctx, orgID, limit, offset)
	return items, total, mapStoreErr(err)
}

// OrgBlocklist reads one feed only within the caller's organization.
func (s *Service) OrgBlocklist(ctx context.Context, orgID, actorID, listID int64) (store.OrgBlocklist, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return store.OrgBlocklist{}, err
	}
	item, err := s.store.OrgBlocklistByID(ctx, orgID, listID)
	return item, mapStoreErr(err)
}

// CreateOrgBlocklist subscribes an organization to a validated feed.
func (s *Service) CreateOrgBlocklist(ctx context.Context, orgID, actorID int64, in OrgBlocklistInput) (store.OrgBlocklist, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgBlocklist{}, err
	}
	item, err := normalizeOrgBlocklist(orgID, in, nil)
	if err != nil {
		return store.OrgBlocklist{}, err
	}
	created, err := s.store.CreateOrgBlocklist(ctx, item)
	if err != nil {
		return store.OrgBlocklist{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.blocklist.created", model.ActorUser, actorID, created.ID, map[string]any{"format": created.Format})
	return created, nil
}

// UpdateOrgBlocklist applies only supplied feed settings within the org.
func (s *Service) UpdateOrgBlocklist(ctx context.Context, orgID, actorID, listID int64, in OrgBlocklistInput) (store.OrgBlocklist, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return store.OrgBlocklist{}, err
	}
	current, err := s.store.OrgBlocklistByID(ctx, orgID, listID)
	if err != nil {
		return store.OrgBlocklist{}, mapStoreErr(err)
	}
	item, err := normalizeOrgBlocklist(orgID, in, &current)
	if err != nil {
		return store.OrgBlocklist{}, err
	}
	item.ID = listID
	if err = s.store.UpdateOrgBlocklist(ctx, item); err != nil {
		return store.OrgBlocklist{}, mapStoreErr(err)
	}
	updated, err := s.store.OrgBlocklistByID(ctx, orgID, listID)
	if err != nil {
		return store.OrgBlocklist{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.blocklist.updated", model.ActorUser, actorID, updated.ID, map[string]any{"format": updated.Format})
	return updated, nil
}

// DeleteOrgBlocklist unsubscribes from a feed owned by the organization.
func (s *Service) DeleteOrgBlocklist(ctx context.Context, orgID, actorID, listID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return err
	}
	if _, err := s.store.OrgBlocklistByID(ctx, orgID, listID); err != nil {
		return mapStoreErr(err)
	}
	if err := s.store.DeleteOrgBlocklist(ctx, orgID, listID); err != nil {
		return mapStoreErr(err)
	}
	s.audit(ctx, orgID, "org.blocklist.deleted", model.ActorUser, actorID, listID, nil)
	return nil
}

func normalizeOrgBlocklist(orgID int64, in OrgBlocklistInput, current *store.OrgBlocklist) (store.OrgBlocklist, error) {
	item := store.OrgBlocklist{OrgID: orgID, Type: "domain", Format: "auto", Enabled: true, PolicyScope: json.RawMessage(`{}`)}
	if current != nil {
		item = *current
	}
	if in.URL != nil {
		urlValue, err := validateOrgBlocklistURL(*in.URL)
		if err != nil {
			return store.OrgBlocklist{}, err
		}
		item.URL = urlValue
	} else if current == nil {
		return store.OrgBlocklist{}, validationError("feed URL is required")
	}
	if in.Type != nil {
		item.Type = strings.ToLower(strings.TrimSpace(*in.Type))
	} else if current == nil {
		return store.OrgBlocklist{}, validationError("blocklist type is required")
	}
	if !orgBlocklistTypes[item.Type] {
		return store.OrgBlocklist{}, validationError("blocklist type must be ip or domain")
	}
	if in.Format != nil {
		format := strings.ToLower(strings.TrimSpace(*in.Format))
		if !orgBlocklistFormats[format] {
			return store.OrgBlocklist{}, validationError("unsupported blocklist format")
		}
		item.Format = format
	} else if current == nil {
		item.Format = "auto"
	}
	if (item.Format == "cidr" || item.Format == "hosts") && item.Type != "ip" {
		return store.OrgBlocklist{}, validationError("cidr and hosts formats require an ip blocklist")
	}
	if in.PolicyScope != nil {
		if len(in.PolicyScope) > maxOrgBlocklistScopeSize || !json.Valid(in.PolicyScope) || !isJSONObject(in.PolicyScope) {
			return store.OrgBlocklist{}, validationError("policy_scope must be a JSON object no larger than 16 KiB")
		}
		item.PolicyScope = append(json.RawMessage(nil), in.PolicyScope...)
	}
	if in.Enabled != nil {
		item.Enabled = *in.Enabled
	}
	return item, nil
}

func isJSONObject(raw json.RawMessage) bool {
	var object map[string]json.RawMessage
	return json.Unmarshal(raw, &object) == nil && object != nil
}

func validateOrgBlocklistURL(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	u, err := url.Parse(value)
	if err != nil || u == nil || strings.ToLower(u.Scheme) != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.Hostname() == "" {
		return "", validationError("feed URL must be an HTTPS URL without userinfo or fragment")
	}
	if port := u.Port(); port != "" {
		parsed, parseErr := strconv.Atoi(port)
		if parseErr != nil || parsed < 1 || parsed > 65535 {
			return "", validationError("feed URL has an invalid port")
		}
	}
	host := u.Hostname()
	if _, err := idna.Lookup.ToASCII(host); err != nil {
		return "", validationError("feed URL has an invalid host")
	}
	return u.String(), nil
}
