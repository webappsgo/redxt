package service

import (
	"context"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/user"
)

// IssueTokenInput is one API token being created.
//
// The narrowing fields are the PART 35 credential-scoping rule: a token
// may cover one organization, one zone inside it, or one capability, and
// never more than the role of the member who issued it.
type IssueTokenInput struct {
	Name string
	// OrgID is the organization the token acts inside. It is required
	// for a user-issued token, because every zone belongs to an
	// organization and a credential with no organization would have
	// nothing legitimate to reach.
	OrgID int64
	// ZoneID narrows the token to a single zone. Zero leaves the role's
	// own reach in place.
	ZoneID int64
	// Capability narrows the token to one action, for example
	// records:write or acme-challenge.
	Capability string
	// Role is the requested organization role. It is capped to the
	// issuer's own role, never raised to it.
	Role string
	// Scope is the read/read-write breadth recorded alongside the role.
	Scope string
	// ExpiresIn is how long the token lives. Zero uses the configured
	// default, which is the usual case.
	ExpiresIn time.Duration
}

// IssuedToken carries a new token and its plaintext secret. The secret
// exists only in this value: it is shown to the caller once and never
// recoverable afterwards, because only its SHA-256 is stored.
type IssuedToken struct {
	Token  model.Token
	Secret string
}

// OrgTokenInput describes an organization-owned credential request.
type OrgTokenInput struct {
	Name      string
	Scope     string
	ExpiresIn time.Duration
	ExpiresAt time.Time
	Custom    bool
}

// Capabilities that are not organization permissions but are still valid
// narrowings for a token.
//
// The schema's capability column deliberately accepts any name so that
// future DNS credential kinds (TSIG, GSS-TSIG, DDNS host, agent tokens)
// can record their own narrowing without a migration. Only the two below
// are recognized today; none of the others are implemented.
const (
	// CapabilityACMEChallenge lets a token write only the TXT record an
	// ACME DNS-01 challenge needs.
	CapabilityACMEChallenge = "acme-challenge"
	// CapabilityMetricsRead lets a token read org-scoped metrics and
	// nothing else.
	CapabilityMetricsRead = "metrics:read"
	// CapabilityDHCPLeasesRead lets a token read organization DHCP leases.
	CapabilityDHCPLeasesRead = "dhcp:leases:read"
)

// Audit events for credential lifecycle changes.
const (
	EventTokenIssued  = "token.created"
	EventTokenRevoked = "token.revoked"
)

// IssueToken creates an API token for a user, scoped to an organization.
func (s *Service) IssueToken(ctx context.Context, userID int64, in IssueTokenInput) (IssuedToken, error) {
	if !s.users().Tokens.Enabled {
		return IssuedToken{}, ErrDisabled
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "default"
	}
	if in.OrgID == 0 {
		return IssuedToken{}, validationError("a token must be scoped to an organization")
	}
	if in.ExpiresIn < 0 {
		return IssuedToken{}, validationError("token expiration must not be negative")
	}

	access, err := s.require(ctx, in.OrgID, userID, user.PermTokensManage)
	if err != nil {
		return IssuedToken{}, err
	}
	maxExpiry := s.config.Server.Security.Tokens.MaxExpiry.Duration()
	if in.ExpiresIn > 0 && maxExpiry > 0 && in.ExpiresIn > maxExpiry {
		return IssuedToken{}, validationError("token expiration exceeds the configured maximum")
	}

	requested := access.Role
	if in.Role != "" {
		parsed, roleErr := user.ParseRole(in.Role)
		if roleErr != nil {
			return IssuedToken{}, validationError("unknown organization role")
		}
		requested = parsed
	}
	// The cap is applied rather than the request rejected, so an
	// over-broad request yields a correctly narrow token instead of an
	// error the caller might work around by retrying at lower roles until
	// one succeeds.
	role := user.CapRole(access.Role, requested)

	scope := security.ScopeGlobal
	if in.Scope != "" {
		parsed, scopeErr := security.ParseScope(in.Scope)
		if scopeErr != nil {
			return IssuedToken{}, validationError("unknown token scope")
		}
		scope = parsed
	}
	// Agent credentials are created only by the agent registration flow.
	if scope == security.ScopeAgent {
		return IssuedToken{}, ErrForbidden
	}
	// A read-write token cannot come from a role that cannot write.
	if scope == security.ScopeReadWrite && !role.Can(user.PermRecordsWrite) {
		return IssuedToken{}, ErrForbidden
	}

	// A zone-narrowed token must name a zone the issuer may actually
	// edit, so narrowing cannot be used to reach sideways into a zone the
	// member was never granted.
	if in.ZoneID != 0 {
		allowed, zoneErr := s.CanEditZone(ctx, in.OrgID, userID, in.ZoneID)
		if zoneErr != nil {
			return IssuedToken{}, zoneErr
		}
		if !allowed {
			return IssuedToken{}, ErrForbidden
		}
	}

	capability := strings.TrimSpace(in.Capability)
	if capability != "" && capability != CapabilityACMEChallenge &&
		capability != CapabilityMetricsRead && capability != CapabilityDHCPLeasesRead && !role.Can(user.Permission(capability)) {
		return IssuedToken{}, validationError("unknown token capability")
	}

	if max := s.users().Tokens.MaxPerUser; max > 0 {
		live, countErr := s.store.CountLiveTokens(ctx, string(security.OwnerUser), userID)
		if countErr != nil {
			return IssuedToken{}, countErr
		}
		if live >= max {
			return IssuedToken{}, ErrQuotaExceeded
		}
	}

	secret, err := security.GenerateToken(security.PrefixUser)
	if err != nil {
		return IssuedToken{}, err
	}

	expires := time.Time{}
	switch {
	case in.ExpiresIn > 0:
		expires = s.now().Add(in.ExpiresIn)
	case s.users().Tokens.ExpirationDays > 0:
		expires = s.now().Add(time.Duration(s.users().Tokens.ExpirationDays) * 24 * time.Hour)
	}
	if !expires.IsZero() && maxExpiry > 0 && expires.Sub(s.now()) > maxExpiry {
		return IssuedToken{}, validationError("token expiration exceeds the configured maximum")
	}

	token, err := s.store.CreateToken(ctx, model.Token{
		OwnerType:  string(security.OwnerUser),
		OwnerID:    userID,
		Name:       name,
		Hash:       security.HashToken(secret),
		Prefix:     security.TokenPrefixDisplay(secret),
		Last4:      security.TokenLast4(secret),
		Scope:      string(scope),
		Role:       string(role),
		OrgID:      in.OrgID,
		ZoneID:     in.ZoneID,
		Capability: capability,
		ExpiresAt:  expires,
	})
	if err != nil {
		return IssuedToken{}, mapStoreErr(err)
	}

	s.audit(ctx, in.OrgID, EventTokenIssued, model.ActorUser, userID, 0,
		map[string]any{
			"name": name, "role": string(role), "scope": string(scope),
			"zone_id": in.ZoneID, "capability": capability,
		})
	s.notifyUserEvent(ctx, userID, "api_token_created", "API token created", "A new API token was added to your account.", "/users/tokens", "", nil)

	return IssuedToken{Token: token, Secret: secret}, nil
}

// IssueLoginToken creates the short-lived credential returned by API
// password login. It is scoped to the user's personal organization and
// carries the owner role recorded there.
func (s *Service) IssueLoginToken(ctx context.Context, userID int64) (IssuedToken, error) {
	org, err := s.store.PersonalOrg(ctx, userID)
	if err != nil {
		return IssuedToken{}, mapStoreErr(err)
	}
	// The schema permits one token named login per account. Revoke its
	// previous value before replacing it so repeated sign-ins stay usable.
	existing, err := s.store.ListTokens(ctx, string(security.OwnerUser), userID)
	if err != nil {
		return IssuedToken{}, err
	}
	for _, current := range existing {
		if current.Name == "login" && current.RevokedAt.IsZero() {
			if err = s.store.RetireLoginToken(ctx, current.ID, string(security.OwnerUser), userID); err != nil {
				return IssuedToken{}, err
			}
		}
	}
	secret, err := security.GenerateToken(security.PrefixUser)
	if err != nil {
		return IssuedToken{}, err
	}
	token, err := s.store.CreateToken(ctx, model.Token{
		OwnerType: string(security.OwnerUser), OwnerID: userID,
		Name: "login", Hash: security.HashToken(secret),
		Prefix: security.TokenPrefixDisplay(secret), Scope: string(security.ScopeGlobal),
		Last4: security.TokenLast4(secret),
		Role:  string(user.RoleOwner), OrgID: org.ID,
		ExpiresAt: s.now().Add(24 * time.Hour),
	})
	if err != nil {
		return IssuedToken{}, mapStoreErr(err)
	}
	return IssuedToken{Token: token, Secret: secret}, nil
}

// ListTokens returns a user's own tokens.
func (s *Service) ListTokens(ctx context.Context, userID int64) ([]model.Token, error) {
	tokens, err := s.store.ListTokens(ctx, string(security.OwnerUser), userID)
	return tokens, mapStoreErr(err)
}

// ListTokensPage returns one bounded page of a user's tokens and the total.
func (s *Service) ListTokensPage(ctx context.Context, userID int64, limit, offset int) ([]model.Token, int, error) {
	tokens, total, err := s.store.ListTokensPage(ctx, string(security.OwnerUser), userID, limit, offset)
	return tokens, total, mapStoreErr(err)
}

// ListOrgTokens returns the tokens held by the organization itself, for
// a caller allowed to manage its credentials.
func (s *Service) ListOrgTokens(ctx context.Context, orgID, actorID int64) ([]model.Token, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermTokensManage); err != nil {
		return nil, err
	}

	tokens, err := s.store.ListTokens(ctx, string(security.OwnerOrg), orgID)
	return tokens, mapStoreErr(err)
}

// IssueOrgToken creates a credential owned by an organization. Its
// lifetime is bounded by both global and organization policy and cannot
// be unlimited.
func (s *Service) IssueOrgToken(ctx context.Context, orgID, actorID int64, in OrgTokenInput) (IssuedToken, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermTokensManage); err != nil {
		return IssuedToken{}, err
	}
	if in.ExpiresIn < 0 || in.Custom && (in.ExpiresAt.IsZero() || in.ExpiresIn != 0) || !in.Custom && !in.ExpiresAt.IsZero() {
		return IssuedToken{}, validationError("invalid token lifetime")
	}
	scope, err := security.ParseScope(in.Scope)
	if err != nil {
		return IssuedToken{}, validationError("unknown token scope")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "default"
	}
	capExpiry := s.config.Server.Orgs.Tokens.MaxExpiry.Duration()
	globalMax := s.config.Server.Security.Tokens.MaxExpiry.Duration()
	if globalMax > 0 && (capExpiry <= 0 || globalMax < capExpiry) {
		capExpiry = globalMax
	}
	if capExpiry <= 0 {
		return IssuedToken{}, validationError("organization token maximum lifetime is invalid")
	}
	now := s.now().UTC()
	expires := time.Time{}
	switch {
	case in.Custom:
		expires = in.ExpiresAt.UTC()
		if !now.Before(expires) || expires.Sub(now) > capExpiry {
			return IssuedToken{}, validationError("token lifetime exceeds the configured maximum")
		}
	case in.ExpiresIn > 0:
		if in.ExpiresIn > capExpiry {
			return IssuedToken{}, validationError("token lifetime exceeds the configured maximum")
		}
		expires = now.Add(in.ExpiresIn)
	case s.config.Server.Security.Tokens.DefaultExpiry.Duration() > 0:
		lifetime := s.config.Server.Security.Tokens.DefaultExpiry.Duration()
		if lifetime > capExpiry {
			lifetime = capExpiry
		}
		expires = now.Add(lifetime)
	default:
		expires = now.Add(capExpiry)
	}
	secret, err := security.GenerateToken(security.PrefixOrg)
	if err != nil {
		return IssuedToken{}, err
	}
	token, err := s.store.CreateToken(ctx, model.Token{
		OwnerType: string(security.OwnerOrg), OwnerID: orgID, OrgID: orgID,
		Name: name, Hash: security.HashToken(secret), Prefix: security.TokenPrefixDisplay(secret),
		Last4: security.TokenLast4(secret), Scope: string(scope), Role: string(user.RoleOwner), ExpiresAt: expires,
	})
	if err != nil {
		return IssuedToken{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, EventTokenIssued, model.ActorUser, actorID, token.ID,
		map[string]any{"name": name, "scope": string(scope), "organization_owned": true})
	return IssuedToken{Token: token, Secret: secret}, nil
}

// ListOrgTokensPage returns a bounded page of organization-issued tokens.
func (s *Service) ListOrgTokensPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]model.Token, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermTokensManage); err != nil {
		return nil, 0, err
	}
	tokens, total, err := s.store.ListTokensPage(ctx, string(security.OwnerOrg), orgID, limit, offset)
	return tokens, total, mapStoreErr(err)
}

// OrgToken returns a token owned by the requested organization.
func (s *Service) OrgToken(ctx context.Context, orgID, actorID, tokenID int64) (model.Token, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermTokensManage); err != nil {
		return model.Token{}, err
	}
	token, err := s.store.TokenByID(ctx, tokenID)
	if err != nil {
		return model.Token{}, mapStoreErr(err)
	}
	if token.OwnerType != string(security.OwnerOrg) || token.OwnerID != orgID || token.OrgID != orgID {
		return model.Token{}, ErrNotFound
	}
	return token, nil
}

// RevokeToken revokes one of the caller's own tokens.
//
// Ownership is checked before the revocation and a token belonging to
// somebody else is reported as not found, so the endpoint cannot be used
// to probe which token identifiers exist.
func (s *Service) RevokeToken(ctx context.Context, userID, tokenID int64) error {
	token, err := s.store.TokenByID(ctx, tokenID)
	if err != nil {
		return mapStoreErr(err)
	}
	if token.OwnerType != string(security.OwnerUser) || token.OwnerID != userID {
		return ErrNotFound
	}
	if err = s.store.RevokeToken(ctx, tokenID); err != nil {
		return mapStoreErr(err)
	}
	s.notifyUserEvent(ctx, userID, "api_token_revoked", "API token revoked", "An API token was revoked from your account.", "/users/tokens", "", nil)

	if token.OrgID != 0 {
		s.audit(ctx, token.OrgID, EventTokenRevoked, model.ActorUser, userID, 0,
			map[string]any{"name": token.Name})
	}
	return nil
}

// Token returns one of the caller's own token records without its secret.
// A token owned by another account is reported as absent.
func (s *Service) Token(ctx context.Context, userID, tokenID int64) (model.Token, error) {
	token, err := s.store.TokenByID(ctx, tokenID)
	if err != nil {
		return model.Token{}, mapStoreErr(err)
	}
	if token.OwnerType != string(security.OwnerUser) || token.OwnerID != userID {
		return model.Token{}, ErrNotFound
	}
	return token, nil
}

// RotateToken replaces the caller's token secret while keeping its settings.
func (s *Service) RotateToken(ctx context.Context, userID, tokenID int64) (IssuedToken, error) {
	token, err := s.Token(ctx, userID, tokenID)
	if err != nil {
		return IssuedToken{}, err
	}
	if !token.RevokedAt.IsZero() {
		return IssuedToken{}, ErrNotFound
	}
	secret, err := security.GenerateToken(security.PrefixUser)
	if err != nil {
		return IssuedToken{}, err
	}
	if err = s.store.RotateUserToken(ctx, tokenID, security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret)); err != nil {
		return IssuedToken{}, mapStoreErr(err)
	}
	token.Prefix = security.TokenPrefixDisplay(secret)
	token.Last4 = security.TokenLast4(secret)
	token.LastUsedAt = time.Time{}
	token.CreatedAt = s.now()
	if token.OrgID != 0 {
		s.audit(ctx, token.OrgID, EventTokenIssued, model.ActorUser, userID, tokenID,
			map[string]any{"name": token.Name, "scope": token.Scope, "rotated": true})
	}
	return IssuedToken{Token: token, Secret: secret}, nil
}

// RotateOrgToken replaces an organization-owned token secret without
// changing its scope, lifetime, or owner.
func (s *Service) RotateOrgToken(ctx context.Context, orgID, actorID, tokenID int64) (IssuedToken, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermTokensManage); err != nil {
		return IssuedToken{}, err
	}
	token, err := s.store.TokenByID(ctx, tokenID)
	if err != nil {
		return IssuedToken{}, mapStoreErr(err)
	}
	if token.OwnerType != string(security.OwnerOrg) || token.OwnerID != orgID || token.OrgID != orgID {
		return IssuedToken{}, ErrNotFound
	}
	if token.Scope == string(security.ScopeAgent) || token.ExpiresAt.IsZero() {
		return IssuedToken{}, validationError("organization agent tokens use agent management; organization tokens must expire")
	}
	capExpiry := s.config.Server.Orgs.Tokens.MaxExpiry.Duration()
	globalMax := s.config.Server.Security.Tokens.MaxExpiry.Duration()
	if globalMax > 0 && (capExpiry <= 0 || globalMax < capExpiry) {
		capExpiry = globalMax
	}
	now := s.now()
	if !now.Before(token.ExpiresAt) || capExpiry <= 0 || token.ExpiresAt.Sub(now) > capExpiry {
		return IssuedToken{}, validationError("organization token lifetime exceeds the configured maximum")
	}
	secret, err := security.GenerateToken(security.PrefixOrg)
	if err != nil {
		return IssuedToken{}, err
	}
	if err = s.store.RotateOrgToken(ctx, orgID, tokenID, security.HashToken(secret), security.TokenPrefixDisplay(secret), security.TokenLast4(secret)); err != nil {
		return IssuedToken{}, mapStoreErr(err)
	}
	token.Prefix = security.TokenPrefixDisplay(secret)
	token.Last4 = security.TokenLast4(secret)
	token.LastUsedAt = time.Time{}
	token.CreatedAt = s.now()
	s.audit(ctx, orgID, EventTokenIssued, model.ActorUser, actorID, tokenID,
		map[string]any{"name": token.Name, "scope": token.Scope, "rotated": true, "organization_owned": true})
	return IssuedToken{Token: token, Secret: secret}, nil
}

// RevokeOrgToken lets an organization's credential manager revoke a
// token scoped to that organization, including one issued by another
// member.
func (s *Service) RevokeOrgToken(ctx context.Context, orgID, actorID, tokenID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermTokensManage); err != nil {
		return err
	}

	token, err := s.store.TokenByID(ctx, tokenID)
	if err != nil {
		return mapStoreErr(err)
	}
	if token.OrgID != orgID {
		return ErrNotFound
	}
	if err = s.store.RevokeToken(ctx, tokenID); err != nil {
		return mapStoreErr(err)
	}

	s.audit(ctx, orgID, EventTokenRevoked, model.ActorUser, actorID,
		token.OwnerID, map[string]any{"name": token.Name})
	return nil
}

// TokenAuth is a verified credential together with the standing it
// carries, which is what an authorization check needs.
type TokenAuth struct {
	Token model.Token
	Role  user.Role
	Scope security.Scope
}

// AllowsCapability reports whether the credential permits an action,
// checking the token's own narrowing first and then the role behind it.
func (a TokenAuth) AllowsCapability(name string) bool {
	if !a.Token.AllowsCapability(name) {
		return false
	}
	if name == CapabilityACMEChallenge || name == CapabilityMetricsRead || name == CapabilityDHCPLeasesRead {
		return a.Token.Capability == name || a.Role.Can(user.PermRecordsWrite)
	}
	return a.Role.Can(user.Permission(name))
}

// AllowsZone reports whether the credential reaches a given zone.
func (a TokenAuth) AllowsZone(zoneID int64) bool {
	return a.Token.AllowsZone(zoneID)
}

// AuthenticateToken resolves a presented token string.
//
// The lookup is by hash, so the plaintext is never compared against
// anything stored, and an unusable token is reported with the same error
// as an unknown one: a caller must not be able to tell a revoked
// credential from one that never existed.
func (s *Service) AuthenticateToken(ctx context.Context, presented string) (TokenAuth, error) {
	return s.authenticateToken(ctx, presented, true)
}

// AuthenticateTokenReadOnly verifies a credential without changing its
// last-used timestamp.
func (s *Service) AuthenticateTokenReadOnly(ctx context.Context, presented string) (TokenAuth, error) {
	return s.authenticateToken(ctx, presented, false)
}

func (s *Service) authenticateToken(ctx context.Context, presented string, touch bool) (TokenAuth, error) {
	presented = strings.TrimSpace(presented)
	if presented == "" {
		return TokenAuth{}, ErrInvalidCredentials
	}

	token, err := s.store.TokenByHash(ctx, security.HashToken(presented))
	if err != nil {
		return TokenAuth{}, ErrInvalidCredentials
	}
	if !token.Usable(s.now()) {
		return TokenAuth{}, ErrInvalidCredentials
	}

	// A user token is only as good as the membership behind it: if the
	// holder left the organization the credential stops working, even if
	// the revocation sweep has not reached it.
	role := user.RoleViewer
	if token.OwnerType == string(security.OwnerUser) && token.OrgID != 0 {
		access, accessErr := s.Access(ctx, token.OrgID, token.OwnerID)
		if accessErr != nil {
			return TokenAuth{}, ErrInvalidCredentials
		}
		granted, roleErr := user.ParseRole(token.Role)
		if roleErr != nil {
			return TokenAuth{}, ErrInvalidCredentials
		}
		role = user.CapRole(access.Role, granted)
	} else if parsed, roleErr := user.ParseRole(token.Role); roleErr == nil {
		role = parsed
	}

	scope, err := security.ParseScope(token.Scope)
	if err != nil {
		scope = security.ScopeRead
	}

	// A successful authentication records last_used_at. A failure to
	// write it does not fail the request: the credential is valid and the
	// timestamp is bookkeeping.
	if touch {
		_ = s.store.TouchToken(ctx, token.ID)
	}

	return TokenAuth{Token: token, Role: role, Scope: scope}, nil
}
