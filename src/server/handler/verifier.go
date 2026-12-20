package handler

import (
	"context"
	"strconv"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/service"
)

// ScopeTwoFactorPending marks a session that has signed in with a
// password but has not yet answered its second factor.
//
// Such a session exists — the challenge route needs it — but it stands
// for nothing else, so it is carried as a scope the request helpers
// refuse rather than as an ordinary identity.
const ScopeTwoFactorPending = "2fa_pending"

// Verifier resolves bearer tokens and Regular User session cookies for
// the PART 12 authentication stage. Each token keeps its owner's identity
// kind; an admin or organization credential is never converted to a user.
type Verifier struct {
	svc   *service.Service
	admin *admin.Service
	// cookieName is the Regular User session cookie. A session presented
	// under any other cookie is not this verifier's to resolve.
	cookieName string
}

// SetAdminService enables account-level password restriction checks for
// Server Admin bearer tokens using the shared API surface.
func (v *Verifier) SetAdminService(svc *admin.Service) {
	if v != nil {
		v.admin = svc
	}
}

// NewVerifier builds the credential verifier for the configured service.
func NewVerifier(svc *service.Service, cookieName string) *Verifier {
	return &Verifier{svc: svc, cookieName: cookieName}
}

// Ensure the verifier satisfies the interface the Auth stage expects.
var _ middleware.TokenVerifier = (*Verifier)(nil)

// VerifySession resolves a browser session cookie.
//
// A cookie under any other name is declined without a lookup, so an
// admin session value can never be resolved into a Regular User.
func (v *Verifier) VerifySession(ctx context.Context, cookieName, value string) (middleware.AuthInfo, bool) {
	return v.verifySession(ctx, cookieName, value, false)
}

// VerifySessionReadOnly resolves a browser session without updating
// activity metadata or deleting an expired session.
func (v *Verifier) VerifySessionReadOnly(ctx context.Context, cookieName, value string) (middleware.AuthInfo, bool) {
	return v.verifySession(ctx, cookieName, value, true)
}

func (v *Verifier) verifySession(ctx context.Context, cookieName, value string, readOnly bool) (middleware.AuthInfo, bool) {
	if v == nil || v.svc == nil || cookieName != v.cookieName || value == "" {
		return middleware.AuthInfo{}, false
	}

	var account model.User
	var session model.Session
	var err error
	if readOnly {
		account, session, err = v.svc.ResolveSessionReadOnly(ctx, value)
	} else {
		account, session, err = v.svc.ResolveSession(ctx, value)
	}
	if err != nil {
		return middleware.AuthInfo{}, false
	}

	info := middleware.AuthInfo{
		Subject:            strconv.FormatInt(account.ID, 10),
		Kind:               middleware.SubjectUser,
		Source:             "cookie:" + cookieName,
		SessionID:          strconv.FormatInt(session.ID, 10),
		CredentialBinding:  "session:" + strconv.FormatInt(session.ID, 10),
		MustChangePassword: account.MustChangePassword,
	}

	// A session that owes a second factor is reported as pending rather
	// than refused: the challenge route has to be able to find it, and
	// every other route has to refuse it.
	if !session.TwoFactorOK {
		enabled, twoFactorErr := v.svc.TwoFactorEnabled(ctx, account.ID)
		if twoFactorErr != nil {
			return middleware.AuthInfo{}, false
		}
		if enabled {
			info.Scopes = []string{ScopeTwoFactorPending}
		}
	}

	return info, true
}

// VerifyToken resolves an API token.
//
// The identity carries the permissions the credential actually grants —
// the token's own narrowing capped by the role of the member who issued
// it — so a handler asking what a token may do gets the capped answer,
// never the issuer's full standing.
func (v *Verifier) VerifyToken(ctx context.Context, token, source string) (middleware.AuthInfo, bool) {
	return v.verifyToken(ctx, token, source, false)
}

// VerifyTokenReadOnly validates an API token without updating its
// last-used timestamp.
func (v *Verifier) VerifyTokenReadOnly(ctx context.Context, token, source string) (middleware.AuthInfo, bool) {
	return v.verifyToken(ctx, token, source, true)
}

func (v *Verifier) verifyToken(ctx context.Context, token, source string, readOnly bool) (middleware.AuthInfo, bool) {
	if v == nil || v.svc == nil || token == "" {
		return middleware.AuthInfo{}, false
	}

	var auth service.TokenAuth
	var err error
	if readOnly {
		auth, err = v.svc.AuthenticateTokenReadOnly(ctx, token)
	} else {
		auth, err = v.svc.AuthenticateToken(ctx, token)
	}
	if err != nil {
		return middleware.AuthInfo{}, false
	}
	if auth.Token.OwnerType == string(security.OwnerOrg) {
		kind := middleware.SubjectOrganization
		if auth.Token.Scope == string(security.ScopeAgent) {
			kind = middleware.SubjectService
		}
		return middleware.AuthInfo{
			Subject: strconv.FormatInt(auth.Token.OwnerID, 10), Kind: kind,
			Source: source, TokenScope: string(auth.Token.Scope), TokenOwnerType: auth.Token.OwnerType,
			TokenID: auth.Token.ID, CredentialBinding: "token:" + security.HashToken(token),
		}, true
	}
	if auth.Token.OwnerType == string(security.OwnerAdmin) {
		mustChangePassword := false
		if v.admin != nil {
			var err error
			mustChangePassword, err = v.admin.PasswordChangeRequired(ctx, auth.Token.OwnerID)
			if err != nil {
				return middleware.AuthInfo{}, false
			}
		}
		return middleware.AuthInfo{
			Subject: strconv.FormatInt(auth.Token.OwnerID, 10), Kind: middleware.SubjectAdmin,
			Source: source, TokenScope: string(auth.Token.Scope), TokenOwnerType: auth.Token.OwnerType,
			TokenID: auth.Token.ID, CredentialBinding: "token:" + security.HashToken(token),
			MustChangePassword: mustChangePassword,
		}, true
	}
	if auth.Token.OwnerType != string(security.OwnerUser) {
		return middleware.AuthInfo{}, false
	}
	mustChangePassword, err := v.svc.PasswordChangeRequired(ctx, auth.Token.OwnerID)
	if err != nil {
		return middleware.AuthInfo{}, false
	}

	scopes := make([]string, 0, len(auth.Role.Permissions())+1)
	for _, permission := range auth.Role.Permissions() {
		scopes = append(scopes, string(permission))
	}
	if auth.Token.Capability != "" {
		scopes = append(scopes, auth.Token.Capability)
	}

	return middleware.AuthInfo{
		Subject:            strconv.FormatInt(auth.Token.OwnerID, 10),
		Kind:               middleware.SubjectUser,
		Source:             source,
		Scopes:             scopes,
		TokenScope:         string(auth.Token.Scope),
		TokenOwnerType:     auth.Token.OwnerType,
		TokenRole:          string(auth.Role),
		TokenID:            auth.Token.ID,
		TokenCapability:    auth.Token.Capability,
		CredentialBinding:  "token:" + security.HashToken(token),
		MustChangePassword: mustChangePassword,
	}, true
}
