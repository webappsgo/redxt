package handler

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/avatar"
	"github.com/webappsgo/redxt/src/common/httputil"
	"github.com/webappsgo/redxt/src/config"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/swagger"
)

// API returns the versioned REST surface for PART 34, 35 and 36.
//
// The mux is built from the same table that produces the OpenAPI and
// GraphQL documents, so PART 14's requirement that all three surfaces
// describe one API holds by construction: a route cannot be served
// without being documented, and none can be documented without being
// served.
//
// Routes are registered under their full absolute paths so the mux sees
// exactly the path the client sent. Mounting a subtree without rewriting
// the path keeps one routing table for the whole server instead of a
// private one per feature.
func (h *Handler) API() http.Handler {
	registry := h.apiMux()
	return h.withPrivacySignal(h.negotiateAPI(registry, registry))
}

func (h *Handler) transferHandler(class string, next http.Handler) http.Handler {
	limiter := h.transferLimiter
	if limiter == nil {
		limiter = middleware.NewTransferLimiter()
	}
	return limiter.Wrap(class, func() int {
		return config.DefaultTransfersPerClient
	}, h.clientIP, next)
}

func (h *Handler) routeHandler(class string, next http.Handler) http.Handler {
	withTransferLimit := h.transferHandler(class, next)
	wrapped := middleware.RequestTimeout(class, func() middleware.RequestTimeoutPolicy {
		if h.config == nil {
			return middleware.RequestTimeoutPolicy{}
		}
		limits := h.config.Limit
		return middleware.RequestTimeoutPolicy{
			Read: limits.Timeout.Read.Duration(), Write: limits.Timeout.Write.Duration(), Stall: config.DefaultTransferStallTimeout, MaxBodySize: int64(limits.MaxBodySize),
		}
	}, withTransferLimit)
	return redxtserver.WithRouteClass(class, wrapped)
}

func (h *Handler) apiMux() *redxtserver.RouteRegistry {
	base := h.apiBase()
	mux := h.routeRegistry.Fork(http.NewServeMux(), h.ExternalAuthProviderCondition, "api")

	for _, rt := range apiRoutes() {
		endpoint := rt.handler(h)
		operation := rt.op
		dispatch := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if info, ok := middleware.AuthFromContext(r.Context()); ok && info.SessionID == "" && info.TokenOwnerType != "" {
				if info.TokenOwnerType == "user" {
					r = r.WithContext(service.WithTokenRole(r.Context(), info.TokenRole))
				}
				if !tokenScopeAllows(operation, info) {
					w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
					_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
					return
				}
			}
			endpoint.ServeHTTP(w, r)
		})
		wrapped := h.routeHandler(operation.Class, dispatch)
		registeredOperation := operation
		if err := mux.Add(redxtserver.Route{
			Method: operation.Method, Kind: routeKind(operation), Path: operation.FullPath(base),
			OperationID: operation.ID, Summary: operation.Summary, Listed: !operation.Internal && operation.Tag != "admin" && operation.Tag != "administration",
			Internal: operation.Internal, MountedWhen: operation.MountedWhen, Class: operation.Class,
			Operation: &registeredOperation,
			Handler:   redxtserver.WithRouteClass(operation.Class, wrapped),
		}); err != nil {
			panic(err)
		}
	}

	if err := mux.Add(redxtserver.Route{Kind: "internal", Internal: true, Path: "/", Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
	})}); err != nil {
		panic(err)
	}

	return mux
}

func routeKind(operation swagger.Operation) string {
	if operation.Internal {
		return "internal"
	}
	return "api"
}

func tokenScopeAllows(operation swagger.Operation, info middleware.AuthInfo) bool {
	if operation.Path == "/server/auth/check" {
		return true
	}
	if operation.ID == "orgs.dhcp.leases.list" && info.TokenCapability != service.CapabilityDHCPLeasesRead {
		return false
	}
	if operation.RequiredTokenScope != "" && info.TokenScope != operation.RequiredTokenScope {
		return false
	}
	if info.TokenScope == "agent" {
		switch info.TokenOwnerType {
		case "org":
			switch operation.ID {
			case "orgs.agents.register", "orgs.agents.heartbeat", "orgs.agents.report":
				return operation.Method == http.MethodPost
			case "orgs.agents.policy":
				return operation.Method == http.MethodGet
			}
		case "user":
			switch operation.ID {
			case "users.agents.register", "users.agents.heartbeat", "users.agents.report":
				return operation.Method == http.MethodPost
			case "users.agents.policy":
				return operation.Method == http.MethodGet
			}
		}
		return false
	}
	if strings.HasPrefix(info.TokenCapability, "ddns:update:") {
		return operation.ID == "ddns.update" && operation.Method == http.MethodPost && info.HasScope("records:write")
	}
	switch info.TokenScope {
	case "read":
		return operation.Method == http.MethodGet
	case "read-write":
		return operation.Method != http.MethodDelete && operation.Tag != "admin"
	case "global":
		return operation.Tag != "admin" || info.TokenOwnerType == "admin"
	default:
		return false
	}
}

// APIPrefixes returns the patterns the main router mounts this handler
// on. A bare prefix and its slashed form are both listed because Go's
// mux treats them as different patterns.
func (h *Handler) APIPrefixes() []string {
	base := h.apiBase()
	prefixes := []string{
		base + "/",
		base + "/server/about",
		base + "/server/help",
		base + "/server/help/mcp",
		base + "/server/privacy",
		base + "/server/terms",
		base + "/server/dpo",
		base + "/server/security",
		base + "/server/security/report-received",
		base + "/server/security/",
		base + "/server/preferences",
		base + "/server/preferences/",
		base + "/server/auth/",
		base + "/users",
		base + "/users/",
		base + "/orgs",
		base + "/orgs/",
	}
	for _, prefix := range append([]string(nil), prefixes...) {
		if !strings.HasSuffix(prefix, "/") {
			prefixes = append(prefixes, prefix+".txt")
		}
	}
	return prefixes
}

// userSubResources are the fixed segments under the user scope. They are
// listed so a single trailing segment that is not one of them can be
// recognized as a vanity username.
var userSubResources = map[string]bool{
	"agents":   true,
	"settings": true,
	"security": true,
	"sessions": true,
	"tokens":   true,
}

// IsPublicPath reports whether a path may be reached without a
// credential.
//
// Only the authentication flows, the public vanity profiles, and the
// server-rendered pages that lead to them qualify. Everything else
// answers unauthorized before a handler runs, so a missing credential
// can never be mistaken for an anonymous one.
//
// The answer covers this handler's own surfaces only. A path belonging
// to another PART is reported public here because this handler has no
// standing to refuse it; that PART guards its own routes.
func (h *Handler) IsPublicPath(path string) bool {
	base := h.apiBase()
	clean := strings.TrimSuffix(path, "/")
	if strings.HasPrefix(clean, base+"/") {
		clean = strings.TrimSuffix(clean, httputil.TextExtension)
	}

	if !h.owns(clean) {
		return true
	}
	if strings.HasPrefix(clean, base+"/") {
		found := false
		for _, route := range apiRoutes() {
			if apiPathMatches(route.op.FullPath(base), clean) {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	// The REST tree is refused up front, because an API client that is
	// missing a credential wants to be told so, not redirected to a
	// sign-in page it cannot fill in. Only the authentication flows and
	// the public vanity profiles are open.
	if strings.HasPrefix(clean, base+"/") {
		if strings.HasPrefix(clean, base+"/data/") {
			return true
		}
		if clean == base+"/server/about" || clean == base+"/server/help" || clean == base+"/server/help/mcp" || clean == base+"/server/privacy" || clean == base+"/server/terms" || clean == base+"/server/dpo" || clean == base+"/server/security" || clean == base+"/server/security/policy" || clean == base+"/server/security/thanks" || clean == base+"/server/security/report-received" || clean == base+"/server/preferences" || clean == base+"/server/preferences/sync" || strings.HasPrefix(clean, base+"/server/preferences/sync/") {
			return true
		}
		if strings.HasPrefix(clean, base+"/server/auth/") {
			return true
		}
		if rest, ok := strings.CutPrefix(clean, base+"/users/"); ok {
			return rest != "" && !strings.Contains(rest, "/") && !userSubResources[rest]
		}
		if rest, ok := strings.CutPrefix(clean, base+"/orgs/"); ok {
			return rest != "" && !strings.Contains(rest, "/")
		}
		return false
	}

	// Every server-rendered page is reachable without a credential, and
	// each one decides for itself what an anonymous visitor gets. A
	// browser asking for a page it is not signed in for must land on the
	// sign-in form, not on a bare 401 with no way forward, and only the
	// page handler can send that redirect. The middleware still resolves
	// a session when the request carries one, so a signed-in visitor is
	// recognised on exactly the same paths.
	return true
}

// owns reports whether a path is served by this handler at all.
func (h *Handler) owns(path string) bool {
	for _, prefix := range append(h.APIPrefixes(), h.WebPrefixes()...) {
		if strings.HasSuffix(prefix, "/") {
			if strings.HasPrefix(path, prefix) {
				return true
			}
			continue
		}
		if path == prefix {
			return true
		}
	}
	return false
}

// requireUser resolves the caller or writes the unauthorized envelope.
func (h *Handler) requireUser(w http.ResponseWriter, r *http.Request) (caller, bool) {
	c, ok := currentUser(r)
	if !ok {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return caller{}, false
	}
	if c.Pending {
		_ = apierror.SendErrorCode(w, apierror.CodeTwoFactorRequired)
		return caller{}, false
	}
	if !h.passwordChangeAccess(w, r, c.UserID, false) {
		return caller{}, false
	}
	return c, true
}

func (h *Handler) passwordChangeAccess(w http.ResponseWriter, r *http.Request, userID int64, web bool) bool {
	required, err := h.svc.PasswordChangeRequired(r.Context(), userID)
	if err != nil {
		if web {
			h.renderErr(w, r, "message", "Security", messageData{}, err)
		} else {
			sendErr(w, err)
		}
		return false
	}
	if !required {
		return true
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	if r.Method == http.MethodPost && strings.HasSuffix(path, "/server/auth/password/change-required") {
		return true
	}
	if web && r.Method == http.MethodGet && path == "/server/auth/password/change-required" {
		return true
	}
	if web {
		redirect(w, r, "/server/auth/password/change-required")
	} else {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
	}
	return false
}

// requireSession resolves a caller that authenticated with a browser
// session rather than an API token.
//
// Credential management and second-factor enrollment are refused to a
// token. Password changes are also refused unless the account is in a
// forced-change state, in which case only the password-change endpoint is
// available until the account sets a new password.
func (h *Handler) requireSession(w http.ResponseWriter, r *http.Request) (caller, bool) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return caller{}, false
	}
	if c.Token {
		path := strings.TrimSuffix(r.URL.Path, "/")
		if r.Method == http.MethodPost && strings.HasSuffix(path, "/users/security/password") {
			required, err := h.svc.PasswordChangeRequired(r.Context(), c.UserID)
			if err != nil {
				sendErr(w, err)
				return caller{}, false
			}
			if required {
				return c, true
			}
		}
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return caller{}, false
	}
	return c, true
}

// orgScope resolves the {slug} segment into the caller's membership.
func (h *Handler) orgScope(w http.ResponseWriter, r *http.Request) (caller, service.OrgAccess, bool) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return caller{}, service.OrgAccess{}, false
	}
	access, err := h.svc.AccessBySlug(r.Context(), r.PathValue("slug"), c.UserID)
	if err != nil {
		sendErr(w, err)
		return caller{}, service.OrgAccess{}, false
	}
	return c, access, true
}

// badRequest writes the malformed-body envelope.
func badRequest(w http.ResponseWriter) {
	_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
}

// notFound writes the not-found envelope, which is also the answer for a
// path segment that should be a number and is not.
func notFound(w http.ResponseWriter) {
	_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
}

// userView is the JSON shape of an account.
type userView struct {
	ID            int64     `json:"id"`
	Username      string    `json:"username"`
	Email         string    `json:"email"`
	EmailVerified bool      `json:"email_verified"`
	DisplayName   string    `json:"display_name"`
	Bio           string    `json:"bio,omitempty"`
	Location      string    `json:"location,omitempty"`
	Website       string    `json:"website,omitempty"`
	AvatarURL     string    `json:"avatar_url,omitempty"`
	AvatarType    string    `json:"avatar_type"`
	Timezone      string    `json:"timezone,omitempty"`
	Visibility    string    `json:"visibility"`
	OrgVisibility bool      `json:"org_visibility"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
}

// newUserView renders an account for its owner. The password hash and
// the lockout counters are absent by construction, not by omission.
func newUserView(u model.User) userView {
	view := userView{
		ID:            u.ID,
		Username:      u.Username,
		Email:         u.Email,
		EmailVerified: u.EmailVerified,
		DisplayName:   u.DisplayName,
		Bio:           u.Bio,
		Location:      u.Location,
		Website:       u.Website,
		AvatarURL:     u.AvatarURL,
		AvatarType:    u.AvatarType,
		Timezone:      u.Timezone,
		Visibility:    u.Visibility,
		OrgVisibility: u.OrgVisibility,
		Status:        u.Status,
		CreatedAt:     u.CreatedAt,
	}
	if u.AvatarType == "gravatar" {
		view.AvatarURL = avatar.GravatarURL(u.ContactEmail(), 128)
	}
	return view
}

func (h *Handler) requestUserView(r *http.Request, u model.User) userView {
	view := newUserView(u)
	if h.trackingOverlayRequest(r) && u.AvatarType == "gravatar" {
		view.AvatarURL = "/static/icons/icon-128.png"
	}
	return view
}

// orgView is the JSON shape of an organization.
type orgView struct {
	ID          int64     `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Website     string    `json:"website,omitempty"`
	Location    string    `json:"location,omitempty"`
	AvatarURL   string    `json:"avatar_url,omitempty"`
	AvatarType  string    `json:"avatar_type"`
	Visibility  string    `json:"visibility"`
	Personal    bool      `json:"personal"`
	OwnerID     int64     `json:"owner_id"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

// newOrgView renders an organization.
func newOrgView(o model.Org) orgView {
	view := orgView{
		ID:          o.ID,
		Slug:        o.Slug,
		Name:        o.Name,
		Description: o.Description,
		Website:     o.Website,
		Location:    o.Location,
		AvatarURL:   o.AvatarURL,
		AvatarType:  o.AvatarType,
		Visibility:  o.Visibility,
		Personal:    o.Personal,
		OwnerID:     o.OwnerID,
		Status:      o.Status,
		CreatedAt:   o.CreatedAt,
	}
	if o.AvatarType == "gravatar" {
		view.AvatarURL = avatar.IdenticonURL(o.Slug, 128)
	}
	return view
}

// orgViews renders a list of organizations.
func orgViews(list []model.Org) []orgView {
	out := make([]orgView, 0, len(list))
	for _, o := range list {
		out = append(out, newOrgView(o))
	}
	return out
}

// memberView is the JSON shape of an organization membership.
//
// AI.md's "What Basic Info Means" table (PART 35, Org-Scoped User
// Visibility) marks email as not visible in an org context or publicly,
// for every role without exception — there is no manager carve-out.
// Email is never populated here; org member management that genuinely
// needs an address (e.g. re-sending an invite) uses the invite record's
// own email, not this view.
type memberView struct {
	UserID   int64     `json:"user_id"`
	Username string    `json:"username"`
	Role     string    `json:"role"`
	JoinedAt time.Time `json:"joined_at"`
}

// inviteView is the JSON shape of a pending invitation.
//
// The code is absent: only its hash is stored, and the plaintext exists
// exactly once, in the response that created it.
type inviteView struct {
	ID        int64     `json:"id"`
	Email     string    `json:"email,omitempty"`
	Role      string    `json:"role"`
	MaxUses   int       `json:"max_uses"`
	UseCount  int       `json:"use_count"`
	InvitedBy int64     `json:"invited_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// newInviteView renders an invitation without its code.
func newInviteView(inv model.Invite) inviteView {
	return inviteView{
		ID:        inv.ID,
		Email:     inv.Email,
		Role:      inv.Role,
		MaxUses:   inv.MaxUses,
		UseCount:  inv.UseCount,
		InvitedBy: inv.InvitedBy,
		CreatedAt: inv.CreatedAt,
		ExpiresAt: inv.ExpiresAt,
	}
}

// tokenView is the JSON shape of an API token.
type tokenView struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Prefix     string    `json:"prefix"`
	Last4      string    `json:"last4"`
	Masked     string    `json:"-"`
	Scope      string    `json:"scope"`
	Role       string    `json:"role,omitempty"`
	OrgID      int64     `json:"org_id,omitempty"`
	ZoneID     int64     `json:"zone_id,omitempty"`
	Capability string    `json:"capability,omitempty"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	RevokedAt  time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// newTokenView renders a token record without its hash.
func newTokenView(t model.Token) tokenView {
	return tokenView{
		ID:         t.ID,
		Name:       t.Name,
		Prefix:     t.Prefix,
		Last4:      t.Last4,
		Masked:     t.Masked(),
		Scope:      t.Scope,
		Role:       t.Role,
		OrgID:      t.OrgID,
		ZoneID:     t.ZoneID,
		Capability: t.Capability,
		LastUsedAt: t.LastUsedAt,
		ExpiresAt:  t.ExpiresAt,
		RevokedAt:  t.RevokedAt,
		CreatedAt:  t.CreatedAt,
	}
}

// tokenViews renders a list of token records.
func tokenViews(list []model.Token) []tokenView {
	out := make([]tokenView, 0, len(list))
	for _, t := range list {
		out = append(out, newTokenView(t))
	}
	return out
}

// domainView is the JSON shape of a custom domain.
type domainView struct {
	ID                        int64     `json:"id"`
	OwnerType                 string    `json:"owner_type"`
	OwnerID                   int64     `json:"owner_id"`
	OrgID                     int64     `json:"org_id"`
	Domain                    string    `json:"domain"`
	Purpose                   string    `json:"purpose"`
	IsApex                    bool      `json:"is_apex"`
	IsWildcard                bool      `json:"is_wildcard"`
	VerificationStatus        string    `json:"verification_status"`
	VerifiedAt                time.Time `json:"verified_at,omitempty"`
	SSLEnabled                bool      `json:"ssl_enabled"`
	SSLStatus                 string    `json:"ssl_status"`
	SSLChallenge              string    `json:"-"`
	SSLExpiresAt              time.Time `json:"ssl_expires_at,omitempty"`
	Status                    string    `json:"status"`
	SuspendReason             string    `json:"suspend_reason,omitempty"`
	CreatedAt                 time.Time `json:"created_at"`
	StatusDisplay             string    `json:"-"`
	VerificationStatusDisplay string    `json:"-"`
	SSLStatusDisplay          string    `json:"-"`
	SSLChallengeDisplay       string    `json:"-"`
	PurposeDisplay            string    `json:"-"`
}

// newDomainView renders a custom domain.
//
// The verification token is deliberately absent. It is served only by
// the verification-instructions route, which requires the organization
// settings permission, so a viewer cannot read the challenge value out
// of an ordinary listing.
func newDomainView(d model.Domain) domainView {
	return domainView{
		ID:                 d.ID,
		OwnerType:          d.OwnerType,
		OwnerID:            d.OwnerID,
		OrgID:              d.OrgID,
		Domain:             d.Name,
		Purpose:            d.Purpose,
		IsApex:             d.IsApex,
		IsWildcard:         d.IsWildcard,
		VerificationStatus: d.VerificationStatus,
		VerifiedAt:         d.VerifiedAt,
		SSLEnabled:         d.SSLEnabled,
		SSLStatus:          d.SSLStatus,
		SSLChallenge:       d.SSLChallenge,
		SSLExpiresAt:       d.SSLExpiresAt,
		Status:             d.Status,
		SuspendReason:      d.SuspendReason,
		CreatedAt:          d.CreatedAt,
	}
}

// registerBody is the account-creation payload.
type registerBody struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Invite   string `json:"invite"`
}

// readRegister fills a registration payload from either encoding.
func readRegister(r *http.Request) (registerBody, error) {
	var body registerBody
	form, err := bind(r, &body)
	if err != nil {
		return body, err
	}
	if form {
		body.Username = formValue(r, "username")
		body.Email = formValue(r, "email")
		body.Password = r.PostFormValue("password")
		body.Invite = formValue(r, "invite")
	}
	return body, nil
}

// apiRegisterForm describes registration availability and an optional invite code.
func (h *Handler) apiRegisterForm(w http.ResponseWriter, r *http.Request) {
	data := h.registerPageData(r.PathValue("code"))
	sendOK(w, map[string]any{
		"closed":          data.Closed,
		"invite_required": data.InviteRequired,
		"code":            data.Code,
	})
}

// apiRegister creates a Regular User account.
func (h *Handler) apiRegister(w http.ResponseWriter, r *http.Request) {
	body, err := readRegister(r)
	if err != nil {
		badRequest(w)
		return
	}
	h.register(w, r, body)
}

// apiRegisterWithInvite creates an account from an invite link, which
// carries the code in the path rather than the body.
func (h *Handler) apiRegisterWithInvite(w http.ResponseWriter, r *http.Request) {
	body, err := readRegister(r)
	if err != nil {
		badRequest(w)
		return
	}
	body.Invite = r.PathValue("code")
	h.register(w, r, body)
}

// register performs the account creation both registration routes share.
func (h *Handler) register(w http.ResponseWriter, r *http.Request, body registerBody) {
	account, err := h.svc.Register(r.Context(), service.RegisterInput{
		Username:   body.Username,
		Email:      body.Email,
		Password:   body.Password,
		InviteCode: body.Invite,
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, h.requestUserView(r, account))
}

// apiLoginForm describes the available fields and external sign-in providers.
func (h *Handler) apiLoginForm(w http.ResponseWriter, _ *http.Request) {
	mode := h.svc.RegistrationMode()
	providers := h.externalLoginProviders()
	providerData := make([]map[string]string, 0, len(providers))
	for _, provider := range providers {
		providerData = append(providerData, map[string]string{
			"name": provider.Name, "display_name": provider.DisplayName,
		})
	}
	sendOK(w, map[string]any{
		"registration_open":  mode.SelfServiceAllowed() || mode.InviteAllowed(),
		"external_providers": providerData,
	})
}

// apiForgotPasswordForm describes the identifier field without checking whether it exists.
func (h *Handler) apiForgotPasswordForm(w http.ResponseWriter, _ *http.Request) {
	sendOK(w, map[string]string{"identifier": ""})
}

// apiResetPasswordForm returns the reset token carried by the current form URL.
func (h *Handler) apiResetPasswordForm(w http.ResponseWriter, r *http.Request) {
	sendOK(w, map[string]string{"token": r.URL.Query().Get("token")})
}

// apiLogin verifies a password and opens a session.
func (h *Handler) apiLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Identifier = formValue(r, "identifier")
		body.Password = r.PostFormValue("password")
	}

	result, err := h.svc.Login(r.Context(), service.LoginInput{
		Identifier: body.Identifier,
		Password:   body.Password,
		IP:         h.clientIP(r),
		UserAgent:  r.UserAgent(),
		APILogin:   true,
	})
	if err != nil {
		if h.admin != nil {
			if token, account, requires2FA, adminErr := h.admin.LoginAPI(r.Context(), body.Identifier, body.Password, h.clientIP(r), r.UserAgent()); adminErr == nil {
				middleware.MarkLoginAttempt(r, middleware.LoginAttemptSucceeded)
				if h.config.Server.Security.MFA.Enabled {
					allowed, policyErr := h.adminHasAllowedMFAMethod(r.Context(), account.ID)
					if policyErr != nil {
						_ = h.admin.RevokeAdminLoginToken(r.Context(), account.ID)
						_ = apierror.SendErrorCode(w, apierror.CodeServerError)
						return
					}
					if !allowed {
						if !requires2FA {
							if revokeErr := h.admin.RevokeAdminLoginToken(r.Context(), account.ID); revokeErr != nil {
								_ = apierror.SendErrorCode(w, apierror.CodeServerError)
								return
							}
						}
						_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
						return
					}
				}
				if requires2FA {
					sendOK(w, map[string]any{"requires_2fa": true, "partial_token": token})
					return
				}
				sendOK(w, map[string]any{"token": token, "admin": map[string]any{"id": account.ID, "username": account.Username}, "requires_2fa": false, "password_change_required": account.MustChangePassword})
				return
			} else if !errors.Is(adminErr, admin.ErrInvalidCredentials) {
				sendErr(w, adminErr)
				return
			}
		}
		if errors.Is(err, service.ErrInvalidCredentials) {
			middleware.MarkLoginAttempt(r, middleware.LoginAttemptFailed)
		}
		sendErr(w, err)
		return
	}
	middleware.MarkLoginAttempt(r, middleware.LoginAttemptSucceeded)
	if result.TwoFactorPending {
		sendOK(w, map[string]any{"requires_2fa": true, "partial_token": result.PartialToken})
		return
	}
	issued, err := h.svc.IssueLoginToken(r.Context(), result.User.ID)
	if err != nil {
		sendErr(w, err)
		return
	}
	h.svc.NotifyUserAPILoginIfNew(r.Context(), result.User.ID, h.clientIP(r), r.UserAgent())
	sendOK(w, map[string]any{"token": issued.Secret, "user": h.requestUserView(r, result.User), "requires_2fa": false, "password_change_required": result.User.MustChangePassword})
}

// apiTwoFactorChallenge completes a sign-in that is waiting on a code.
func (h *Handler) apiTwoFactorChallenge(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PartialToken string `json:"partial_token"`
		Code         string `json:"code"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.PartialToken = formValue(r, "partial_token")
		body.Code = formValue(r, "code")
	}
	partial, err := h.svc.PendingLoginChallenge(r.Context(), body.PartialToken)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	switch partial.AccountType {
	case "admin":
		if h.admin == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		if !h.adminMFAMethodAllowed("totp") {
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		token, account, completeErr := h.admin.CompleteLoginAPITwoFactor(r.Context(), body.PartialToken, body.Code)
		if completeErr != nil {
			sendErr(w, completeErr)
			return
		}
		sendOK(w, map[string]any{"token": token, "admin": map[string]any{"id": account.ID, "username": account.Username}, "requires_2fa": false, "password_change_required": account.MustChangePassword})
	case "user":
		partial, account, completeErr := h.svc.CompletePartialTwoFactor(r.Context(), body.PartialToken, body.Code)
		if completeErr != nil {
			sendErr(w, completeErr)
			return
		}
		issued, issueErr := h.svc.IssueLoginToken(r.Context(), account.ID)
		if issueErr != nil {
			sendErr(w, issueErr)
			return
		}
		h.svc.NotifyUserAPILoginIfNew(r.Context(), account.ID, partial.IP, partial.UserAgent)
		sendOK(w, map[string]any{"token": issued.Secret, "user": h.requestUserView(r, account), "requires_2fa": false})
	default:
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
	}
}

// apiUseLoginRecovery consumes a partial login challenge and one recovery key.
func (h *Handler) apiUseLoginRecovery(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PartialToken string `json:"partial_token"`
		RecoveryKey  string `json:"recovery_key"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.PartialToken = formValue(r, "partial_token")
		body.RecoveryKey = formValue(r, "recovery_key")
	}
	partial, err := h.svc.PendingLoginChallenge(r.Context(), body.PartialToken)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	switch partial.AccountType {
	case "admin":
		if h.admin == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		if h.config.Server.Security.MFA.Enabled {
			allowed, policyErr := h.adminHasAllowedMFAMethod(r.Context(), partial.AccountID)
			if policyErr != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			if !allowed {
				_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
				return
			}
		}
		token, account, remaining, completeErr := h.admin.CompleteLoginAPIRecovery(r.Context(), body.PartialToken, body.RecoveryKey)
		if completeErr != nil {
			sendErr(w, completeErr)
			return
		}
		securityURL := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/") + "/" + account.Username + "/profile/security"
		sendOK(w, map[string]any{"token": token, "admin": map[string]any{"id": account.ID, "username": account.Username}, "requires_2fa": false, "remaining_keys": remaining, "security_url": securityURL})
	case "user":
		partial, account, remaining, completeErr := h.svc.CompletePartialRecovery(r.Context(), body.PartialToken, body.RecoveryKey)
		if completeErr != nil {
			sendErr(w, completeErr)
			return
		}
		issued, issueErr := h.svc.IssueLoginToken(r.Context(), account.ID)
		if issueErr != nil {
			sendErr(w, issueErr)
			return
		}
		h.svc.NotifyUserAPILoginIfNew(r.Context(), account.ID, partial.IP, partial.UserAgent)
		sendOK(w, map[string]any{"token": issued.Secret, "user": h.requestUserView(r, account), "requires_2fa": false, "remaining_keys": remaining, "security_url": "/users/security"})
	default:
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
	}
}

// apiLogout ends the current session.
func (h *Handler) apiLogout(w http.ResponseWriter, r *http.Request) {
	if info, ok := middleware.AuthFromContext(r.Context()); ok && info.Kind == middleware.SubjectAdmin {
		if h.admin == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			if err := h.admin.LogoutAdminAPIToken(r.Context(), parts[1]); err != nil {
				sendErr(w, err)
				return
			}
		}
		sendOK(w, map[string]any{"signed_out": true})
		return
	}
	providerName, logoutURL := h.oidcLogoutURL(r, h.oidcSessionSource(r))
	if h.admin != nil {
		if cookie, err := r.Cookie(admin.SessionCookieName(h.config)); err == nil && cookie.Value != "" {
			if err := h.admin.Logout(r.Context(), cookie.Value); err != nil {
				sendErr(w, err)
				return
			}
			admin.ClearSessionCookie(w, r, h.config, h.isHTTPS)
		}
	}
	if token := h.sessionToken(r); token != "" {
		if err := h.svc.Logout(r.Context(), token); err != nil {
			sendErr(w, err)
			return
		}
	}
	h.clearSession(w, r)
	if providerName != "" {
		h.auditOIDCLogout(r, providerName, logoutURL != "")
	}
	response := map[string]any{"signed_out": true}
	if logoutURL != "" {
		response["logout_url"] = logoutURL
	}
	sendOK(w, response)
}

// apiPasswordForgot issues a reset token.
//
// The response is identical whether or not an account matched, so the
// endpoint cannot be used to test which addresses are registered.
func (h *Handler) apiPasswordForgot(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Identifier string `json:"identifier"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Identifier = formValue(r, "identifier")
	}

	if _, _, err = h.svc.StartPasswordReset(r.Context(), body.Identifier); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"sent": true})
}

// apiPasswordReset sets a new password from a reset token.
func (h *Handler) apiPasswordReset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Token = formValue(r, "token")
		body.Password = r.PostFormValue("password")
	}

	if err = h.svc.CompletePasswordReset(r.Context(), body.Token, body.Password, h.clientIP(r)); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"updated": true})
}

// apiEmailVerify confirms an address from a verification token.
func (h *Handler) apiEmailVerifyForm(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("code")
	if err := h.svc.ValidateEmailVerification(r.Context(), token); err != nil &&
		(h.admin == nil || h.admin.ValidateEmailVerification(r.Context(), token) != nil) {
		_ = apierror.SendErrorCode(w, apierror.CodeInvalidVerificationToken)
		return
	}
	sendOK(w, map[string]string{"token": token})
}

func (h *Handler) apiEmailVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if _, err := bind(r, &body); err != nil || strings.TrimSpace(body.Token) == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeInvalidVerificationToken)
		return
	}
	if _, err := h.svc.CompleteEmailVerification(r.Context(), body.Token); err != nil {
		if h.admin == nil || h.admin.CompleteEmailVerification(r.Context(), body.Token) != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeInvalidVerificationToken)
			return
		}
	}
	sendOK(w, map[string]bool{"verified": true})
}

// apiMe returns the signed-in account.
func (h *Handler) apiMe(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	account, err := h.svc.User(r.Context(), c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, h.requestUserView(r, account))
}

// apiUpdateProfile writes the caller's own profile.
func (h *Handler) apiUpdateProfile(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}

	var body struct {
		DisplayName       string `json:"display_name"`
		Bio               string `json:"bio"`
		Location          string `json:"location"`
		Website           string `json:"website"`
		AvatarURL         string `json:"avatar_url"`
		Timezone          string `json:"timezone"`
		NotificationEmail string `json:"notification_email"`
		Visibility        string `json:"visibility"`
		OrgVisibility     bool   `json:"org_visibility"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.DisplayName = formValue(r, "display_name")
		body.Bio = formValue(r, "bio")
		body.Location = formValue(r, "location")
		body.Website = formValue(r, "website")
		body.AvatarURL = formValue(r, "avatar_url")
		body.Timezone = formValue(r, "timezone")
		body.NotificationEmail = formValue(r, "notification_email")
		body.Visibility = formValue(r, "visibility")
		body.OrgVisibility = formBool(r, "org_visibility")
	}

	account, err := h.svc.UpdateProfile(r.Context(), c.UserID, service.ProfileInput{
		DisplayName:       body.DisplayName,
		Bio:               body.Bio,
		Location:          body.Location,
		Website:           body.Website,
		AvatarURL:         body.AvatarURL,
		Timezone:          body.Timezone,
		NotificationEmail: body.NotificationEmail,
		Visibility:        body.Visibility,
		OrgVisibility:     body.OrgVisibility,
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, h.requestUserView(r, account))
}

// prefsView is the JSON shape of a user's preferences.
type prefsView struct {
	ShowEmail     bool   `json:"show_email"`
	ShowActivity  bool   `json:"show_activity"`
	ShowOrgs      bool   `json:"show_orgs"`
	Searchable    bool   `json:"searchable"`
	EmailSecurity bool   `json:"email_security"`
	EmailOrg      bool   `json:"email_org"`
	EmailProduct  bool   `json:"email_product"`
	Theme         string `json:"theme"`
	FontSize      string `json:"font_size"`
	ReduceMotion  bool   `json:"reduce_motion"`
	DateFormat    string `json:"date_format"`
	TimeFormat    string `json:"time_format"`
}

func canonicalDateFormat(value string) string {
	if value == "iso" {
		return "YYYY-MM-DD"
	}
	return value
}

func validDateTimePreferences(dateFormat, timeFormat string) bool {
	switch canonicalDateFormat(dateFormat) {
	case "auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY":
	default:
		return false
	}
	switch timeFormat {
	case "auto", "12h", "24h":
		return true
	default:
		return false
	}
}

// newPrefsView renders stored preferences.
func newPrefsView(p model.Preferences) prefsView {
	return prefsView{
		ShowEmail:     p.ShowEmail,
		ShowActivity:  p.ShowActivity,
		ShowOrgs:      p.ShowOrgs,
		Searchable:    p.Searchable,
		EmailSecurity: p.EmailSecurity,
		EmailOrg:      p.EmailOrg,
		EmailProduct:  p.EmailProduct,
		Theme:         p.Theme,
		FontSize:      p.FontSize,
		ReduceMotion:  p.ReduceMotion,
		DateFormat:    canonicalDateFormat(p.DateFormat),
		TimeFormat:    p.TimeFormat,
	}
}

// apply copies a submitted view onto a stored row.
//
// The owner is left untouched so a caller cannot rewrite somebody else's
// preferences by naming them in the body.
func (v prefsView) apply(p model.Preferences) model.Preferences {
	p.ShowEmail = v.ShowEmail
	p.ShowActivity = v.ShowActivity
	p.ShowOrgs = v.ShowOrgs
	p.Searchable = v.Searchable
	p.EmailSecurity = v.EmailSecurity
	p.EmailOrg = v.EmailOrg
	p.EmailProduct = v.EmailProduct
	p.Theme = v.Theme
	p.FontSize = v.FontSize
	p.ReduceMotion = v.ReduceMotion
	p.DateFormat = v.DateFormat
	p.TimeFormat = v.TimeFormat
	return p
}

// apiPreferences returns the caller's preferences.
func (h *Handler) apiPreferences(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	prefs, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newPrefsView(prefs))
}

// apiSavePreferences writes the caller's preferences.
func (h *Handler) apiSavePreferences(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}

	stored, err := h.svc.Preferences(r.Context(), c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}

	// The current values are the starting point, so a partial JSON body
	// changes only what it names. A form submission replaces the whole
	// set, because an unchecked box is reported by absence and there is
	// no way to tell it apart from a field the caller left alone.
	body := newPrefsView(stored)
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body = prefsView{
			ShowEmail:     formBool(r, "show_email"),
			ShowActivity:  formBool(r, "show_activity"),
			ShowOrgs:      formBool(r, "show_orgs"),
			Searchable:    formBool(r, "searchable"),
			EmailSecurity: formBool(r, "email_security"),
			EmailOrg:      formBool(r, "email_org"),
			EmailProduct:  formBool(r, "email_product"),
			Theme:         formValue(r, "theme"),
			FontSize:      formValue(r, "font_size"),
			ReduceMotion:  formBool(r, "reduce_motion"),
			DateFormat:    formValue(r, "date_format"),
			TimeFormat:    formValue(r, "time_format"),
		}
	}
	if !validDateTimePreferences(body.DateFormat, body.TimeFormat) {
		badRequest(w)
		return
	}

	if err = h.svc.SavePreferences(r.Context(), body.apply(stored)); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, body)
}

// apiSecurity summarizes the caller's authentication state.
func (h *Handler) apiSecurity(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}

	account, err := h.svc.User(r.Context(), c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	enabled, err := h.svc.TwoFactorEnabled(r.Context(), c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sessions, err := h.svc.ListSessions(r.Context(), c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	tokens, err := h.svc.ListTokens(r.Context(), c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}

	sendOK(w, map[string]any{
		"email":              account.Email,
		"email_verified":     account.EmailVerified,
		"two_factor_enabled": enabled,
		"last_login_at":      account.LastLoginAt,
		"active_sessions":    len(sessions),
		"api_tokens":         len(tokens),
	})
}

// apiChangePassword replaces the caller's password.
func (h *Handler) apiChangePassword(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}

	var body struct {
		Current string `json:"current_password"`
		Next    string `json:"new_password"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Current = r.PostFormValue("current_password")
		body.Next = r.PostFormValue("new_password")
	}

	if err = h.svc.ChangePassword(r.Context(), c.UserID, body.Current, body.Next, h.clientIP(r)); err != nil {
		sendErr(w, err)
		return
	}

	// A password change ends every session the account had, including
	// the one that made this request.
	h.clearSession(w, r)
	sendOK(w, map[string]any{"updated": true})
}

func (h *Handler) apiRequiredPassword(w http.ResponseWriter, r *http.Request) {
	if info, ok := middleware.AuthFromContext(r.Context()); ok && info.Kind == middleware.SubjectAdmin {
		adminID, err := strconv.ParseInt(info.Subject, 10, 64)
		if err != nil || adminID <= 0 || h.admin == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		var body struct {
			NewPassword string `json:"new_password"`
		}
		form, err := bind(r, &body)
		if err != nil {
			badRequest(w)
			return
		}
		if form {
			body.NewPassword = r.PostFormValue("new_password")
		}
		if _, err := h.admin.CompleteRequiredPasswordChange(r.Context(), adminID, body.NewPassword, false, h.clientIP(r), r.UserAgent()); err != nil {
			sendErr(w, err)
			return
		}
		sendOK(w, map[string]any{"changed": true})
		return
	}
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	var body struct {
		NewPassword string `json:"new_password"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.NewPassword = r.PostFormValue("new_password")
	}
	token, err := h.svc.CompleteRequiredPasswordChange(r.Context(), c.UserID, body.NewPassword, !c.Token, h.clientIP(r), r.UserAgent())
	if err != nil {
		sendErr(w, err)
		return
	}
	if !c.Token {
		h.setSession(w, r, token)
	}
	sendOK(w, map[string]any{"changed": true})
}

// apiStartEmailVerification issues a verification token for an address.
func (h *Handler) apiStartEmailVerification(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}

	var body struct {
		Email string `json:"email"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Email = formValue(r, "email")
	}

	if _, err = h.svc.StartEmailVerification(r.Context(), c.UserID, body.Email); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"sent": true})
}

type userSessionView struct {
	SessionID  string    `json:"session_id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
	Source     string    `json:"source"`
	Current    bool      `json:"current"`
}

// apiSessions lists the caller's active sessions.
func (h *Handler) apiSessions(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	sessions, total, err := h.svc.ListSessionsPage(r.Context(), c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}

	out := make([]userSessionView, 0, len(sessions))
	for _, sess := range sessions {
		sessionID := sess.ID
		out = append(out, userSessionView{
			SessionID: sessionID,
			CreatedAt: sess.CreatedAt.UTC(), LastSeenAt: sess.LastActive.UTC(),
			IP: sess.IP, UserAgent: sess.UserAgent, Source: sess.Source,
			Current: sessionID == c.SessionID,
		})
	}
	_ = apierror.SendOKWithPagination(w, out, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

// apiRevokeSession ends one of the caller's sessions.
func (h *Handler) apiRevokeSession(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	id := r.PathValue("session_id")
	if id == "" {
		notFound(w)
		return
	}
	if err := h.svc.RevokeSession(r.Context(), c.UserID, id); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"revoked": true})
}

// apiTwoFactorStart begins enrollment and returns the provisioning data.
func (h *Handler) apiTwoFactorStart(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Password = r.PostFormValue("password")
	}
	if strings.TrimSpace(body.Password) == "" {
		badRequest(w)
		return
	}
	enrollment, err := h.svc.StartTwoFactor(r.Context(), c.UserID, body.Password)
	if err != nil {
		sendErr(w, err)
		return
	}

	// The seed is shown once; recovery keys are issued only after the
	// authenticator proves possession on the confirmation call.
	sendOK(w, map[string]any{
		"secret": enrollment.Secret,
		"uri":    enrollment.URI,
	})
}

// apiTwoFactorConfirm proves an enrollment with a code.
func (h *Handler) apiTwoFactorConfirm(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}

	var body struct {
		Code string `json:"code"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Code = formValue(r, "code")
	}

	confirmation, err := h.svc.ConfirmTwoFactor(r.Context(), c.UserID, body.Code)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{
		"two_factor_enabled": false,
		"pending":            true,
		"recovery_keys":      confirmation.RecoveryKeys,
		"acknowledgement_id": confirmation.AcknowledgementID,
	})
}

// apiTwoFactorAcknowledge activates pending 2FA only after recovery keys have
// been displayed and the caller explicitly acknowledges saving them.
func (h *Handler) apiTwoFactorAcknowledge(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	var body struct {
		AcknowledgementID string `json:"acknowledgement_id"`
		Acknowledged      bool   `json:"acknowledged"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.AcknowledgementID = r.PostFormValue("acknowledgement_id")
		body.Acknowledged = formBool(r, "acknowledged")
	}
	if strings.TrimSpace(body.AcknowledgementID) == "" || !body.Acknowledged {
		badRequest(w)
		return
	}
	if err := h.svc.AcknowledgeTwoFactorFromIP(r.Context(), c.UserID, body.AcknowledgementID, h.clientIP(r)); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"two_factor_enabled": true})
}

// apiTwoFactorDisable removes an enrollment.
func (h *Handler) apiTwoFactorDisable(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}

	var body struct {
		Password string `json:"password"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Password = r.PostFormValue("password")
	}

	if err = h.svc.DisableTwoFactorFromIP(r.Context(), c.UserID, body.Password, h.clientIP(r)); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"two_factor_enabled": false})
}

// apiRegenerateRecoveryKeys replaces a user's recovery keys after checking
// both the account password and active TOTP factor.
func (h *Handler) apiRegenerateRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		TOTPCode        string `json:"totp_code"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.CurrentPassword = r.PostFormValue("current_password")
		body.TOTPCode = r.PostFormValue("totp_code")
	}
	if strings.TrimSpace(body.CurrentPassword) == "" || strings.TrimSpace(body.TOTPCode) == "" {
		badRequest(w)
		return
	}
	codes, err := h.svc.RegenerateRecoveryKeys(r.Context(), c.UserID, body.CurrentPassword, body.TOTPCode)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{"recovery_keys": codes})
}

// apiListTokens lists the caller's API tokens.
func (h *Handler) apiListTokens(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	tokens, total, err := h.svc.ListTokensPage(r.Context(), c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, tokenViews(tokens), listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiGetToken(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		notFound(w)
		return
	}
	token, err := h.svc.Token(r.Context(), c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newTokenView(token))
}

func (h *Handler) apiRotateToken(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		notFound(w)
		return
	}
	issued, err := h.svc.RotateToken(r.Context(), c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{"token": newTokenView(issued.Token), "secret": issued.Secret})
}

// apiIssueToken creates an API token.
func (h *Handler) apiIssueToken(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}

	var body struct {
		Name       string `json:"name"`
		Org        string `json:"org"`
		ZoneID     int64  `json:"zone_id"`
		Capability string `json:"capability"`
		Role       string `json:"role"`
		Scope      string `json:"scope"`
		ExpiresIn  int    `json:"expires_in_days"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Name = formValue(r, "name")
		body.Org = formValue(r, "org")
		body.ZoneID, _ = strconv.ParseInt(formValue(r, "zone_id"), 10, 64)
		body.Capability = formValue(r, "capability")
		body.Role = formValue(r, "role")
		body.Scope = formValue(r, "scope")
		body.ExpiresIn, _ = strconv.Atoi(formValue(r, "expires_in_days"))
	}

	// The organization is named by slug, matching how every other route
	// addresses one, and resolved through the caller's own membership so
	// an unknown slug and a slug they cannot reach answer alike.
	access, err := h.svc.AccessBySlug(r.Context(), body.Org, c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}

	issued, err := h.svc.IssueToken(r.Context(), c.UserID, service.IssueTokenInput{
		Name:       body.Name,
		OrgID:      access.Org.ID,
		ZoneID:     body.ZoneID,
		Capability: body.Capability,
		Role:       body.Role,
		Scope:      body.Scope,
		ExpiresIn:  time.Duration(body.ExpiresIn) * 24 * time.Hour,
	})
	if err != nil {
		sendErr(w, err)
		return
	}

	// The secret appears in this response and nowhere else, ever.
	sendOK(w, map[string]any{
		"token":  newTokenView(issued.Token),
		"secret": issued.Secret,
	})
}

// apiRevokeToken revokes one of the caller's tokens.
func (h *Handler) apiRevokeToken(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.RevokeToken(r.Context(), c.UserID, id); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"revoked": true})
}

// apiUserProfile serves a user's public vanity profile.
func (h *Handler) apiUserProfile(w http.ResponseWriter, r *http.Request) {
	profile, err := h.svc.UserProfile(r.Context(), r.PathValue("username"), viewerID(r))
	if err != nil {
		sendErr(w, err)
		return
	}
	if h.trackingOverlayRequest(r) {
		profile.Email = ""
		if strings.HasPrefix(profile.AvatarURL, "https://www.gravatar.com/") {
			profile.AvatarURL = "/static/icons/icon-128.png"
		}
	}
	sendOK(w, map[string]any{
		"username":     profile.Username,
		"display_name": profile.DisplayName,
		"bio":          profile.Bio,
		"location":     profile.Location,
		"website":      profile.Website,
		"avatar_url":   profile.AvatarURL,
		"email":        profile.Email,
		"orgs":         orgViews(profile.Orgs),
	})
}
