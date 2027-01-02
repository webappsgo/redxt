package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/graphql"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

// apiRoute binds one REST route to the operation that documents it.
//
// The mux and the OpenAPI and GraphQL documents are all generated from
// this one table, so a route cannot exist without documentation and the
// documentation cannot describe a route that is not served. PART 14
// requires the three surfaces to describe the same API; deriving them
// from a single declaration is what makes that true by construction
// rather than by review.
type apiRoute struct {
	// op is the transport-neutral declaration of the endpoint.
	op swagger.Operation
	// handler selects the method that serves it.
	handler func(*Handler) http.HandlerFunc
	// direct is an existing fixed server or admin handler dispatched by MCP.
	direct http.Handler
}

// RegisterAPIOperations declares every PART 34, 35 and 36 endpoint and
// every payload shape they exchange into a registry.
//
// The swagger package documents the fixed server endpoints itself and
// leaves the rest of the surface to the route package that owns it,
// which is this one.
func RegisterAPIOperations(r *swagger.Registry) error {
	for _, t := range apiTypes {
		if err := r.RegisterType(t); err != nil {
			return err
		}
	}
	for _, t := range userAgentTypes() {
		if err := r.RegisterType(t); err != nil {
			return err
		}
	}
	for _, rt := range apiRoutes() {
		if err := r.Register(rt.op); err != nil {
			return err
		}
	}
	return nil
}

// RegisterGraphQLResolvers registers the public API reads owned by this
// handler. Each resolver dispatches through the route's existing handler,
// so GraphQL returns the same data and errors as REST.
func (h *Handler) RegisterGraphQLResolvers(reg *swagger.Registry, resolvers *graphql.Resolvers) error {
	if reg == nil || resolvers == nil {
		return fmt.Errorf("handler: GraphQL registry and resolvers are required")
	}
	for _, route := range apiRoutes() {
		op := route.op
		if !op.IsGraphQLRead() || op.Scope != swagger.ScopeAPI {
			continue
		}
		name := reg.GraphQLName(op.ID)
		endpoint := route.handler(h)
		if err := resolvers.Register(name, func(ctx context.Context, args map[string]any) (any, error) {
			if info, ok := middleware.AuthFromContext(ctx); ok && info.IsToken() && !tokenScopeAllows(op, info) {
				return nil, apierror.Wrap(apierror.CodeForbidden, fmt.Errorf("insufficient token scope"))
			}
			path := op.FullPath(h.apiBase())
			query := url.Values{}
			for _, param := range op.Params {
				value, exists := args[param.Name]
				if !exists {
					continue
				}
				text := fmt.Sprint(value)
				switch param.In {
				case swagger.ParamPath:
					path = strings.ReplaceAll(path, "{"+param.Name+"}", url.PathEscape(text))
				case swagger.ParamQuery:
					query.Set(param.Name, text)
				}
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
			if encoded := query.Encode(); encoded != "" {
				req.URL.RawQuery = encoded
			}
			for _, param := range op.Params {
				if param.In == swagger.ParamPath {
					if value, exists := args[param.Name]; exists {
						req.SetPathValue(param.Name, fmt.Sprint(value))
					}
				}
			}
			rec := httptest.NewRecorder()
			endpoint.ServeHTTP(rec, req)
			var response apierror.Response
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				return nil, apierror.Wrap(apierror.CodeServerError, err)
			}
			if rec.Code < http.StatusOK || rec.Code >= http.StatusMultipleChoices || !response.OK {
				code := response.Error
				if code == "" {
					code = apierror.CodeServerError
				}
				apiErr := apierror.New(code)
				apiErr.HTTPStatusCode = rec.Code
				if response.Message != "" {
					apiErr.Message = response.Message
				}
				return nil, apiErr
			}
			return response.Data, nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// apiTypes are the payload shapes exchanged by the routes below. Every
// field mirrors a JSON tag on the corresponding view or request struct.
//
// Credential material is absent throughout. A password hash, a session
// hash, and a token hash have no field here because they have no field
// in the responses either.
var apiTypes = []swagger.ObjectType{
	{
		Name: "OIDCNativeLogin", Description: "Native-client OIDC login launch details.",
		Fields: []swagger.Field{{Name: "redirect_url", Kind: swagger.KindString, Required: true}, {Name: "request_id", Kind: swagger.KindString, Required: true}},
	},
	{
		Name: "OIDCNativeExchangeInput", Description: "Native-client OIDC transaction polling request.", Input: true,
		Fields: []swagger.Field{{Name: "request_id", Kind: swagger.KindString, Required: true}, {Name: "code", Kind: swagger.KindString}},
	},
	{
		Name: "OIDCNativeExchange", Description: "Pending status or the standard login response after browser authentication.",
		Fields: []swagger.Field{{Name: "status", Kind: swagger.KindString}, {Name: "token", Kind: swagger.KindString}, {Name: "partial_token", Kind: swagger.KindString}, {Name: "requires_2fa", Kind: swagger.KindBool}},
	},
	{
		Name: "LDAPLoginInput", Description: "LDAP credentials for direct user sign-in.", Input: true,
		Fields: []swagger.Field{{Name: "username", Kind: swagger.KindString, Required: true}, {Name: "password", Kind: swagger.KindString, Required: true}},
	},
	{
		Name: "SAMLLogout", Description: "Local sign-out result and optional IdP logout redirect.",
		Fields: []swagger.Field{{Name: "redirect_url", Kind: swagger.KindString}},
	},
	{
		Name: "ExternalAuthProviderSummary", Description: "Public identifier and display name for an enabled external authentication provider.",
		Fields: []swagger.Field{{Name: "id", Kind: swagger.KindString, Required: true}, {Name: "display_name", Kind: swagger.KindString, Required: true}},
	},
	{
		Name: "ExternalAuthProviders", Description: "Enabled external authentication provider summaries.",
		Fields: []swagger.Field{{Name: "providers", Kind: swagger.KindObject, Ref: "ExternalAuthProviderSummary", List: true, Required: true}},
	},
	{
		Name: "CVERecord", Description: "Public summary fields from one NVD CVE object.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindString, Required: true, Description: "Stable CVE identifier."},
			{Name: "sourceIdentifier", Kind: swagger.KindString, Description: "NVD source identifier."},
			{Name: "published", Kind: swagger.KindString, Description: "Publication timestamp from NVD."},
			{Name: "lastModified", Kind: swagger.KindString, Description: "Last modification timestamp from NVD."},
			{Name: "vulnStatus", Kind: swagger.KindString, Description: "NVD vulnerability status."},
			{Name: "descriptions", Kind: swagger.KindObject, Ref: "CVEDescription", List: true, Description: "Localized vulnerability descriptions."},
		},
	},
	{
		Name: "CVEDescription", Description: "One localized NVD CVE description.",
		Fields: []swagger.Field{
			{Name: "lang", Kind: swagger.KindString, Required: true, Description: "Description language."},
			{Name: "value", Kind: swagger.KindString, Required: true, Description: "Description text."},
		},
	},
	{
		Name: "DDNSHost", Description: "Organization-owned dynamic DNS hostname metadata; update credentials are never returned by read operations.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Host identifier."},
			{Name: "org_id", Kind: swagger.KindInt, Required: true, Description: "Owning organization."},
			{Name: "user_id", Kind: swagger.KindInt, Required: true, Description: "Owning user."},
			{Name: "zone_id", Kind: swagger.KindInt, Required: true, Description: "Authoritative zone containing the hostname."},
			{Name: "hostname", Kind: swagger.KindString, Required: true, Description: "Fully qualified dynamic hostname."},
			{Name: "last_ipv4", Kind: swagger.KindString, Description: "Most recently published IPv4 address."},
			{Name: "last_ipv6", Kind: swagger.KindString, Description: "Most recently published IPv6 address."},
			{Name: "last_txt", Kind: swagger.KindString, Description: "Most recently published TXT value."},
			{Name: "mx_exchange", Kind: swagger.KindString, Description: "Configured optional MX exchange; empty when the host has no MX record."},
			{Name: "mx_preference", Kind: swagger.KindInt, Description: "Configured MX preference from 0 through 65535."},
			{Name: "cname_alias", Kind: swagger.KindString, Description: "Optional separately named alias owner inside the host's parent zone; it points to hostname."},
			{Name: "ttl", Kind: swagger.KindInt, Required: true, Description: "Record TTL in seconds."},
			{Name: "parked", Kind: swagger.KindBool, Required: true, Description: "Whether the hostname currently serves its parking page."},
			{Name: "parking_page", Kind: swagger.KindString, Description: "Configured parking page content."},
			{Name: "suspended", Kind: swagger.KindBool, Required: true, Description: "Whether updates are administratively suspended."},
			{Name: "last_update_at", Kind: swagger.KindTime, Description: "Time of the most recent update."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "Scheduled stale-host expiration time."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Host creation time."},
		},
	},
	{
		Name: "DDNSUpdate", Description: "Privacy-preserving dynamic DNS update history entry.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Update event identifier."},
			{Name: "hostname_id", Kind: swagger.KindInt, Required: true, Description: "Updated hostname."},
			{Name: "protocol", Kind: swagger.KindString, Required: true, Description: "Update protocol."},
			{Name: "client_ip", Kind: swagger.KindString, Description: "Anonymized client address prefix."},
			{Name: "result", Kind: swagger.KindString, Required: true, Description: "Update result."},
			{Name: "detail", Kind: swagger.KindString, Description: "Safe result detail."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Event time."},
		},
	},
	{
		Name: "DDNSHostDetails", Description: "One host and up to 100 recent update history entries.",
		Fields: []swagger.Field{
			{Name: "host", Kind: swagger.KindObject, Ref: "DDNSHost", Required: true, Description: "Safe host metadata."},
			{Name: "updates", Kind: swagger.KindObject, Ref: "DDNSUpdate", List: true, Required: true, Description: "Recent update history."},
		},
	},
	{
		Name: "DDNSHostPatch", Description: "Update parking settings or the optional MX/CNAME records for a dynamic DNS host.", Input: true,
		Fields: []swagger.Field{
			{Name: "parked", Kind: swagger.KindBool, Description: "Whether the hostname serves its parking page."},
			{Name: "parking_page", Kind: swagger.KindString, Description: "Customized parking page content."},
			{Name: "mx_exchange", Kind: swagger.KindString, Description: "Optional MX exchange DNS name; set to an empty string to remove the MX record."},
			{Name: "mx_preference", Kind: swagger.KindInt, Description: "MX preference from 0 through 65535; requires an MX exchange when creating a host."},
			{Name: "cname_alias", Kind: swagger.KindString, Description: "Optional distinct FQDN alias owner inside the same DDNS parent zone; set empty to remove its CNAME."},
		},
	},
	{
		Name: "DDNSHostCreateInput", Description: "Register a hostname beneath an operator-designated DDNS parent zone.", Input: true,
		Fields: []swagger.Field{
			{Name: "hostname", Kind: swagger.KindString, Required: true, Description: "Fully qualified hostname below a configured parent zone."},
			{Name: "ttl", Kind: swagger.KindInt, Description: "DNS record TTL in seconds; defaults to 60."},
			{Name: "mx_exchange", Kind: swagger.KindString, Description: "Optional MX exchange DNS name."},
			{Name: "mx_preference", Kind: swagger.KindInt, Description: "MX preference from 0 through 65535; defaults to 0."},
			{Name: "cname_alias", Kind: swagger.KindString, Description: "Optional distinct FQDN alias owner inside the same DDNS parent zone; it points to hostname."},
		},
	},
	{
		Name: "DDNSHostCreated", Description: "Created host and its one-time update credential.",
		Fields: []swagger.Field{
			{Name: "host", Kind: swagger.KindObject, Ref: "DDNSHost", Required: true, Description: "Safe host metadata."},
			{Name: "credential", Kind: swagger.KindString, Required: true, Description: "Host-scoped bearer credential, shown only once."},
		},
	},
	{
		Name: "DDNSUpdateInput", Description: "Apply an address and optional ACME TXT update using a host-scoped bearer credential.", Input: true,
		Fields: []swagger.Field{
			{Name: "hostname", Kind: swagger.KindString, Required: true, Description: "The exact hostname assigned to this credential."},
			{Name: "ipv4", Kind: swagger.KindString, Description: "Optional IPv4 address; omitted address families retain their current values."},
			{Name: "ipv6", Kind: swagger.KindString, Description: "Optional IPv6 address; omitted address families retain their current values."},
			{Name: "txt", Kind: swagger.KindString, Description: "Optional TXT value for ACME DNS-01; an empty value clears TXT data."},
			{Name: "clear", Kind: swagger.KindBool, Description: "Clear IPv4, IPv6, and TXT values; cannot be combined with other fields."},
		},
	},
	{
		Name: "DDNSUpdateResult", Description: "Resulting dynamic DNS host values after an update.",
		Fields: []swagger.Field{
			{Name: "hostname", Kind: swagger.KindString, Required: true, Description: "Updated hostname."},
			{Name: "ipv4", Kind: swagger.KindString, Description: "Current IPv4 address."},
			{Name: "ipv6", Kind: swagger.KindString, Description: "Current IPv6 address."},
			{Name: "txt", Kind: swagger.KindString, Description: "Current TXT value."},
			{Name: "updated", Kind: swagger.KindBool, Required: true, Description: "Whether the update was accepted."},
		},
	},
	{
		Name: "UserNotificationPreferences", Description: "Per-event user notification choices; required security events are always enabled.",
		Fields: []swagger.Field{
			{Name: "webui", Kind: swagger.KindJSON, Required: true, Description: "Optional event-name to boolean map for in-app delivery."},
			{Name: "email", Kind: swagger.KindJSON, Required: true, Description: "Required security-event email choices, synthesized as true."},
		},
	},
	{
		Name: "UserNotificationPreferencesInput", Description: "Partial event and channel preference update. Only optional WebUI event values may be changed.", Input: true,
		Fields: []swagger.Field{
			{Name: "webui", Kind: swagger.KindJSON, Description: "Partial optional event-name to boolean map; unknown and required events are rejected."},
			{Name: "email", Kind: swagger.KindJSON, Description: "Email choices are immutable for this user's event schema."},
		},
	},
	{
		Name: "TokenCheck", Description: "Safe token identity metadata; never includes the bearer credential.",
		Fields: []swagger.Field{
			{Name: "kind", Kind: swagger.KindString, Required: true, Description: "Token owner kind: operator, owner, or user."},
			{Name: "scope", Kind: swagger.KindString, Description: "Present only for agent-scoped tokens."},
		},
	},
	{
		Name: "MCPHelp", Description: "MCP endpoint configuration, token guidance, live tools, and project-specific usage notes.",
		Fields: []swagger.Field{
			{Name: "enabled", Kind: swagger.KindBool, Required: true, Description: "Whether the MCP endpoint is enabled."},
			{Name: "url", Kind: swagger.KindString, Required: true, Description: "Versioned MCP endpoint URL resolved for this request."},
			{Name: "aliases", Kind: swagger.KindString, List: true, Required: true, Description: "Unversioned MCP endpoint aliases."},
			{Name: "auth", Kind: swagger.KindObject, Ref: "MCPAuth", Required: true, Description: "Authentication scheme used by MCP."},
			{Name: "tools", Kind: swagger.KindObject, Ref: "MCPHelpTool", List: true, Required: true, Description: "Live tools visible to a standard read-scope token."},
			{Name: "project", Kind: swagger.KindString, Required: true, Description: "Project-specific MCP guide in Markdown."},
		},
	},
	{
		Name: "MCPAuth", Description: "MCP authentication scheme.",
		Fields: []swagger.Field{{Name: "scheme", Kind: swagger.KindString, Required: true, Description: "HTTP Authorization scheme."}},
	},
	{
		Name: "MCPHelpTool", Description: "A live MCP tool exposed in the project API registry.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Tool operation identifier."},
			{Name: "description", Kind: swagger.KindString, Required: true, Description: "Tool description."},
		},
	},
	{
		Name: "GuestPreferenceSync", Description: "Stateless export of guest preferences.",
		Fields: []swagger.Field{
			{Name: "theme", Kind: swagger.KindString, Required: true, Description: "Effective guest theme."},
			{Name: "lang", Kind: swagger.KindString, Required: true, Description: "Effective guest language."},
			{Name: "prefs", Kind: swagger.KindJSON, Required: true, Description: "Application-specific guest preference values keyed by their bare names."},
			{Name: "url", Kind: swagger.KindString, Required: true, Description: "Shareable import URL."},
			{Name: "code", Kind: swagger.KindString, Required: true, Description: "Unpadded base64url encoding of the canonical preference query."},
		},
	},
	{
		Name: "GuestPreferences", Description: "Effective guest preferences read from the current browser's cookies.",
		Fields: []swagger.Field{
			{Name: "theme", Kind: swagger.KindString, Required: true, Description: "Effective guest theme."},
			{Name: "lang", Kind: swagger.KindString, Required: true, Description: "Effective guest language."},
			{Name: "prefs", Kind: swagger.KindJSON, Required: true, Description: "Application-specific guest preference values keyed by their bare names."},
		},
	},
	{
		Name: "GuestPreferenceSyncResult", Description: "Result of a guest preference save or import.",
		Fields: []swagger.Field{
			{Name: "theme", Kind: swagger.KindString, Required: true, Description: "Effective guest theme."},
			{Name: "lang", Kind: swagger.KindString, Required: true, Description: "Effective guest language."},
			{Name: "prefs", Kind: swagger.KindJSON, Required: true, Description: "Effective application-specific guest preferences."},
			{Name: "applied", Kind: swagger.KindString, List: true, Required: true, Description: "Submitted parameter names written as cookies."},
			{Name: "ignored", Kind: swagger.KindString, List: true, Required: true, Description: "Submitted parameter names rejected or blocked by consent."},
			{Name: "consent_required", Kind: swagger.KindBool, Description: "Present only when the Preferences consent gate blocked otherwise valid values."},
		},
	},
	{
		Name: "GuestPreferencesInput", Description: "Partial guest preference values; only theme, lang and redxt_pref_* names are accepted.",
		Fields: []swagger.Field{
			{Name: "theme", Kind: swagger.KindString, Description: "dark, light, or auto."},
			{Name: "lang", Kind: swagger.KindString, Description: "A supported language tag."},
		},
	},
	{
		Name:        "User",
		Description: "A Regular User account as seen by its owner.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Numeric account identifier."},
			{Name: "username", Kind: swagger.KindString, Required: true, Description: "Login name, also the vanity URL segment."},
			{Name: "email", Kind: swagger.KindString, Required: true, Description: "Primary email address."},
			{Name: "email_verified", Kind: swagger.KindBool, Required: true, Description: "Whether the address has completed verification."},
			{Name: "display_name", Kind: swagger.KindString, Required: true, Description: "Name shown in the interface."},
			{Name: "bio", Kind: swagger.KindString, Description: "Free-text profile biography."},
			{Name: "location", Kind: swagger.KindString, Description: "Self-declared location."},
			{Name: "website", Kind: swagger.KindString, Description: "Profile link."},
			{Name: "avatar_url", Kind: swagger.KindString, Description: "Profile image URL."},
			{Name: "timezone", Kind: swagger.KindString, Description: "IANA timezone used to render timestamps."},
			{Name: "language", Kind: swagger.KindString, Description: "Preferred interface language."},
			{Name: "visibility", Kind: swagger.KindString, Required: true, Description: "public or private profile visibility."},
			{Name: "org_visibility", Kind: swagger.KindBool, Required: true, Description: "Whether organization memberships appear on the public profile."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "Account status, for example active or suspended."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the account was created."},
		},
	},
	{
		Name:        "PublicProfile",
		Description: "The vanity profile of a user, filtered by that user's privacy settings.",
		Fields: []swagger.Field{
			{Name: "username", Kind: swagger.KindString, Required: true, Description: "Vanity URL segment."},
			{Name: "display_name", Kind: swagger.KindString, Required: true, Description: "Name shown in the interface."},
			{Name: "bio", Kind: swagger.KindString, Description: "Free-text profile biography."},
			{Name: "location", Kind: swagger.KindString, Description: "Self-declared location."},
			{Name: "website", Kind: swagger.KindString, Description: "Profile link."},
			{Name: "avatar_url", Kind: swagger.KindString, Description: "Profile image URL."},
			{Name: "email", Kind: swagger.KindString, Description: "Present only when the owner chose to show it."},
			{Name: "orgs", Kind: swagger.KindObject, Ref: "Org", List: true, Description: "Memberships, present only when the owner chose to show them."},
		},
	},
	{
		Name: "Notification", Description: "One notification visible only to its authenticated owner.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindString, Required: true, Description: "Opaque notification identifier."},
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "success, info, warning, error, or security."},
			{Name: "title", Kind: swagger.KindString, Required: true, Description: "Short notification title."},
			{Name: "message", Kind: swagger.KindString, Required: true, Description: "Notification description."},
			{Name: "link", Kind: swagger.KindString, Required: true, Description: "Related same-origin path, or empty."},
			{Name: "read", Kind: swagger.KindBool, Required: true, Description: "Whether this notification was acknowledged."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Notification creation time."},
		},
	},
	{
		Name: "OrgSession", Description: "An active session held by a member of the organization.",
		Fields: []swagger.Field{
			{Name: "session_id", Kind: swagger.KindString, Required: true, Description: "Short opaque identifier used to end this session."},
			{Name: "user_id", Kind: swagger.KindInt, Required: true, Description: "Account identifier of the session owner."},
			{Name: "username", Kind: swagger.KindString, Required: true, Description: "Username of the session owner."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Session creation time."},
			{Name: "last_seen_at", Kind: swagger.KindTime, Required: true, Description: "Last activity time."},
			{Name: "ip", Kind: swagger.KindString, Required: true, Description: "Address recorded for the session."},
			{Name: "user_agent", Kind: swagger.KindString, Required: true, Description: "User agent recorded for the session."},
		},
	},
	{
		Name: "OrgSessionDeleteResult", Description: "Result of ending an organization member session.",
		Fields: []swagger.Field{
			{Name: "deleted", Kind: swagger.KindBool, Required: true, Description: "Whether the session was ended."},
		},
	},
	{
		Name: "OrgDNSPolicy", Description: "DNS policy owned by one organization.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Policy identifier."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Policy name."},
			{Name: "description", Kind: swagger.KindString, Required: true, Description: "Policy description."},
			{Name: "rules", Kind: swagger.KindJSON, Required: true, Description: "Policy rule array."},
			{Name: "scope", Kind: swagger.KindJSON, Required: true, Description: "Policy scope object."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Creation time."},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true, Description: "Last update time."},
		},
	},
	{
		Name: "OrgDNSPolicyInput", Description: "Create an organization DNS policy.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Policy name."},
			{Name: "description", Kind: swagger.KindString, Description: "Policy description."},
			{Name: "rules", Kind: swagger.KindJSON, Description: "Policy rule array."},
			{Name: "scope", Kind: swagger.KindJSON, Description: "Policy scope object."},
		},
	},
	{
		Name: "OrgDNSPolicyPatch", Description: "Change selected organization DNS policy fields.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Description: "Policy name."},
			{Name: "description", Kind: swagger.KindString, Description: "Policy description."},
			{Name: "rules", Kind: swagger.KindJSON, Description: "Policy rule array."},
			{Name: "scope", Kind: swagger.KindJSON, Description: "Policy scope object."},
		},
	},
	{
		Name: "OrgDHCPScope", Description: "Organization-owned DHCPv4 or DHCPv6 network scope.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Scope identifier."},
			{Name: "family", Kind: swagger.KindString, Required: true, Description: "ipv4 or ipv6."},
			{Name: "subnet", Kind: swagger.KindString, Required: true, Description: "Canonical IPv4 or IPv6 prefix."},
			{Name: "pool_start", Kind: swagger.KindString, Required: true, Description: "First address in the assignment pool."},
			{Name: "pool_end", Kind: swagger.KindString, Required: true, Description: "Last address in the assignment pool."},
			{Name: "server_assignments", Kind: swagger.KindJSON, Required: true, Description: "Direct server node/site/interface/address bindings."},
			{Name: "relay", Kind: swagger.KindJSON, Required: true, Description: "Validated relay configuration."},
			{Name: "client_options", Kind: swagger.KindJSON, Required: true, Description: "Validated DHCP client options."},
			{Name: "dns_update_policy", Kind: swagger.KindJSON, Required: true, Description: "Lease-to-DNS update policy."},
			{Name: "boot_profile_id", Kind: swagger.KindInt, Description: "Optional organization boot profile."},
			{Name: "enabled", Kind: swagger.KindBool, Required: true, Description: "Whether this scope can issue leases."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Creation time."},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true, Description: "Last update time."},
		},
	},
	{
		Name: "OrgBootAsset", Description: "Safe metadata for an instance-published boot asset.",
		Fields: []swagger.Field{{Name: "id", Kind: swagger.KindInt, Required: true}, {Name: "name", Kind: swagger.KindString, Required: true}, {Name: "original_filename", Kind: swagger.KindString, Required: true}, {Name: "size_bytes", Kind: swagger.KindInt, Required: true}, {Name: "sha256", Kind: swagger.KindString, Required: true}, {Name: "source_kind", Kind: swagger.KindString, Required: true}, {Name: "source_host", Kind: swagger.KindString}, {Name: "state", Kind: swagger.KindString, Required: true}, {Name: "verification_status", Kind: swagger.KindString, Required: true}},
	},
	{
		Name: "OrgBootProfile", Description: "Organization-owned PXE profile and safe referenced asset metadata.",
		Fields: []swagger.Field{{Name: "id", Kind: swagger.KindInt, Required: true}, {Name: "org_id", Kind: swagger.KindInt, Required: true}, {Name: "name", Kind: swagger.KindString, Required: true}, {Name: "asset_id", Kind: swagger.KindInt, Required: true}, {Name: "architecture", Kind: swagger.KindString, Required: true}, {Name: "firmware", Kind: swagger.KindString, Required: true}, {Name: "boot_selection", Kind: swagger.KindJSON, Required: true, Description: "Selection object may include path and the optional windows_iso_asset_id published .iso asset reference."}, {Name: "access_policy", Kind: swagger.KindJSON, Required: true}, {Name: "enabled", Kind: swagger.KindBool, Required: true}, {Name: "created_at", Kind: swagger.KindTime, Required: true}, {Name: "updated_at", Kind: swagger.KindTime, Required: true}, {Name: "asset", Kind: swagger.KindObject, Ref: "OrgBootAsset", Required: true}, {Name: "windows_iso_asset", Kind: swagger.KindObject, Ref: "OrgBootAsset"}},
	},
	{
		Name: "OrgBootProfileInput", Description: "Create an organization PXE profile.", Input: true,
		Fields: []swagger.Field{{Name: "name", Kind: swagger.KindString, Required: true}, {Name: "asset_id", Kind: swagger.KindInt, Required: true}, {Name: "architecture", Kind: swagger.KindString, Required: true}, {Name: "firmware", Kind: swagger.KindString, Required: true}, {Name: "boot_selection", Kind: swagger.KindJSON, Description: "Object with a safe relative path and optional positive windows_iso_asset_id referring to a published .iso."}, {Name: "access_policy", Kind: swagger.KindJSON}},
	},
	{
		Name: "OrgBootProfilePatch", Description: "Update selected organization PXE profile fields.", Input: true,
		Fields: []swagger.Field{{Name: "name", Kind: swagger.KindString}, {Name: "asset_id", Kind: swagger.KindInt}, {Name: "architecture", Kind: swagger.KindString}, {Name: "firmware", Kind: swagger.KindString}, {Name: "boot_selection", Kind: swagger.KindJSON, Description: "Object with a safe relative path and optional positive windows_iso_asset_id referring to a published .iso."}, {Name: "access_policy", Kind: swagger.KindJSON}},
	},
	{
		Name: "OrgDHCPScopeInput", Description: "Create an organization DHCP network scope.", Input: true,
		Fields: []swagger.Field{
			{Name: "family", Kind: swagger.KindString, Required: true, Description: "ipv4 or ipv6."},
			{Name: "subnet", Kind: swagger.KindString, Required: true, Description: "IPv4 or IPv6 prefix."},
			{Name: "pool_start", Kind: swagger.KindString, Required: true, Description: "First address in the assignment pool."},
			{Name: "pool_end", Kind: swagger.KindString, Required: true, Description: "Last address in the assignment pool."},
			{Name: "server_assignments", Kind: swagger.KindJSON, Description: "Direct server bindings; entries contain node_id, site_id, interface_name, and server_address."},
			{Name: "relay", Kind: swagger.KindJSON, Description: "Relay configuration."},
			{Name: "client_options", Kind: swagger.KindJSON, Description: "DHCP client options."},
			{Name: "dns_update_policy", Kind: swagger.KindJSON, Description: "Lease-to-DNS update policy."},
			{Name: "boot_profile_id", Kind: swagger.KindInt, Description: "Optional organization boot profile."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether this scope can issue leases; defaults to true."},
		},
	},
	{
		Name: "OrgDHCPScopePatch", Description: "Fields of an organization DHCP scope to replace.", Input: true,
		Fields: []swagger.Field{
			{Name: "family", Kind: swagger.KindString, Description: "ipv4 or ipv6."},
			{Name: "subnet", Kind: swagger.KindString, Description: "IPv4 or IPv6 prefix."},
			{Name: "pool_start", Kind: swagger.KindString, Description: "First address in the assignment pool."},
			{Name: "pool_end", Kind: swagger.KindString, Description: "Last address in the assignment pool."},
			{Name: "server_assignments", Kind: swagger.KindJSON, Description: "Replace direct server node/site/interface/address bindings."},
			{Name: "relay", Kind: swagger.KindJSON, Description: "Relay configuration."},
			{Name: "client_options", Kind: swagger.KindJSON, Description: "DHCP client options."},
			{Name: "dns_update_policy", Kind: swagger.KindJSON, Description: "Lease-to-DNS update policy."},
			{Name: "boot_profile_id", Kind: swagger.KindInt, Description: "Optional organization boot profile."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether this scope can issue leases."},
		},
	},
	{
		Name: "OrgDHCPReservation", Description: "Organization-owned client address reservation.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Reservation identifier."},
			{Name: "scope_id", Kind: swagger.KindInt, Required: true, Description: "Owning DHCP scope."},
			{Name: "client_identifier", Kind: swagger.KindString, Required: true, Description: "DHCP reservation identifier: cid:<lowercase hex of RFC 2132 option 61>, or hw:<hardware type hex>:<client hardware address hex> when option 61 is absent."},
			{Name: "address", Kind: swagger.KindString, Required: true, Description: "Reserved address inside the scope."},
			{Name: "settings", Kind: swagger.KindJSON, Required: true, Description: "Validated per-reservation client settings."},
			{Name: "enabled", Kind: swagger.KindBool, Required: true, Description: "Whether the reservation is active."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Creation time."},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true, Description: "Last update time."},
		},
	},
	{
		Name: "OrgDHCPReservationInput", Description: "Create a DHCP reservation in an organization scope.", Input: true,
		Fields: []swagger.Field{
			{Name: "client_identifier", Kind: swagger.KindString, Required: true, Description: "DHCP reservation identifier: cid:<lowercase hex of RFC 2132 option 61>, or hw:<hardware type hex>:<client hardware address hex> when option 61 is absent."},
			{Name: "address", Kind: swagger.KindString, Required: true, Description: "Reserved address inside the scope."},
			{Name: "settings", Kind: swagger.KindJSON, Description: "Per-reservation client settings."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether the reservation is active."},
		},
	},
	{
		Name: "OrgDHCPReservationPatch", Description: "Fields of a DHCP reservation to replace.", Input: true,
		Fields: []swagger.Field{
			{Name: "client_identifier", Kind: swagger.KindString, Description: "DHCP reservation identifier: cid:<lowercase hex of RFC 2132 option 61>, or hw:<hardware type hex>:<client hardware address hex> when option 61 is absent."},
			{Name: "address", Kind: swagger.KindString, Description: "Reserved address inside the scope."},
			{Name: "settings", Kind: swagger.KindJSON, Description: "Per-reservation client settings."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether the reservation is active."},
		},
	},
	{
		Name: "OrgDHCPLease", Description: "Organization-scoped DHCP lease metadata.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Lease identifier."},
			{Name: "scope_id", Kind: swagger.KindInt, Required: true, Description: "Owning DHCP scope."},
			{Name: "reservation_id", Kind: swagger.KindInt, Description: "Matching reservation, if present."},
			{Name: "client_identifier", Kind: swagger.KindString, Required: true, Description: "Stable client identifier using option 61 when supplied, otherwise the BOOTP hardware type and address."},
			{Name: "address", Kind: swagger.KindString, Required: true, Description: "Assigned address."},
			{Name: "hostname", Kind: swagger.KindString, Required: true, Description: "Validated client hostname, if supplied."},
			{Name: "state", Kind: swagger.KindString, Required: true, Description: "Lease lifecycle state."},
			{Name: "starts_at", Kind: swagger.KindTime, Required: true, Description: "Lease start time."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "Lease expiry, if finite."},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true, Description: "Last lease update time."},
		},
	},
	{
		Name: "OrgBlocklist", Description: "Organization-owned blocklist feed metadata and last successful status.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Feed identifier."},
			{Name: "url", Kind: swagger.KindString, Required: true, Description: "HTTPS feed URL."},
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "ip or domain values."},
			{Name: "format", Kind: swagger.KindString, Required: true, Description: "auto, plain, cidr, or hosts line syntax."},
			{Name: "policy_scope", Kind: swagger.KindJSON, Required: true, Description: "JSON policy scope for the feed."},
			{Name: "enabled", Kind: swagger.KindBool, Required: true, Description: "Whether the feed is enabled."},
			{Name: "entry_count", Kind: swagger.KindInt, Required: true, Description: "Last accepted entry count."},
			{Name: "last_status", Kind: swagger.KindString, Required: true, Description: "Last safe refresh status."},
			{Name: "last_good_at", Kind: swagger.KindTime, Description: "Most recent successful refresh."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Subscription creation time."},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true, Description: "Last settings update time."},
		},
	},
	{
		Name: "OrgBlocklistInput", Description: "Subscribe or update an organization blocklist source.", Input: true,
		Fields: []swagger.Field{
			{Name: "url", Kind: swagger.KindString, Description: "HTTPS feed URL."},
			{Name: "type", Kind: swagger.KindString, Description: "ip or domain values."},
			{Name: "format", Kind: swagger.KindString, Description: "auto, plain, cidr, or hosts."},
			{Name: "policy_scope", Kind: swagger.KindJSON, Description: "JSON policy scope object."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether the feed is enabled."},
		},
	},
	{
		Name: "OrgBlocklistPatch", Description: "Change selected organization blocklist settings.", Input: true,
		Fields: []swagger.Field{
			{Name: "url", Kind: swagger.KindString, Description: "HTTPS feed URL."},
			{Name: "type", Kind: swagger.KindString, Description: "ip or domain values."},
			{Name: "format", Kind: swagger.KindString, Description: "auto, plain, cidr, or hosts."},
			{Name: "policy_scope", Kind: swagger.KindJSON, Description: "JSON policy scope object."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether the feed is enabled."},
		},
	},
	{
		Name: "OrgDataZone", Description: "Published dataset metadata owned by one organization.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Dataset identifier."},
			{Name: "dataset", Kind: swagger.KindString, Required: true, Description: "Public dataset slug."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Dataset display name."},
			{Name: "description", Kind: swagger.KindString, Required: true, Description: "Dataset description."},
			{Name: "zone", Kind: swagger.KindString, Required: true, Description: "DNS zone name for the dataset."},
			{Name: "source_url", Kind: swagger.KindString, Required: true, Description: "Configured source URL."},
			{Name: "source_settings", Kind: swagger.KindJSON, Required: true, Description: "Public source settings object."},
			{Name: "enabled", Kind: swagger.KindBool, Required: true, Description: "Whether publishing is enabled."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Creation time."},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true, Description: "Last update time."},
		},
	},
	{
		Name: "OrgDataZoneInput", Description: "Publish a dataset for an organization.", Input: true,
		Fields: []swagger.Field{
			{Name: "dataset", Kind: swagger.KindString, Required: true, Description: "Public dataset slug."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Dataset display name."},
			{Name: "description", Kind: swagger.KindString, Description: "Dataset description."},
			{Name: "zone", Kind: swagger.KindString, Required: true, Description: "DNS zone name."},
			{Name: "source_url", Kind: swagger.KindString, Description: "Optional feed URL."},
			{Name: "source_settings", Kind: swagger.KindJSON, Description: "Source settings object."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether publishing is enabled."},
		},
	},
	{
		Name: "OrgDataZonePatch", Description: "Change selected published dataset fields.", Input: true,
		Fields: []swagger.Field{
			{Name: "dataset", Kind: swagger.KindString, Description: "Public dataset slug."},
			{Name: "name", Kind: swagger.KindString, Description: "Dataset display name."},
			{Name: "description", Kind: swagger.KindString, Description: "Dataset description."},
			{Name: "zone", Kind: swagger.KindString, Description: "DNS zone name."},
			{Name: "source_url", Kind: swagger.KindString, Description: "Feed URL."},
			{Name: "source_settings", Kind: swagger.KindJSON, Description: "Source settings object."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether publishing is enabled."},
		},
	},
	{
		Name: "OrgDatasetRecord", Description: "One record in an organization-owned published dataset.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Record identifier."},
			{Name: "dataset_id", Kind: swagger.KindInt, Required: true, Description: "Owning dataset identifier."},
			{Name: "key", Kind: swagger.KindString, Required: true, Description: "Dataset record key."},
			{Name: "value", Kind: swagger.KindString, Required: true, Description: "Dataset record value."},
			{Name: "metadata", Kind: swagger.KindJSON, Required: true, Description: "Record metadata object."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Creation time."},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true, Description: "Last update time."},
		},
	},
	{
		Name: "OrgDatasetRecordInput", Description: "Create one dataset record.", Input: true,
		Fields: []swagger.Field{
			{Name: "key", Kind: swagger.KindString, Required: true, Description: "Dataset record key."},
			{Name: "value", Kind: swagger.KindString, Required: true, Description: "Dataset record value."},
			{Name: "metadata", Kind: swagger.KindJSON, Description: "Record metadata object."},
		},
	},
	{
		Name: "OrgDatasetRecordPatch", Description: "Change selected dataset record fields.", Input: true,
		Fields: []swagger.Field{
			{Name: "key", Kind: swagger.KindString, Description: "Dataset record key."},
			{Name: "value", Kind: swagger.KindString, Description: "Dataset record value."},
			{Name: "metadata", Kind: swagger.KindJSON, Description: "Record metadata object."},
		},
	},
	{
		Name: "ZoneTransferEvent", Description: "Safe summary of one DNS NOTIFY attempt.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Description: "Audit event identifier."},
			{Name: "target", Kind: swagger.KindString, Required: true, Description: "Nameserver target."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "sent or failed."},
			{Name: "detail", Kind: swagger.KindString, Description: "Safe failure detail."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Attempt time."},
		},
	},
	{
		Name: "ZoneTransferStatus", Description: "Transfer capability and notification history for an organization zone.",
		Fields: []swagger.Field{
			{Name: "zone_id", Kind: swagger.KindInt, Required: true, Description: "Zone identifier."},
			{Name: "zone", Kind: swagger.KindString, Required: true, Description: "Zone name."},
			{Name: "kind", Kind: swagger.KindString, Required: true, Description: "Zone kind."},
			{Name: "serial", Kind: swagger.KindInt, Required: true, Description: "Current SOA serial."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "Most recent transfer notification status."},
			{Name: "axfr_ixfr", Kind: swagger.KindString, Required: true, Description: "Current AXFR/IXFR capability."},
			{Name: "history", Kind: swagger.KindObject, Ref: "ZoneTransferEvent", List: true, Required: true, Description: "Recent notification attempts."},
		},
	},
	{
		Name: "ZoneTransferNotifyResult", Description: "Result of sending TSIG-authorized DNS NOTIFY messages.",
		Fields: []swagger.Field{
			{Name: "zone_id", Kind: swagger.KindInt, Required: true, Description: "Zone identifier."},
			{Name: "serial", Kind: swagger.KindInt, Required: true, Description: "Current SOA serial."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "sent, failed, or partial_failure."},
			{Name: "targets", Kind: swagger.KindObject, Ref: "ZoneTransferEvent", List: true, Required: true, Description: "Per-nameserver notification results."},
		},
	},
	{
		Name: "OrgGitSync", Description: "Push-only Git escrow state; configured credentials are never returned.",
		Fields: []swagger.Field{
			{Name: "remote_url", Kind: swagger.KindString, Required: true, Description: "Configured public HTTPS or SSH remote."},
			{Name: "branch", Kind: swagger.KindString, Required: true, Description: "Remote branch."},
			{Name: "auth_type", Kind: swagger.KindString, Required: true, Description: "ssh or token."},
			{Name: "credential_configured", Kind: swagger.KindBool, Required: true, Description: "Whether an encrypted credential exists."},
			{Name: "push_on_change", Kind: swagger.KindBool, Required: true, Description: "Whether automatic pushes are enabled."},
			{Name: "enabled", Kind: swagger.KindBool, Required: true, Description: "Whether Git sync is enabled."},
			{Name: "last_push_at", Kind: swagger.KindTime, Description: "Most recent successful push."},
			{Name: "last_revision", Kind: swagger.KindString, Description: "Most recent pushed commit revision."},
			{Name: "last_error", Kind: swagger.KindString, Description: "Generic retryable failure status."},
			{Name: "updated_at", Kind: swagger.KindTime, Description: "Last settings update time."},
		},
	},
	{
		Name: "OrgGitSyncPatch", Description: "Change organization Git sync settings and write-only credentials.", Input: true,
		Fields: []swagger.Field{
			{Name: "remote_url", Kind: swagger.KindString, Description: "HTTPS or SSH Git remote."},
			{Name: "branch", Kind: swagger.KindString, Description: "Remote branch."},
			{Name: "auth_type", Kind: swagger.KindString, Description: "ssh or token."},
			{Name: "credential_username", Kind: swagger.KindString, Description: "Username for HTTPS token authentication."},
			{Name: "credential", Kind: swagger.KindString, Description: "Write-only secret, encrypted at rest."},
			{Name: "clear_credential", Kind: swagger.KindBool, Description: "Remove the configured credential."},
			{Name: "push_on_change", Kind: swagger.KindBool, Description: "Enable automatic pushes after changes."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Enable Git sync."},
		},
	},
	{
		Name: "OrgGitPushResult", Description: "Result of a push-only organization zone snapshot.",
		Fields: []swagger.Field{
			{Name: "revision", Kind: swagger.KindString, Required: true, Description: "Pushed commit or current remote revision."},
			{Name: "branch", Kind: swagger.KindString, Required: true, Description: "Remote branch."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "pushed or unchanged."},
			{Name: "zone_count", Kind: swagger.KindInt, Required: true, Description: "Number of active zone files."},
			{Name: "pushed_at", Kind: swagger.KindTime, Description: "Push completion time."},
		},
	},
	{
		Name: "OrgAgent", Description: "Organization-assigned data-plane agent metadata.",
		Fields: []swagger.Field{
			{Name: "agent_id", Kind: swagger.KindString, Required: true, Description: "Agent identifier."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Agent display name."},
			{Name: "hostname", Kind: swagger.KindString, Required: true, Description: "Reported host name."},
			{Name: "os", Kind: swagger.KindString, Required: true, Description: "Reported operating system."},
			{Name: "arch", Kind: swagger.KindString, Required: true, Description: "Reported architecture."},
			{Name: "version", Kind: swagger.KindString, Required: true, Description: "Reported agent version."},
			{Name: "tags", Kind: swagger.KindString, List: true, Required: true, Description: "Agent tags."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "Current agent status."},
			{Name: "health", Kind: swagger.KindString, Required: true, Description: "Derived health state."},
			{Name: "ip_address", Kind: swagger.KindString, Description: "Remote address of the latest authenticated connection."},
			{Name: "network_addresses", Kind: swagger.KindString, List: true, Required: true, Description: "Canonical unicast interface addresses reported by the agent."},
			{Name: "public_addresses", Kind: swagger.KindString, List: true, Required: true, Description: "Public addresses discovered by the agent using the configured lookup services."},
			{Name: "update_available", Kind: swagger.KindString, Required: true, Description: "Newer eligible release reported by the agent."},
			{Name: "update_required", Kind: swagger.KindString, Required: true, Description: "Minimum required agent version when this agent is below it."},
			{Name: "zone_scope", Kind: swagger.KindString, Required: true, Description: "all or selected."},
			{Name: "zone_ids", Kind: swagger.KindInt, List: true, Required: true, Description: "Assigned zone identifiers."},
			{Name: "policy_ids", Kind: swagger.KindInt, List: true, Required: true, Description: "Assigned policy identifiers."},
			{Name: "last_seen_at", Kind: swagger.KindTime, Required: true, Description: "Last agent heartbeat."},
		},
	},
	{
		Name: "AgentHeartbeatInput", Description: "Agent liveness and release status.", Input: true,
		Fields: []swagger.Field{
			{Name: "uptime_seconds", Kind: swagger.KindInt, Required: true, Description: "Agent process uptime."},
			{Name: "interval_seconds", Kind: swagger.KindInt, Required: true, Description: "Current collection interval."},
			{Name: "version", Kind: swagger.KindString, Required: true, Description: "Running agent version."},
			{Name: "update_available", Kind: swagger.KindString, Required: true, Description: "Newer eligible version, or empty."},
			{Name: "update_required", Kind: swagger.KindString, Required: true, Description: "Required minimum version, or empty."},
			{Name: "policy_state", Kind: swagger.KindString, Description: "ok or key_unknown; omission defaults to ok."},
			{Name: "network_addresses", Kind: swagger.KindString, List: true, Description: "Current unicast interface addresses; omission preserves the last report."},
			{Name: "public_addresses", Kind: swagger.KindString, List: true, Description: "Public IPv4/IPv6 addresses discovered by the agent; omission preserves the last report."},
			{Name: "instruction_public_key", Kind: swagger.KindString, Description: "Base64url X25519 public key; stored only on first report."},
		},
	},
	{
		Name: "AgentHeartbeatResponse", Description: "Organization agent liveness result.",
		Fields: []swagger.Field{
			{Name: "agent_id", Kind: swagger.KindString, Required: true, Description: "Authenticated agent identifier."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "Derived agent status."},
			{Name: "last_seen_at", Kind: swagger.KindTime, Required: true, Description: "Latest accepted report time."},
		},
	},
	{
		Name: "AgentReportResponse", Description: "Accepted organization agent report count.",
		Fields: []swagger.Field{{Name: "accepted", Kind: swagger.KindInt, Required: true, Description: "Number of stored samples."}},
	},
	{
		Name: "AgentMetricsResponse", Description: "Organization agent metric history.",
		Fields: []swagger.Field{{Name: "samples", Kind: swagger.KindJSON, List: true, Required: true, Description: "Newest-first agent samples."}},
	},
	{
		Name: "OrgAgentTokenResponse", Description: "Replacement organization agent credential, shown once.",
		Fields: []swagger.Field{{Name: "agent_id", Kind: swagger.KindString, Required: true, Description: "Agent identifier."}, {Name: "token", Kind: swagger.KindString, Required: true, Description: "Replacement credential."}},
	},
	{
		Name: "AgentInstruction", Description: "Signed agent instruction envelope.",
		Fields: []swagger.Field{{Name: "payload", Kind: swagger.KindJSON, Required: true, Description: "Signed instruction payload."}, {Name: "signature", Kind: swagger.KindString, Required: true, Description: "Ed25519 signature."}},
	},
	{
		Name: "OrgAgentInput", Description: "Enroll an organization-owned agent.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Description: "Optional agent name."},
			{Name: "tags", Kind: swagger.KindString, List: true, Description: "Agent tags."},
			{Name: "zone_scope", Kind: swagger.KindString, Description: "all or selected."},
			{Name: "zone_ids", Kind: swagger.KindInt, List: true, Description: "Selected zone identifiers."},
			{Name: "policy_ids", Kind: swagger.KindInt, List: true, Description: "Selected policy identifiers."},
			{Name: "registration_window", Kind: swagger.KindString, Description: "1h, 24h, 7d, or no_limit."},
		},
	},
	{
		Name: "OrgAgentPatch", Description: "Change organization agent assignments.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Description: "Agent name."},
			{Name: "tags", Kind: swagger.KindString, List: true, Description: "Agent tags."},
			{Name: "zone_scope", Kind: swagger.KindString, Description: "all or selected."},
			{Name: "zone_ids", Kind: swagger.KindInt, List: true, Description: "Selected zone identifiers."},
			{Name: "policy_ids", Kind: swagger.KindInt, List: true, Description: "Selected policy identifiers."},
		},
	},
	{
		Name: "OrgAgentCreated", Description: "New agent metadata and one-time registration credential.",
		Fields: []swagger.Field{
			{Name: "agent", Kind: swagger.KindObject, Ref: "OrgAgent", Required: true, Description: "Safe agent metadata."},
			{Name: "token", Kind: swagger.KindString, Required: true, Description: "Org-scoped agent credential, shown once."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "Registration credential expiry."},
			{Name: "command", Kind: swagger.KindString, Description: "POSIX enrollment command including the organization slug."},
			{Name: "powershell_command", Kind: swagger.KindString, Description: "PowerShell enrollment command including the organization slug."},
		},
	},
	{
		Name: "AgentRegistrationInput", Description: "Runtime information sent by a pending agent credential.", Input: true,
		Fields: []swagger.Field{
			{Name: "hostname", Kind: swagger.KindString, Required: true, Description: "Agent hostname."},
			{Name: "os", Kind: swagger.KindString, Required: true, Description: "Supported operating system."},
			{Name: "arch", Kind: swagger.KindString, Required: true, Description: "Supported architecture."},
			{Name: "version", Kind: swagger.KindString, Required: true, Description: "Agent version."},
			{Name: "tags", Kind: swagger.KindString, List: true, Description: "Agent tags."},
			{Name: "interval_seconds", Kind: swagger.KindInt, Required: true, Description: "Collection interval."},
			{Name: "display_name", Kind: swagger.KindString, Description: "Optional agent display name."},
			{Name: "instruction_public_key", Kind: swagger.KindString, Description: "Base64url X25519 public key for encrypting signed instruction secrets."},
		},
	},
	{
		Name: "AgentRegistrationResponse", Description: "Registration identity and server signing key for the agent.",
		Fields: []swagger.Field{
			{Name: "agent_id", Kind: swagger.KindString, Required: true, Description: "Registered agent identifier."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Registered agent name."},
			{Name: "scope", Kind: swagger.KindString, Required: true, Description: "Agent owner scope."},
			{Name: "server_time", Kind: swagger.KindString, Required: true, Description: "Current server time in RFC3339 format."},
			{Name: "signing_key", Kind: swagger.KindJSON, Required: true, Description: "Public signing key and key identifier."},
		},
	},
	{
		Name: "AvatarSettings", Description: "The selected avatar source and server generated avatar URLs.",
		Fields: []swagger.Field{
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "gravatar or upload."},
			{Name: "urls", Kind: swagger.KindObject, Ref: "AvatarURLs", Required: true, Description: "Generated original and raster variant URLs."},
		},
	},
	{
		Name: "AvatarURLs", Description: "Server generated avatar image paths.",
		Fields: []swagger.Field{
			{Name: "original", Kind: swagger.KindString, Required: true, Description: "Original normalized raster image."},
			{Name: "size256", Kind: swagger.KindString, Required: true, Description: "256 pixel variant."},
			{Name: "size128", Kind: swagger.KindString, Required: true, Description: "128 pixel variant."},
			{Name: "size64", Kind: swagger.KindString, Required: true, Description: "64 pixel variant."},
			{Name: "size32", Kind: swagger.KindString, Required: true, Description: "32 pixel variant."},
		},
	},
	{
		Name: "AvatarTypeInput", Description: "Select a stored upload or Gravatar.", Input: true,
		Fields: []swagger.Field{{Name: "type", Kind: swagger.KindString, Required: true, Description: "gravatar or upload."}},
	},
	{
		Name: "VerifyEmailInput", Description: "A one-time email-verification token. The raw token is never returned.", Input: true,
		Fields: []swagger.Field{{Name: "token", Kind: swagger.KindString, Required: true, Description: "Single-use token from the verification email."}},
	},
	{
		Name: "VerifyEmailFormDescriptor", Description: "A validated one-time email-verification form token.",
		Fields: []swagger.Field{{Name: "token", Kind: swagger.KindString, Required: true, Description: "Single-use token carried by the verification page path."}},
	},
	{
		Name: "VerifiedResult", Description: "Confirmation that the email address was verified.",
		Fields: []swagger.Field{{Name: "verified", Kind: swagger.KindBool, Required: true, Description: "True after the one-time token is consumed."}},
	},
	{
		Name: "TSIGGrant", Description: "Zone and operation permissions for one shared secret.",
		Fields: []swagger.Field{
			{Name: "zone", Kind: swagger.KindString, Required: true, Description: "Granted DNS zone."},
			{Name: "actions", Kind: swagger.KindString, List: true, Required: true, Description: "update, transfer, or notify."},
			{Name: "names", Kind: swagger.KindString, List: true, Description: "Optional permitted owner names; ACME-only keys must use _acme-challenge names."},
			{Name: "types", Kind: swagger.KindString, List: true, Description: "Optional permitted DNS record types."},
		},
	},
	{
		Name: "TSIGKey", Description: "Organization-owned TSIG key metadata; shared secret material is never returned by read operations.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Key identifier."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "TSIG key name."},
			{Name: "algorithm", Kind: swagger.KindString, Required: true, Description: "HMAC algorithm."},
			{Name: "grants", Kind: swagger.KindObject, Ref: "TSIGGrant", List: true, Required: true, Description: "Scoped key permissions."},
			{Name: "acme_only", Kind: swagger.KindBool, Required: true, Description: "Whether grants are restricted to ACME challenge owners."},
			{Name: "deprecated", Kind: swagger.KindBool, Required: true, Description: "Whether clients should stop using this key."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "Optional expiration time."},
			{Name: "last_used_at", Kind: swagger.KindTime, Description: "Most recent authenticated use."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Creation time."},
		},
	},
	{
		Name: "TSIGKeyInput", Description: "Create a scoped TSIG key.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Unique organization key name."},
			{Name: "algorithm", Kind: swagger.KindString, Description: "hmac-sha512 (default), hmac-sha384, hmac-sha256, hmac-sha224, or hmac-sha1. Legacy hmac-md5 keys can be imported but cannot be generated."},
			{Name: "grants", Kind: swagger.KindObject, Ref: "TSIGGrant", List: true, Required: true, Description: "Zone-scoped update, transfer, and notify permissions."},
			{Name: "acme_only", Kind: swagger.KindBool, Description: "Restrict grants to _acme-challenge owners."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "Optional expiration time."},
		},
	},
	{
		Name: "TSIGKeyCreated", Description: "New TSIG metadata and the generated shared secret, returned once.",
		Fields: []swagger.Field{
			{Name: "key", Kind: swagger.KindObject, Ref: "TSIGKey", Required: true, Description: "Safe key metadata."},
			{Name: "secret", Kind: swagger.KindString, Required: true, Description: "Base64 shared secret, shown only at creation."},
		},
	},
	{
		Name: "TSIGRevokedResult", Description: "Confirms a TSIG key was revoked.",
		Fields: []swagger.Field{{Name: "revoked", Kind: swagger.KindBool, Required: true, Description: "Always true after successful revocation."}},
	},
	{
		Name: "TSIGKeyPatchInput", Description: "Optional TSIG grants and lifecycle changes.", Input: true,
		Fields: []swagger.Field{
			{Name: "grants", Kind: swagger.KindObject, Ref: "TSIGGrant", List: true, Description: "Replacement scoped permissions."},
			{Name: "deprecated", Kind: swagger.KindBool, Description: "Whether clients should stop using this key."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "Optional expiration time."},
		},
	},
	{
		Name: "GSSTSIGIdentity", Description: "Organization-owned Kerberos principal metadata and update-only grants; Kerberos credentials remain in the external keytab.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Identity identifier."},
			{Name: "principal", Kind: swagger.KindString, Required: true, Description: "Kerberos principal authenticated by GSS-TSIG."},
			{Name: "realm", Kind: swagger.KindString, Description: "Kerberos realm, when separately configured."},
			{Name: "grants", Kind: swagger.KindObject, Ref: "TSIGGrant", List: true, Required: true, Description: "Zone-scoped update permissions."},
			{Name: "enabled", Kind: swagger.KindBool, Required: true, Description: "Whether this identity may authenticate updates."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Creation time."},
		},
	},
	{
		Name: "GSSTSIGIdentityInput", Description: "Maps a Kerberos principal to zone-scoped update grants.", Input: true,
		Fields: []swagger.Field{
			{Name: "principal", Kind: swagger.KindString, Required: true, Description: "Kerberos principal."},
			{Name: "realm", Kind: swagger.KindString, Description: "Kerberos realm."},
			{Name: "grants", Kind: swagger.KindObject, Ref: "TSIGGrant", List: true, Required: true, Description: "Zone-scoped update-only permissions."},
		},
	},
	{
		Name: "GSSTSIGIdentityPatchInput", Description: "Optional GSS-TSIG realm, grants, and lifecycle changes.", Input: true,
		Fields: []swagger.Field{
			{Name: "realm", Kind: swagger.KindString, Description: "Replacement Kerberos realm."},
			{Name: "grants", Kind: swagger.KindObject, Ref: "TSIGGrant", List: true, Description: "Replacement zone-scoped update-only permissions."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether this identity may authenticate updates."},
		},
	},
	{
		Name: "GSSTSIGRevokedResult", Description: "Confirms that a Kerberos identity was disabled.",
		Fields: []swagger.Field{{Name: "revoked", Kind: swagger.KindBool, Required: true, Description: "Always true after successful revocation."}},
	},
	{
		Name: "SIG0Identity", Description: "Organization-owned RFC 2931 public KEY identity and update-only grants.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Identity identifier."},
			{Name: "signer_name", Kind: swagger.KindString, Required: true, Description: "Canonical signer name from the SIG(0) transaction signature."},
			{Name: "key_rr", Kind: swagger.KindString, Required: true, Description: "Registered public DNS KEY resource record; no private key material."},
			{Name: "grants", Kind: swagger.KindObject, Ref: "TSIGGrant", List: true, Required: true, Description: "Zone-scoped update permissions."},
			{Name: "enabled", Kind: swagger.KindBool, Required: true, Description: "Whether this identity may authenticate updates."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "Optional identity expiration."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Creation time."},
		},
	},
	{
		Name: "SIG0IdentityInput", Description: "Registers a public KEY RR and zone-scoped update grants.", Input: true,
		Fields: []swagger.Field{
			{Name: "key_rr", Kind: swagger.KindString, Required: true, Description: "Public DNS KEY resource record whose owner is the signer name."},
			{Name: "grants", Kind: swagger.KindObject, Ref: "TSIGGrant", List: true, Required: true, Description: "Zone-scoped update-only permissions."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "Optional expiration time."},
		},
	},
	{
		Name: "SIG0IdentityPatchInput", Description: "Optional SIG(0) public key, grants, and lifecycle changes.", Input: true,
		Fields: []swagger.Field{
			{Name: "key_rr", Kind: swagger.KindString, Description: "Replacement public KEY RR with the same signer name."},
			{Name: "grants", Kind: swagger.KindObject, Ref: "TSIGGrant", List: true, Description: "Replacement zone-scoped update-only permissions."},
			{Name: "enabled", Kind: swagger.KindBool, Description: "Whether this identity may authenticate updates."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "Set an expiration or null to clear it."},
		},
	},
	{
		Name: "SIG0RevokedResult", Description: "Confirms that an RFC 2931 identity was disabled.",
		Fields: []swagger.Field{{Name: "revoked", Kind: swagger.KindBool, Required: true, Description: "Always true after successful revocation."}},
	},
	{
		Name: "DNSSECKey", Description: "Public metadata for a zone signing key; private key material is never returned.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Key identifier."},
			{Name: "zone_id", Kind: swagger.KindInt, Required: true, Description: "Zone identifier."},
			{Name: "role", Kind: swagger.KindString, Required: true, Description: "ksk, zsk, or csk."},
			{Name: "algorithm", Kind: swagger.KindInt, Required: true, Description: "DNSSEC algorithm number."},
			{Name: "key_tag", Kind: swagger.KindInt, Required: true, Description: "DNSKEY key tag."},
			{Name: "flags", Kind: swagger.KindInt, Required: true, Description: "DNSKEY flags."},
			{Name: "public_key", Kind: swagger.KindString, Required: true, Description: "Base64 DNSKEY public key material."},
			{Name: "key_version", Kind: swagger.KindInt, Required: true, Description: "Encryption key version used for the private material."},
			{Name: "state", Kind: swagger.KindString, Required: true, Description: "Key lifecycle state."},
		},
	},
	{
		Name: "DNSSECKeyInput", Description: "Parameters for generating a signing key.", Input: true,
		Fields: []swagger.Field{
			{Name: "role", Kind: swagger.KindString, Required: true, Description: "ksk, zsk, or csk."},
			{Name: "algorithm", Kind: swagger.KindInt, Description: "13 (ECDSA P-256), 14 (ECDSA P-384), or 15 (Ed25519); defaults to 15."},
		},
	},
	{
		Name: "DNSSECRolloverInput", Description: "Selects an active signing key for a rollover.", Input: true,
		Fields: []swagger.Field{
			{Name: "key_id", Kind: swagger.KindInt, Required: true, Description: "The active DNSSEC key to rotate."},
		},
	},
	{
		Name: "DNSSECKeyRotation", Description: "A prepublished replacement key and the current rollover status.",
		Fields: []swagger.Field{
			{Name: "previous_key_id", Kind: swagger.KindInt, Required: true, Description: "The active key selected for rotation."},
			{Name: "key", Kind: swagger.KindObject, Ref: "DNSSECKey", Required: true, Description: "The replacement public key metadata."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "pending until the rollover is completed."},
			{Name: "ds_record", Kind: swagger.KindString, Required: true, Description: "SHA-256 DS record for registrars when the replacement is a KSK or CSK."},
		},
	},
	{
		Name: "DNSSECStatus", Description: "Zone DNSSEC settings and public signing key metadata.",
		Fields: []swagger.Field{
			{Name: "zone", Kind: swagger.KindObject, Ref: "Zone", Required: true, Description: "Zone settings."},
			{Name: "keys", Kind: swagger.KindObject, Ref: "DNSSECKey", List: true, Required: true, Description: "Public signing keys."},
			{Name: "ds_records", Kind: swagger.KindString, List: true, Required: true, Description: "DS records using the SHA-256 digest type."},
		},
	},
	{
		Name: "QueryLog", Description: "A query event summary for one organization-owned zone; client IPs are prefix-anonymized before storage.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Query event identifier."},
			{Name: "zone_id", Kind: swagger.KindInt, Required: true, Description: "Owning zone identifier."},
			{Name: "client_ip", Kind: swagger.KindString, Required: true, Description: "Anonymized IPv4 /24 or IPv6 /56 client prefix."},
			{Name: "transport", Kind: swagger.KindString, Required: true, Description: "DNS transport used for the query."},
			{Name: "qname", Kind: swagger.KindString, Required: true, Description: "Canonical fully qualified query name."},
			{Name: "qtype", Kind: swagger.KindString, Required: true, Description: "DNS query type."},
			{Name: "rcode", Kind: swagger.KindString, Required: true, Description: "DNS response code."},
			{Name: "answer_count", Kind: swagger.KindInt, Required: true, Description: "Number of answer records."},
			{Name: "answer", Kind: swagger.KindString, List: true, Required: true, Description: "Resource-record presentation strings from the response answer section."},
			{Name: "policy_hit", Kind: swagger.KindString, Required: true, Description: "Policy action applied to the query, if any."},
			{Name: "dnssec_status", Kind: swagger.KindString, Required: true, Description: "DNSSEC validation outcome, if available."},
			{Name: "cache_hit", Kind: swagger.KindBool, Required: true, Description: "Whether the answer came from cache."},
			{Name: "latency_us", Kind: swagger.KindInt, Required: true, Description: "Query latency in microseconds."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Query event timestamp."},
		},
	},
	{
		Name: "OrgQueryAnalytics", Description: "Retained organization-scoped DNS query counts and average latency.",
		Fields: []swagger.Field{
			{Name: "query_count", Kind: swagger.KindInt, Required: true, Description: "Number of retained query events in the requested time range."},
			{Name: "average_latency_us", Kind: swagger.KindFloat, Required: true, Description: "Average query latency in microseconds, or zero when no events match."},
		},
	},
	{
		Name:        "Zone",
		Description: "An organization-owned DNS zone. Ownership verification material is never included.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Zone identifier."},
			{Name: "org_id", Kind: swagger.KindInt, Required: true, Description: "Owning organization identifier."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Fully qualified zone name."},
			{Name: "kind", Kind: swagger.KindString, Required: true, Description: "primary, secondary, forward, or stub."},
			{Name: "view", Kind: swagger.KindString, Required: true, Description: "DNS view used by this zone."},
			{Name: "serial", Kind: swagger.KindInt, Required: true, Description: "SOA serial number."},
			{Name: "serial_policy", Kind: swagger.KindString, Required: true, Description: "Serial generation policy."},
			{Name: "soa_mname", Kind: swagger.KindString, Required: true, Description: "SOA primary server name."},
			{Name: "soa_rname", Kind: swagger.KindString, Required: true, Description: "SOA responsible mailbox name."},
			{Name: "refresh", Kind: swagger.KindInt, Required: true, Description: "SOA refresh interval in seconds."},
			{Name: "retry", Kind: swagger.KindInt, Required: true, Description: "SOA retry interval in seconds."},
			{Name: "expire", Kind: swagger.KindInt, Required: true, Description: "SOA expiry interval in seconds."},
			{Name: "minimum_ttl", Kind: swagger.KindInt, Required: true, Description: "SOA negative-cache TTL."},
			{Name: "soa_ttl", Kind: swagger.KindInt, Required: true, Description: "TTL on the SOA resource record."},
			{Name: "soa_comment", Kind: swagger.KindString, Description: "Sanitized BIND comment attached to the SOA record, when imported."},
			{Name: "default_ttl", Kind: swagger.KindInt, Required: true, Description: "Default record TTL."},
			{Name: "primaries", Kind: swagger.KindString, List: true, Required: true, Description: "Canonical master endpoints for a secondary zone."},
			{Name: "also_notify", Kind: swagger.KindString, List: true, Required: true, Description: "Additional primary-zone NOTIFY endpoints."},
			{Name: "allow_transfer", Kind: swagger.KindString, List: true, Required: true, Description: "Explicit source IP addresses and CIDR prefixes authorized for unsigned AXFR/IXFR on primary zones; an empty list denies address-based transfers."},
			{Name: "dnssec_enabled", Kind: swagger.KindBool, Required: true, Description: "Whether DNSSEC signing is enabled."},
			{Name: "nsec3", Kind: swagger.KindBool, Required: true, Description: "Whether NSEC3 denial-of-existence is enabled."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "pending or active."},
			{Name: "verified_at", Kind: swagger.KindTime, Description: "When ownership was verified."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the zone was created."},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true, Description: "When the zone was last updated."},
		},
	},
	{
		Name:        "ZoneInput",
		Description: "Zone settings accepted on creation.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Zone name."},
			{Name: "template_id", Kind: swagger.KindInt, Description: "Optional organization-owned zone template to apply."},
			{Name: "variables", Kind: swagger.KindJSON, Description: "Template variable values keyed by declared variable name."},
			{Name: "kind", Kind: swagger.KindString, Description: "primary, secondary, forward, or stub."},
			{Name: "view", Kind: swagger.KindString, Description: "DNS view; defaults to default."},
			{Name: "serial_policy", Kind: swagger.KindString, Description: "date, unixtime, or increment."},
			{Name: "soa_mname", Kind: swagger.KindString, Description: "SOA primary server name."},
			{Name: "soa_rname", Kind: swagger.KindString, Description: "SOA responsible mailbox name."},
			{Name: "refresh", Kind: swagger.KindInt, Description: "SOA refresh interval in seconds."},
			{Name: "retry", Kind: swagger.KindInt, Description: "SOA retry interval in seconds."},
			{Name: "expire", Kind: swagger.KindInt, Description: "SOA expiry interval in seconds."},
			{Name: "minimum_ttl", Kind: swagger.KindInt, Description: "SOA negative-cache TTL."},
			{Name: "soa_ttl", Kind: swagger.KindInt, Description: "TTL on the SOA resource record."},
			{Name: "default_ttl", Kind: swagger.KindInt, Description: "Default record TTL."},
			{Name: "primaries", Kind: swagger.KindString, List: true, Description: "Master endpoints for secondary zones; each value is a host, IP, or host:port."},
			{Name: "also_notify", Kind: swagger.KindString, List: true, Description: "Additional NOTIFY endpoints for primary zones; private unicast targets must be explicitly configured."},
		},
	},
	{
		Name: "ZonePatchInput", Description: "Optional zone settings to change.", Input: true,
		Fields: []swagger.Field{
			{Name: "kind", Kind: swagger.KindString, Description: "primary, secondary, forward, or stub."},
			{Name: "view", Kind: swagger.KindString, Description: "DNS view."},
			{Name: "serial_policy", Kind: swagger.KindString, Description: "date, unixtime, or increment."},
			{Name: "soa_mname", Kind: swagger.KindString, Description: "SOA primary server."},
			{Name: "soa_rname", Kind: swagger.KindString, Description: "SOA responsible mailbox."},
			{Name: "refresh", Kind: swagger.KindInt, Description: "SOA refresh interval."},
			{Name: "retry", Kind: swagger.KindInt, Description: "SOA retry interval."},
			{Name: "expire", Kind: swagger.KindInt, Description: "SOA expiry interval."},
			{Name: "minimum_ttl", Kind: swagger.KindInt, Description: "SOA negative-cache TTL."},
			{Name: "soa_ttl", Kind: swagger.KindInt, Description: "TTL on the SOA resource record."},
			{Name: "default_ttl", Kind: swagger.KindInt, Description: "Default record TTL."},
			{Name: "primaries", Kind: swagger.KindString, List: true, Description: "Master endpoints for secondary zones; each value is a host, IP, or host:port."},
			{Name: "also_notify", Kind: swagger.KindString, List: true, Description: "Additional NOTIFY endpoints for primary zones; private unicast targets must be explicitly configured."},
		},
	},
	{
		Name: "ZoneTemplateVariable", Description: "One named value declared by an organization zone template.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Variable name."},
			{Name: "default", Kind: swagger.KindString, Description: "Default substitution value."},
			{Name: "description", Kind: swagger.KindString, Description: "Human-readable explanation."},
		},
	},
	{
		Name: "ZoneTemplateRecord", Description: "One owner, type, TTL, and data row in a zone blueprint.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Record owner relative to the created zone."},
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "DNS record type."},
			{Name: "ttl", Kind: swagger.KindInt, Required: true, Description: "TTL in seconds; zero uses the zone default."},
			{Name: "rdata", Kind: swagger.KindString, Required: true, Description: "Record data in DNS presentation format."},
		},
	},
	{
		Name: "ZoneTemplate", Description: "An organization-owned reusable DNS zone blueprint.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Template identifier."},
			{Name: "org_id", Kind: swagger.KindInt, Required: true, Description: "Owning organization identifier."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Template name."},
			{Name: "description", Kind: swagger.KindString, Required: true, Description: "Template description."},
			{Name: "variables", Kind: swagger.KindObject, Ref: "ZoneTemplateVariable", List: true, Required: true, Description: "Declared substitutions."},
			{Name: "records", Kind: swagger.KindObject, Ref: "ZoneTemplateRecord", List: true, Required: true, Description: "Blueprint records."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Template creation time."},
		},
	},
	{
		Name: "ZoneTemplateInput", Description: "Fields and blueprint records for an organization zone template.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Template name."},
			{Name: "description", Kind: swagger.KindString, Description: "Template description."},
			{Name: "variables", Kind: swagger.KindObject, Ref: "ZoneTemplateVariable", List: true, Description: "Declared substitutions."},
			{Name: "records", Kind: swagger.KindObject, Ref: "ZoneTemplateRecord", List: true, Description: "Blueprint records."},
		},
	},
	{
		Name: "ZoneTemplatePatchInput", Description: "Fields of an organization zone template to replace.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Description: "Replacement template name."},
			{Name: "description", Kind: swagger.KindString, Description: "Replacement template description."},
			{Name: "variables", Kind: swagger.KindObject, Ref: "ZoneTemplateVariable", List: true, Description: "Replacement declared substitutions."},
			{Name: "records", Kind: swagger.KindObject, Ref: "ZoneTemplateRecord", List: true, Description: "Replacement blueprint records."},
		},
	},
	{
		Name: "ZoneTemplateDeleteResult", Description: "Confirms a zone template was removed.",
		Fields: []swagger.Field{{Name: "deleted", Kind: swagger.KindBool, Required: true, Description: "True after the template is deleted."}},
	},
	{
		Name:        "Record",
		Description: "A DNS resource record in presentation format.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Record identifier."},
			{Name: "zone_id", Kind: swagger.KindInt, Required: true, Description: "Owning zone identifier."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Fully qualified owner name."},
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "DNS record type."},
			{Name: "class", Kind: swagger.KindString, Required: true, Description: "DNS class, currently IN."},
			{Name: "ttl", Kind: swagger.KindInt, Required: true, Description: "Record TTL in seconds."},
			{Name: "rdata", Kind: swagger.KindString, Required: true, Description: "Record data in DNS presentation format."},
			{Name: "priority", Kind: swagger.KindInt, Required: true, Description: "Priority for supported routing record types."},
			{Name: "weight", Kind: swagger.KindInt, Required: true, Description: "Weight for supported routing record types."},
			{Name: "geo_scope", Kind: swagger.KindString, Description: "Geographic answer scope."},
			{Name: "healthy", Kind: swagger.KindBool, Required: true, Description: "Whether health checks currently mark the record healthy."},
			{Name: "disabled", Kind: swagger.KindBool, Required: true, Description: "Whether the record is administratively disabled."},
			{Name: "comment", Kind: swagger.KindString, Description: "Administrative note."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the record was created."},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true, Description: "When the record was last updated."},
		},
	},
	{
		Name: "RecordInput", Description: "Record fields accepted on creation.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Owner name relative to or inside the zone; @ means the apex."},
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "DNS record type."},
			{Name: "class", Kind: swagger.KindString, Description: "DNS class; defaults to IN."},
			{Name: "ttl", Kind: swagger.KindInt, Description: "TTL in seconds; defaults to the zone default."},
			{Name: "rdata", Kind: swagger.KindString, Required: true, Description: "Record data in DNS presentation format."},
			{Name: "priority", Kind: swagger.KindInt, Description: "Priority for supported routing record types."},
			{Name: "weight", Kind: swagger.KindInt, Description: "Weight for supported routing record types."},
			{Name: "geo_scope", Kind: swagger.KindString, Description: "Geographic answer scope."},
			{Name: "healthy", Kind: swagger.KindBool, Description: "Initial or replacement health state; defaults to true."},
			{Name: "disabled", Kind: swagger.KindBool, Description: "Whether the record is administratively disabled."},
			{Name: "comment", Kind: swagger.KindString, Description: "Administrative note."},
		},
	},
	{
		Name: "RecordPatchInput", Description: "Optional record fields to change.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Description: "Relative or in-zone owner; @ means apex."},
			{Name: "type", Kind: swagger.KindString, Description: "DNS record type."},
			{Name: "class", Kind: swagger.KindString, Description: "DNS class."},
			{Name: "ttl", Kind: swagger.KindInt, Description: "TTL in seconds."},
			{Name: "rdata", Kind: swagger.KindString, Description: "Presentation-format record data."},
			{Name: "priority", Kind: swagger.KindInt, Description: "Routing priority."},
			{Name: "weight", Kind: swagger.KindInt, Description: "Routing weight."},
			{Name: "geo_scope", Kind: swagger.KindString, Description: "Geographic answer scope."},
			{Name: "healthy", Kind: swagger.KindBool, Description: "Current health state."},
			{Name: "disabled", Kind: swagger.KindBool, Description: "Administrative disabled state."},
			{Name: "comment", Kind: swagger.KindString, Description: "Administrative note."},
		},
	},
	{
		Name: "ZoneVerification", Description: "TXT ownership proof required to activate a zone.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "TXT record owner name."},
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "Always TXT."},
			{Name: "value", Kind: swagger.KindString, Required: true, Description: "One-time challenge value."},
		},
	},
	{
		Name: "ZoneExport", Description: "A zone and its resource records exported as JSON.",
		Fields: []swagger.Field{
			{Name: "zone", Kind: swagger.KindObject, Ref: "Zone", Required: true, Description: "Zone settings."},
			{Name: "records", Kind: swagger.KindObject, Ref: "Record", List: true, Required: true, Description: "Zone records."},
		},
	},
	{
		Name: "ZoneVersion", Description: "An immutable BIND master-file snapshot and its diff from the preceding version.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Numeric version identifier."},
			{Name: "zone_id", Kind: swagger.KindInt, Required: true, Description: "Owning zone identifier."},
			{Name: "serial", Kind: swagger.KindInt, Required: true, Description: "SOA serial represented by this snapshot."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "Snapshot creation time."},
			{Name: "summary", Kind: swagger.KindString, Required: true, Description: "Concise description of the content change."},
			{Name: "content", Kind: swagger.KindString, Description: "Canonical BIND master file; present on detail responses."},
			{Name: "diff", Kind: swagger.KindString, Description: "Unified line diff from the preceding snapshot."},
		},
	},
	{
		Name: "CreatedZone", Description: "New pending zone and its one-time ownership challenge.",
		Fields: []swagger.Field{
			{Name: "zone", Kind: swagger.KindObject, Ref: "Zone", Required: true, Description: "Created zone."},
			{Name: "verification", Kind: swagger.KindObject, Ref: "ZoneVerification", Required: true, Description: "TXT ownership challenge, returned once."},
		},
	},
	{
		Name: "ZoneImportInput", Description: "BIND master file or secondary-zone declaration.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Canonical zone name."},
			{Name: "kind", Kind: swagger.KindString, Description: "primary (default) imports the master file; secondary imports only its explicit master relationship."},
			{Name: "primaries", Kind: swagger.KindString, List: true, Description: "Required for a secondary; one or more configured master endpoints."},
			{Name: "also_notify", Kind: swagger.KindString, List: true, Description: "Optional primary-zone NOTIFY targets."},
			{Name: "master_file", Kind: swagger.KindString, Description: "BIND master-file content for a primary zone, limited to 10 MiB; forbidden for a secondary."},
			{Name: "include_files", Kind: swagger.KindObject, Ref: "BINDIncludeFileInput", List: true, Description: "Optional in-memory files for $INCLUDE, up to 128 entries; paths must be relative and the total content is limited to 10 MiB."},
		},
	},
	{
		Name: "BINDIncludeFileInput", Description: "One caller-supplied in-memory BIND include file.", Input: true,
		Fields: []swagger.Field{
			{Name: "path", Kind: swagger.KindString, Required: true, Description: "Relative, traversal-free include path."},
			{Name: "content", Kind: swagger.KindString, Required: true, Description: "Included zone-file content; never read from the server filesystem."},
		},
	},
	{
		Name: "BINDMigrationPreviewInput", Description: "A named.conf document to analyze before migration.", Input: true,
		Fields: []swagger.Field{
			{Name: "configuration", Kind: swagger.KindString, Required: true, Description: "BIND named.conf content, limited to 10 MiB. Include files are not read from the server filesystem."},
		},
	},
	{
		Name: "BINDAXFRMigrationInput", Description: "Request a live BIND AXFR preview for one zone.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Zone name to transfer."},
			{Name: "endpoint", Kind: swagger.KindString, Required: true, Description: "BIND master host:port; the destination is resolved and validated before connecting."},
			{Name: "tsig_key_name", Kind: swagger.KindString, Description: "Optional TSIG key name; requires tsig_algorithm and tsig_secret."},
			{Name: "tsig_algorithm", Kind: swagger.KindString, Description: "Supported TSIG algorithm when a key is used."},
			{Name: "tsig_secret", Kind: swagger.KindString, Description: "Request-only base64 TSIG secret; never stored or returned."},
		},
	},
	{
		Name: "BINDAXFRMigrationReport", Description: "Validated live-zone transfer preview and BIND master file.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "serial", Kind: swagger.KindInt, Required: true},
			{Name: "record_count", Kind: swagger.KindInt, Required: true},
			{Name: "records_by_type", Kind: swagger.KindJSON, Required: true},
			{Name: "master_file", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name: "BINDLiveMigrationInput", Description: "Analyze named.conf and preview bounded AXFR transfers for all declared zones.", Input: true,
		Fields: []swagger.Field{
			{Name: "configuration", Kind: swagger.KindString, Required: true, Description: "BIND named.conf content, limited to 10 MiB; includes are not read from the server filesystem."},
			{Name: "endpoint", Kind: swagger.KindString, Description: "BIND server endpoint for primary zones; secondary zones try each explicitly configured master in order until a transfer succeeds."},
			{Name: "tsig_key_name", Kind: swagger.KindString, Description: "Optional request-only TSIG key name shared by the requested transfers."},
			{Name: "tsig_algorithm", Kind: swagger.KindString, Description: "Supported TSIG algorithm when a key is used."},
			{Name: "tsig_secret", Kind: swagger.KindString, Description: "Request-only base64 TSIG secret; never stored or returned."},
		},
	},
	{
		Name: "BINDLiveMigrationZone", Description: "One configured zone and its safe live-transfer preview.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "kind", Kind: swagger.KindString},
			{Name: "primaries", Kind: swagger.KindString, List: true},
			{Name: "primary_key_names", Kind: swagger.KindString, List: true, Description: "Key names aligned by index with primaries; secret values are never returned."},
			{Name: "also_notify", Kind: swagger.KindString, List: true},
			{Name: "transfer", Kind: swagger.KindObject, Ref: "BINDAXFRMigrationReport"},
			{Name: "transfer_error", Kind: swagger.KindString},
		},
	},
	{
		Name: "BINDLiveMigrationReport", Description: "Named.conf analysis and one transfer result for every declared zone.",
		Fields: []swagger.Field{
			{Name: "configuration", Kind: swagger.KindObject, Ref: "BINDMigrationReport", Required: true},
			{Name: "zones", Kind: swagger.KindObject, Ref: "BINDLiveMigrationZone", List: true, Required: true},
		},
	},
	{
		Name: "BINDLiveMigrationApplyZoneResult", Description: "Safe per-zone result of an explicit live BIND migration apply request.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "kind", Kind: swagger.KindString, Required: true},
			{Name: "status", Kind: swagger.KindString, Required: true},
			{Name: "detail", Kind: swagger.KindString},
			{Name: "zone_id", Kind: swagger.KindInt},
			{Name: "record_count", Kind: swagger.KindInt},
			{Name: "verification_name", Kind: swagger.KindString, Description: "One-time TXT ownership challenge name, returned only for a successfully imported zone."},
			{Name: "verification_txt", Kind: swagger.KindString, Description: "One-time TXT ownership challenge value, returned only in this apply response."},
		},
	},
	{
		Name: "BINDLiveMigrationApplyKeyResult", Description: "Safe status for an imported TSIG key; key secret material is never returned.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "algorithm", Kind: swagger.KindString, Required: true},
			{Name: "status", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name: "BINDLiveMigrationApplyReport", Description: "Per-zone and per-key results from an explicit live BIND migration apply request.",
		Fields: []swagger.Field{
			{Name: "zones", Kind: swagger.KindObject, Ref: "BINDLiveMigrationApplyZoneResult", List: true, Required: true},
			{Name: "keys", Kind: swagger.KindObject, Ref: "BINDLiveMigrationApplyKeyResult", List: true, Required: true},
			{Name: "unmapped", Kind: swagger.KindObject, Ref: "BINDMigrationFinding", List: true, Required: true},
		},
	},
	{
		Name: "BINDMigrationReport", Description: "Parsed BIND declarations and directives that require manual mapping.",
		Fields: []swagger.Field{
			{Name: "zones", Kind: swagger.KindObject, Ref: "BINDMigrationZone", List: true, Required: true},
			{Name: "keys", Kind: swagger.KindObject, Ref: "BINDMigrationKey", List: true, Required: true},
			{Name: "acls", Kind: swagger.KindObject, Ref: "BINDMigrationACL", List: true, Required: true},
			{Name: "options", Kind: swagger.KindString, List: true, Required: true, Description: "Names of options blocks parsed from the file."},
			{Name: "permissive_settings", Kind: swagger.KindString, List: true, Required: true, Description: "Global recursion, cache, update-forwarding, or transfer settings that require explicit review and are never applied automatically."},
			{Name: "unmapped", Kind: swagger.KindObject, Ref: "BINDMigrationFinding", List: true, Required: true, Description: "Settings requiring an explicit redxt mapping or operator review."},
		},
	},
	{
		Name: "BINDMigrationZone", Description: "A primary or secondary zone declaration without copied zone contents.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "kind", Kind: swagger.KindString, Description: "primary or secondary; missing and unsupported roles remain empty and are reported."},
			{Name: "file", Kind: swagger.KindString},
			{Name: "primaries", Kind: swagger.KindString, List: true},
			{Name: "primary_key_names", Kind: swagger.KindString, List: true, Description: "Key names aligned by index with primaries; secret values are never returned."},
			{Name: "update_rules", Kind: swagger.KindString, List: true},
			{Name: "update_key_names", Kind: swagger.KindString, List: true, Description: "Direct TSIG key references in allow-update rules; preview identifies but does not apply grants."},
			{Name: "update_forwarding_rules", Kind: swagger.KindString, List: true},
			{Name: "update_forwarding_key_names", Kind: swagger.KindString, List: true, Description: "Direct TSIG key references in allow-update-forwarding rules; preview identifies but does not apply grants."},
			{Name: "transfer_rules", Kind: swagger.KindString, List: true},
			{Name: "transfer_key_names", Kind: swagger.KindString, List: true, Description: "Direct TSIG key references in allow-transfer rules; preview identifies but does not apply grants."},
			{Name: "transfer_networks", Kind: swagger.KindString, List: true, Description: "Canonical IP addresses and CIDR prefixes from supported address-based allow-transfer entries."},
			{Name: "permissive_transfer", Kind: swagger.KindBool, Required: true, Description: "True when allow-transfer grants any address or a default route; the zone is held for explicit review and never imported automatically."},
			{Name: "also_notify", Kind: swagger.KindString, List: true},
			{Name: "also_notify_key_names", Kind: swagger.KindString, List: true, Description: "Key names aligned by index with also_notify endpoints; secrets are never returned."},
			{Name: "notify", Kind: swagger.KindString},
			{Name: "has_update_policy", Kind: swagger.KindBool, Required: true},
			{Name: "has_unsupported_directive", Kind: swagger.KindBool, Required: true, Description: "True when a zone directive or role cannot be safely handled by migration."},
			{Name: "source_line", Kind: swagger.KindInt, Required: true},
		},
	},
	{
		Name: "BINDMigrationKey", Description: "TSIG key metadata; the secret is never returned.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "algorithm", Kind: swagger.KindString},
			{Name: "credential_present", Kind: swagger.KindBool, Required: true},
			{Name: "source_line", Kind: swagger.KindInt, Required: true},
		},
	},
	{
		Name: "BINDMigrationACL", Description: "An ACL name and its configured entries.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "entries", Kind: swagger.KindString, List: true, Required: true},
			{Name: "source_line", Kind: swagger.KindInt, Required: true},
		},
	},
	{
		Name: "BINDMigrationFinding", Description: "A named.conf directive that cannot be migrated automatically.",
		Fields: []swagger.Field{
			{Name: "directive", Kind: swagger.KindString, Required: true},
			{Name: "line", Kind: swagger.KindInt, Required: true},
			{Name: "reason", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name: "ImportedZone", Description: "Imported pending zone with its one-time ownership challenge and record count.",
		Fields: []swagger.Field{
			{Name: "zone", Kind: swagger.KindObject, Ref: "Zone", Required: true, Description: "Created zone; remains pending until ownership is verified."},
			{Name: "verification", Kind: swagger.KindObject, Ref: "ZoneVerification", Required: true, Description: "TXT challenge returned once."},
			{Name: "record_count", Kind: swagger.KindInt, Required: true, Description: "Number of imported resource records; the SOA is stored on the zone."},
		},
	},
	{
		Name:        "Preferences",
		Description: "A user's privacy, notification, and presentation settings.",
		Fields:      preferenceFields,
	},
	{
		Name:        "PreferencesInput",
		Description: "The complete preference set to store. Every field is written, so a partial body resets what it omits.",
		Input:       true,
		Fields:      preferenceFields,
	},
	{
		Name:        "SessionInfo",
		Description: "One live browser session belonging to the caller.",
		Fields: []swagger.Field{
			{Name: "session_id", Kind: swagger.KindString, Required: true, Description: "Opaque row identifier used to revoke this session."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the session was opened."},
			{Name: "last_seen_at", Kind: swagger.KindTime, Required: true, Description: "When the session was last used."},
			{Name: "ip", Kind: swagger.KindString, Required: true, Description: "Address the session was last seen from."},
			{Name: "user_agent", Kind: swagger.KindString, Description: "Client the session was opened with."},
			{Name: "source", Kind: swagger.KindString, Required: true, Description: "Authentication source that created the session."},
			{Name: "current", Kind: swagger.KindBool, Required: true, Description: "Whether this is the session making the request."},
		},
	},
	{
		Name:        "SecurityOverview",
		Description: "A summary of the caller's authentication state.",
		Fields: []swagger.Field{
			{Name: "email", Kind: swagger.KindString, Required: true, Description: "Primary email address."},
			{Name: "email_verified", Kind: swagger.KindBool, Required: true, Description: "Whether the address has completed verification."},
			{Name: "two_factor_enabled", Kind: swagger.KindBool, Required: true, Description: "Whether a confirmed second factor is in force."},
			{Name: "last_login_at", Kind: swagger.KindTime, Required: true, Description: "When the account last signed in."},
			{Name: "active_sessions", Kind: swagger.KindInt, Required: true, Description: "Number of live sessions."},
			{Name: "api_tokens", Kind: swagger.KindInt, Required: true, Description: "Number of usable API tokens."},
		},
	},
	{
		Name:        "TwoFactorEnrollment",
		Description: "The one-time TOTP seed and provisioning URI. Recovery keys are returned after code verification.",
		Fields: []swagger.Field{
			{Name: "secret", Kind: swagger.KindString, Required: true, Description: "Base32 TOTP seed. Only its encrypted form is stored."},
			{Name: "uri", Kind: swagger.KindString, Required: true, Description: "otpauth URI for an authenticator application."},
		},
	},
	{
		Name:        "RecoveryKeyEnrollment",
		Description: "One-time recovery keys from a verified but pending MFA enrollment. The keys are shown once; only their SHA-256 hashes are stored.",
		Fields: []swagger.Field{
			{Name: "two_factor_enabled", Kind: swagger.KindBool, Required: true, Description: "False until recovery-key acknowledgment."},
			{Name: "pending", Kind: swagger.KindBool, Required: true, Description: "The factor is waiting for recovery-key acknowledgment."},
			{Name: "recovery_keys", Kind: swagger.KindString, List: true, Required: true, Description: "Ten single-use keys in the documented 8-hex-4-hex format."},
			{Name: "acknowledgement_id", Kind: swagger.KindString, Required: true, Description: "One-use opaque ID bound to this pending enrollment."},
		},
	},
	{
		Name: "PasskeyInfo", Description: "A safe management view of one active passkey.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Credential row identifier used only to manage this credential."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "User-provided device label."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the credential was registered."},
			{Name: "last_used_at", Kind: swagger.KindTime, Description: "When the credential last authenticated."},
		},
	},
	{
		Name: "PasskeyRegistrationStart", Description: "WebAuthn creation options and an opaque ID for the server-side one-use challenge.",
		Fields: []swagger.Field{
			{Name: "options", Kind: swagger.KindJSON, Required: true, Description: "WebAuthn credential creation options generated by the server."},
			{Name: "challenge_id", Kind: swagger.KindString, Required: true, Description: "Opaque identifier for the server-side registration challenge."},
		},
	},
	{
		Name: "ReauthPasskeyChallenge", Description: "WebAuthn assertion options and a five-minute, account- and credential-bound challenge ID.",
		Fields: []swagger.Field{
			{Name: "public_key", Kind: swagger.KindJSON, Required: true, Description: "WebAuthn credential assertion options."},
			{Name: "challenge_id", Kind: swagger.KindString, Required: true, Description: "Opaque challenge handle required with the assertion."},
		},
	},
	{
		Name: "ReauthenticationResult", Description: "A fresh identity proof bound to the exact authenticated credential.",
		Fields: []swagger.Field{
			{Name: "verified", Kind: swagger.KindBool, Required: true, Description: "Always true for a successful response."},
			{Name: "expires_at", Kind: swagger.KindTime, Required: true, Description: "UTC expiry, 15 minutes after verification."},
		},
	},
	{
		Name: "PrivacyRequestAccepted", Description: "A queued self-service data request and its status URL. A deletion status capability is returned once, only when the deletion request is first created.",
		Fields: []swagger.Field{
			{Name: "request_id", Kind: swagger.KindString, Required: true},
			{Name: "status_url", Kind: swagger.KindString, Required: true},
			{Name: "status", Kind: swagger.KindString, Required: true},
			{Name: "status_capability", Kind: swagger.KindString, Description: "One-time deletion status token; returned only on first creation."},
		},
	},
	{
		Name: "PrivacyRequestStatus", Description: "The authenticated caller's data-request state without internal subject identifiers or export contents.",
		Fields: []swagger.Field{
			{Name: "request_id", Kind: swagger.KindString, Required: true},
			{Name: "kind", Kind: swagger.KindString, Required: true},
			{Name: "status", Kind: swagger.KindString, Required: true},
			{Name: "created_at", Kind: swagger.KindTime, Required: true},
			{Name: "updated_at", Kind: swagger.KindTime, Required: true},
			{Name: "error_code", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name: "PrivacyDeletionInput", Description: "Explicit confirmation for a self-service account deletion request.", Input: true,
		Fields: []swagger.Field{{Name: "confirm", Kind: swagger.KindBool, Required: true, Description: "Must be true."}},
	},
	{
		Name: "UserConsentsInput", Description: "Partial account consent update containing preferences, analytics, or both.", Input: true,
		Fields: []swagger.Field{{Name: "consents", Kind: swagger.KindJSON, Required: true, Description: "Object whose optional preferences and analytics values are JSON booleans."}},
	},
	{
		Name: "UserConsentImportInput", Description: "The percent-encoded compact cookie_consent JSON snapshot to bind to the authenticated account.", Input: true,
		Fields: []swagger.Field{{Name: "cookie_consent", Kind: swagger.KindString, Required: true}},
	},
	{
		Name: "PasskeyRevokeInput", Description: "Password confirmation required to remove a passkey.", Input: true,
		Fields: []swagger.Field{{Name: "current_password", Kind: swagger.KindString, Required: true, Description: "The caller's current password."}},
	},
	{
		Name: "PasskeyRegistrationCompleteInput", Description: "The one-use challenge ID, browser WebAuthn attestation, and user-selected device label.", Input: true,
		Fields: []swagger.Field{
			{Name: "challenge_id", Kind: swagger.KindString, Required: true, Description: "Opaque ID returned by the registration start operation."},
			{Name: "credential", Kind: swagger.KindJSON, Required: true, Description: "Credential creation response returned by the browser authenticator."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Device label, one to 64 characters."},
		},
	},
	{
		Name:        "TwoFactorState",
		Description: "Whether a second factor is in force after the call.",
		Fields: []swagger.Field{
			{Name: "two_factor_enabled", Kind: swagger.KindBool, Required: true, Description: "Resulting second-factor state."},
		},
	},
	{
		Name: "RecoveryKeysResult", Description: "New one-time recovery keys. The previous set is invalidated and the new values are returned once.",
		Fields: []swagger.Field{{Name: "recovery_keys", Kind: swagger.KindString, List: true, Required: true, Description: "Ten single-use recovery keys in the documented format."}},
	},
	{
		Name:        "SignInResult",
		Description: "The outcome of API login. Successful full authentication returns a Bearer token; incomplete second-factor authentication returns a partial token.",
		Fields: []swagger.Field{
			{Name: "token", Kind: swagger.KindString, Description: "24-hour Bearer token, present after full authentication."},
			{Name: "partial_token", Kind: swagger.KindString, Description: "Single-use short-lived credential, present while a second factor is required."},
			{Name: "requires_2fa", Kind: swagger.KindBool, Required: true, Description: "True when a second factor is still required."},
			{Name: "user", Kind: swagger.KindObject, Ref: "User", Description: "The Regular User, when the login belongs to one."},
			{Name: "admin", Kind: swagger.KindObject, Ref: "AdminIdentity", Description: "Safe admin identifier fields, when the login belongs to a Server Admin."},
			{Name: "remaining_keys", Kind: swagger.KindInt, Description: "Remaining one-time recovery keys after recovery login."},
			{Name: "security_url", Kind: swagger.KindString, Description: "Account security page to use for recovery-key replacement or second-factor re-enrollment."},
		},
	},
	{
		Name: "AdminIdentity", Description: "Safe identity fields for an authenticated Server Admin.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Server Admin identifier."},
			{Name: "username", Kind: swagger.KindString, Required: true, Description: "Server Admin username."},
		},
	},
	{
		Name:        "Org",
		Description: "An organization. Every zone, policy, key, and dynamic host belongs to one.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Numeric organization identifier."},
			{Name: "slug", Kind: swagger.KindString, Required: true, Description: "URL segment that addresses the organization."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Display name."},
			{Name: "description", Kind: swagger.KindString, Description: "Free-text description."},
			{Name: "website", Kind: swagger.KindString, Description: "Profile link."},
			{Name: "location", Kind: swagger.KindString, Description: "Self-declared location."},
			{Name: "avatar_url", Kind: swagger.KindString, Description: "Profile image URL."},
			{Name: "avatar_type", Kind: swagger.KindString, Required: true, Description: "Selected avatar source: gravatar or upload."},
			{Name: "visibility", Kind: swagger.KindString, Required: true, Description: "public or private profile visibility."},
			{Name: "personal", Kind: swagger.KindBool, Required: true, Description: "True for the organization created with the account, which cannot be shared or deleted."},
			{Name: "owner_id", Kind: swagger.KindInt, Required: true, Description: "Account that holds the owner role."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "Organization status, for example active or suspended."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the organization was created."},
		},
	},
	{
		Name:        "OrgAccess",
		Description: "An organization together with the caller's standing inside it.",
		Fields: []swagger.Field{
			{Name: "org", Kind: swagger.KindObject, Ref: "Org", Required: true, Description: "The organization."},
			{Name: "role", Kind: swagger.KindString, Required: true, Description: "owner, admin, editor, or viewer."},
			{Name: "permissions", Kind: swagger.KindString, List: true, Required: true, Description: "Permissions the role carries, so a client need not restate the role table."},
		},
	},
	{
		Name:        "OrgSettings",
		Description: "The editable profile of an organization plus whether the caller may change it.",
		Fields: []swagger.Field{
			{Name: "slug", Kind: swagger.KindString, Required: true, Description: "URL segment that addresses the organization."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Display name."},
			{Name: "description", Kind: swagger.KindString, Description: "Free-text description."},
			{Name: "website", Kind: swagger.KindString, Description: "Profile link."},
			{Name: "location", Kind: swagger.KindString, Description: "Self-declared location."},
			{Name: "visibility", Kind: swagger.KindString, Required: true, Description: "public or private profile visibility."},
			{Name: "personal", Kind: swagger.KindBool, Required: true, Description: "True for the organization created with the account."},
			{Name: "can_edit", Kind: swagger.KindBool, Required: true, Description: "Whether the caller's role carries the settings permission."},
		},
	},
	{
		Name:        "Member",
		Description: "One account's membership of an organization.",
		Fields: []swagger.Field{
			{Name: "user_id", Kind: swagger.KindInt, Required: true, Description: "The member's account identifier."},
			{Name: "username", Kind: swagger.KindString, Required: true, Description: "The member's login name."},
			{Name: "email", Kind: swagger.KindString, Required: true, Description: "The member's email address."},
			{Name: "role", Kind: swagger.KindString, Required: true, Description: "owner, admin, editor, or viewer."},
			{Name: "joined_at", Kind: swagger.KindTime, Required: true, Description: "When the membership began."},
		},
	},
	{
		Name:        "Invite",
		Description: "A pending invitation. The code itself is absent, because only its hash is stored.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Invitation identifier used to revoke it."},
			{Name: "email", Kind: swagger.KindString, Description: "Address the invitation is restricted to, when it is restricted."},
			{Name: "role", Kind: swagger.KindString, Required: true, Description: "Role the invitation grants on acceptance."},
			{Name: "max_uses", Kind: swagger.KindInt, Required: true, Description: "How many times the code may be redeemed."},
			{Name: "use_count", Kind: swagger.KindInt, Required: true, Description: "How many times it already has been."},
			{Name: "invited_by", Kind: swagger.KindInt, Required: true, Description: "Account that issued the invitation."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the invitation was issued."},
			{Name: "expires_at", Kind: swagger.KindTime, Required: true, Description: "When it stops being redeemable."},
		},
	},
	{
		Name:        "IssuedInvite",
		Description: "A freshly issued invitation together with its code. The code appears here once and nowhere else.",
		Fields: []swagger.Field{
			{Name: "invite", Kind: swagger.KindObject, Ref: "Invite", Required: true, Description: "The stored invitation record."},
			{Name: "code", Kind: swagger.KindString, Required: true, Description: "Plaintext invitation code."},
		},
	},
	{
		Name:        "Token",
		Description: "An API token record. The secret is absent, because only its SHA-256 hash is stored.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Token identifier used to revoke it."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Label chosen when the token was issued."},
			{Name: "prefix", Kind: swagger.KindString, Required: true, Description: "Leading token segment for identification; never a usable credential."},
			{Name: "last4", Kind: swagger.KindString, Required: true, Description: "Final four characters for masked display only; never a usable credential."},
			{Name: "scope", Kind: swagger.KindString, Required: true, Description: "global, read-write, or read; agent scope is reserved for agent creation."},
			{Name: "role", Kind: swagger.KindString, Description: "Role the token acts with, capped at the issuer's own."},
			{Name: "org_id", Kind: swagger.KindInt, Description: "Organization the token is confined to, when it is confined."},
			{Name: "zone_id", Kind: swagger.KindInt, Description: "Zone the token is confined to, when it is confined."},
			{Name: "capability", Kind: swagger.KindString, Description: "Narrower capability within the resource, reserved for the credential types that attach to a zone."},
			{Name: "last_used_at", Kind: swagger.KindTime, Description: "When the token was last accepted."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "When the token stops being accepted."},
			{Name: "revoked_at", Kind: swagger.KindTime, Description: "When the token was revoked, if it was."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the token was issued."},
		},
	},
	{
		Name:        "IssuedToken",
		Description: "A freshly issued token together with its secret. The secret appears here once and nowhere else.",
		Fields: []swagger.Field{
			{Name: "token", Kind: swagger.KindObject, Ref: "Token", Required: true, Description: "The stored token record."},
			{Name: "secret", Kind: swagger.KindString, Required: true, Description: "Plaintext token secret."},
		},
	},
	{
		Name: "OrgTokenCreateInput", Description: "Input for issuing an organization-scoped API token.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Human-readable token label."},
			{Name: "scope", Kind: swagger.KindString, Required: true, Description: "Token permission scope."},
			{Name: "expires_in", Kind: swagger.KindString, Description: "Supported relative expiration, or custom when expires_at is supplied."},
			{Name: "expires_at", Kind: swagger.KindTime, Description: "UTC RFC3339 expiration when expires_in is custom."},
		},
	},
	{
		Name: "OrgTokenCreateResult", Description: "An organization token record and its one-time secret.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true}, {Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "prefix", Kind: swagger.KindString, Required: true}, {Name: "scope", Kind: swagger.KindString, Required: true},
			{Name: "created_at", Kind: swagger.KindTime, Required: true}, {Name: "expires_at", Kind: swagger.KindTime},
			{Name: "status", Kind: swagger.KindString, Required: true}, {Name: "token", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name:        "Domain",
		Description: "A custom domain owned by one user or organization. Custom domains grant no additional access.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Domain identifier."},
			{Name: "owner_type", Kind: swagger.KindString, Required: true, Description: "Canonical owner type: user or org."},
			{Name: "owner_id", Kind: swagger.KindInt, Required: true, Description: "Canonical owner identifier."},
			{Name: "org_id", Kind: swagger.KindInt, Required: true, Description: "Organization namespace serving this domain."},
			{Name: "domain", Kind: swagger.KindString, Required: true, Description: "The domain name itself."},
			{Name: "purpose", Kind: swagger.KindString, Required: true, Description: "What the domain fronts."},
			{Name: "is_apex", Kind: swagger.KindBool, Required: true, Description: "Whether the name is a zone apex."},
			{Name: "is_wildcard", Kind: swagger.KindBool, Required: true, Description: "Whether the name is a wildcard."},
			{Name: "verification_status", Kind: swagger.KindString, Required: true, Description: "pending, verified, or failed. A domain is not served until it is verified."},
			{Name: "verified_at", Kind: swagger.KindTime, Description: "When ownership was proven."},
			{Name: "ssl_enabled", Kind: swagger.KindBool, Required: true, Description: "Whether a certificate has been requested for the domain."},
			{Name: "ssl_status", Kind: swagger.KindString, Required: true, Description: "State of the certificate held by the server's ACME manager."},
			{Name: "ssl_expires_at", Kind: swagger.KindTime, Description: "When the current certificate expires."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "active or suspended."},
			{Name: "suspend_reason", Kind: swagger.KindString, Description: "Why the domain was suspended, when it was."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the domain was claimed."},
		},
	},
	{
		Name: "DomainDNSRecord", Description: "One DNS record required for custom-domain ownership verification.",
		Fields: []swagger.Field{
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "DNS record type, TXT."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Record owner name."},
			{Name: "value", Kind: swagger.KindString, Required: true, Description: "Verification token value."},
		},
	},
	{
		Name: "DomainDNSRoute", Description: "DNS routing target details for a custom domain.",
		Fields: []swagger.Field{
			{Name: "target", Kind: swagger.KindString, Required: true, Description: "Server hostname to use as a CNAME target."},
			{Name: "target_ips", Kind: swagger.KindString, List: true, Required: true, Description: "Discovered public addresses for A or AAAA records."},
			{Name: "instructions", Kind: swagger.KindString, Required: true, Description: "Human-readable routing record instructions."},
		},
	},
	{
		Name: "DomainDNSInstructions", Description: "Ownership verification and routing records for a custom domain.",
		Fields: []swagger.Field{
			{Name: "verification", Kind: swagger.KindObject, Ref: "DomainDNSRecord", Required: true, Description: "TXT record that proves control of the name."},
			{Name: "routing", Kind: swagger.KindObject, Ref: "DomainDNSRoute", Required: true, Description: "CNAME or address record target."},
		},
	},
	{
		Name: "DomainClaim", Description: "A newly claimed domain and its one-time verification token and DNS instructions.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Domain identifier."},
			{Name: "domain", Kind: swagger.KindString, Required: true, Description: "Canonical claimed domain."},
			{Name: "status", Kind: swagger.KindString, Required: true, Description: "Current serving state; new claims are pending."},
			{Name: "verification_status", Kind: swagger.KindString, Required: true, Description: "New claims remain pending until TXT verification succeeds."},
			{Name: "verification_token", Kind: swagger.KindString, Required: true, Description: "Token to publish in the TXT record."},
			{Name: "dns_instructions", Kind: swagger.KindObject, Ref: "DomainDNSInstructions", Required: true, Description: "TXT proof and routing configuration."},
		},
	},
	{
		Name: "DomainSSLStatus", Description: "Certificate state for one custom domain; private keys and provider credentials are never returned.",
		Fields: []swagger.Field{
			{Name: "domain", Kind: swagger.KindString, Required: true, Description: "Custom domain name."},
			{Name: "ssl_enabled", Kind: swagger.KindBool, Required: true, Description: "Whether certificate issuance is enabled."},
			{Name: "ssl_status", Kind: swagger.KindString, Required: true, Description: "Current certificate state."},
			{Name: "ssl_challenge", Kind: swagger.KindString, Required: true, Description: "Selected ACME challenge, when configured."},
			{Name: "ssl_issued_at", Kind: swagger.KindTime, Description: "When the current certificate was issued."},
			{Name: "ssl_expires_at", Kind: swagger.KindTime, Description: "When the current certificate expires."},
		},
	},
	{
		Name:        "AuditEntry",
		Description: "One recorded change inside an organization.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Entry identifier."},
			{Name: "event", Kind: swagger.KindString, Required: true, Description: "What happened."},
			{Name: "actor_type", Kind: swagger.KindString, Required: true, Description: "Whether the actor was a user, a token, or the server."},
			{Name: "actor_id", Kind: swagger.KindInt, Required: true, Description: "Identifier of the actor."},
			{Name: "target_id", Kind: swagger.KindInt, Description: "Identifier of what was acted on."},
			{Name: "details", Kind: swagger.KindString, Description: "Human-readable detail of the change."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the change was recorded."},
		},
	},
	{
		Name:        "ZoneGrant",
		Description: "A per-zone permission held by one member of an organization.",
		Fields: []swagger.Field{
			{Name: "zone_id", Kind: swagger.KindInt, Required: true, Description: "Zone the grant applies to."},
			{Name: "member_id", Kind: swagger.KindInt, Required: true, Description: "Member the grant belongs to."},
			{Name: "permission", Kind: swagger.KindString, Required: true, Description: "Permission granted on that zone."},
		},
	},
	{
		Name:        "SignOutResult",
		Description: "Confirms the session was ended. When an OIDC-backed browser session has RP-initiated logout enabled and discovery advertises an end-session endpoint, logout_url is returned for the native client to open in a browser.",
		Fields: []swagger.Field{
			{Name: "signed_out", Kind: swagger.KindBool, Required: true, Description: "Always true."},
			{Name: "logout_url", Kind: swagger.KindString, Required: false, Description: "Optional IdP end-session URL for the native client; it contains the validated post-logout URI and client ID, never an ID token."},
		},
	},
	{
		Name:        "MailSentResult",
		Description: "Confirms a message was dispatched. It is returned whether or not the address exists, so it reveals nothing about who is registered.",
		Fields: []swagger.Field{
			{Name: "sent", Kind: swagger.KindBool, Required: true, Description: "Always true."},
		},
	},
	{
		Name:        "UpdateResult",
		Description: "Confirms the change was written.",
		Fields: []swagger.Field{
			{Name: "updated", Kind: swagger.KindBool, Required: true, Description: "Always true."},
		},
	},
	{
		Name:        "PasswordChangeRequiredResult",
		Description: "Confirms that the restricted account password was changed.",
		Fields: []swagger.Field{
			{Name: "changed", Kind: swagger.KindBool, Required: true, Description: "Always true."},
		},
	},
	{
		Name:        "RevokeResult",
		Description: "Confirms the credential was revoked.",
		Fields: []swagger.Field{
			{Name: "revoked", Kind: swagger.KindBool, Required: true, Description: "Always true."},
		},
	},
	{
		Name:        "RemoveResult",
		Description: "Confirms the record was removed.",
		Fields: []swagger.Field{
			{Name: "removed", Kind: swagger.KindBool, Required: true, Description: "Always true."},
		},
	},
	{
		Name:        "DeleteResult",
		Description: "Confirms the organization was deleted.",
		Fields: []swagger.Field{
			{Name: "deleted", Kind: swagger.KindBool, Required: true, Description: "Always true."},
		},
	},
	{
		Name:        "SuspendResult",
		Description: "Confirms the domain stopped being served.",
		Fields: []swagger.Field{
			{Name: "suspended", Kind: swagger.KindBool, Required: true, Description: "Always true."},
		},
	},
	{
		Name:        "VisibilityResult",
		Description: "The visibility the organization now has.",
		Fields: []swagger.Field{
			{Name: "visibility", Kind: swagger.KindString, Required: true, Description: "public or private."},
		},
	},
	{
		Name:        "TransferResult",
		Description: "The account that now holds the owner role.",
		Fields: []swagger.Field{
			{Name: "owner_id", Kind: swagger.KindInt, Required: true, Description: "New owner's account identifier."},
		},
	},
	{
		Name:        "MemberRoleResult",
		Description: "The role a member now holds.",
		Fields: []swagger.Field{
			{Name: "user_id", Kind: swagger.KindInt, Required: true, Description: "The member's account identifier."},
			{Name: "role", Kind: swagger.KindString, Required: true, Description: "owner, admin, editor, or viewer."},
		},
	},
	{
		Name:        "DomainPurposeResult",
		Description: "What a domain is now used for.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Domain identifier."},
			{Name: "purpose", Kind: swagger.KindString, Required: true, Description: "The stored purpose."},
		},
	},
	{
		Name:        "RegisterInput",
		Description: "An account signup. Which fields are required depends on the registration mode in force.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "username", Kind: swagger.KindString, Required: true, Description: "Desired login name."},
			{Name: "email", Kind: swagger.KindString, Required: true, Description: "Email address to register."},
			{Name: "password", Kind: swagger.KindString, Required: true, Description: "Password, stored as an Argon2id hash."},
			{Name: "invite", Kind: swagger.KindString, Description: "Invitation code. Required in invite mode, accepted in open mode."},
		},
	},
	{
		Name: "RegisterFormDescriptor", Description: "Public registration availability and the invitation code, when one is required.",
		Fields: []swagger.Field{
			{Name: "closed", Kind: swagger.KindBool, Required: true},
			{Name: "invite_required", Kind: swagger.KindBool, Required: true},
			{Name: "code", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name: "ActivationInput", Description: "Password selected by the account owner to complete activation.", Input: true,
		Fields: []swagger.Field{{Name: "password", Kind: swagger.KindString, Required: true, Description: "New account password; stored as an Argon2id hash."}},
	},
	{
		Name: "ActivationValidity", Description: "Generic validity result for an unconsumed activation token.",
		Fields: []swagger.Field{{Name: "valid", Kind: swagger.KindBool, Required: true}},
	},
	{
		Name: "ActivationResult", Description: "Successful password setup for an activated account.",
		Fields: []swagger.Field{{Name: "activated", Kind: swagger.KindBool, Required: true}},
	},
	{
		Name:        "SignInInput",
		Description: "A credential check. A wrong password and an unknown account are answered identically.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "identifier", Kind: swagger.KindString, Required: true, Description: "Username or email address."},
			{Name: "password", Kind: swagger.KindString, Required: true, Description: "The account password."},
		},
	},
	{
		Name: "LoginFormProvider", Description: "An enabled external sign-in provider shown on the login page.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "display_name", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name: "LoginFormDescriptor", Description: "Public sign-in form fields and registration availability.",
		Fields: []swagger.Field{
			{Name: "registration_open", Kind: swagger.KindBool, Required: true},
			{Name: "external_providers", Kind: swagger.KindObject, Ref: "LoginFormProvider", List: true, Required: true},
		},
	},
	{
		Name: "ForgotPasswordFormDescriptor", Description: "Initial identifier field for a password-reset request.",
		Fields: []swagger.Field{{Name: "identifier", Kind: swagger.KindString, Required: true}},
	},
	{
		Name: "ResetPasswordFormDescriptor", Description: "Password-reset token carried by the current reset form URL.",
		Fields: []swagger.Field{{Name: "token", Kind: swagger.KindString, Required: true}},
	},
	{
		Name:        "TwoFactorCodeInput",
		Description: "A partial login token and one-time authenticator code.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "partial_token", Kind: swagger.KindString, Required: true, Description: "Single-use credential returned by password login."},
			{Name: "code", Kind: swagger.KindString, Required: true, Description: "The authenticator code to check."},
		},
	},
	{
		Name: "PasskeyLoginChallengeInput", Description: "A password-verified Regular User or Server Admin partial login session requesting a WebAuthn assertion challenge.", Input: true,
		Fields: []swagger.Field{{Name: "partial_token", Kind: swagger.KindString, Required: true, Description: "Single-use credential returned by password login."}},
	},
	{
		Name: "PasskeyLoginVerifyInput", Description: "A WebAuthn assertion response bound to one partial login session and one challenge.", Input: true,
		Fields: []swagger.Field{
			{Name: "partial_token", Kind: swagger.KindString, Required: true, Description: "Single-use credential returned by password login."},
			{Name: "challenge_id", Kind: swagger.KindString, Required: true, Description: "Opaque ID returned with the assertion options."},
			{Name: "credential", Kind: swagger.KindJSON, Required: true, Description: "Credential assertion response returned by the browser authenticator."},
		},
	},
	{
		Name: "PasskeyPrimaryLoginVerifyInput", Description: "A discoverable Server Admin WebAuthn assertion and its one-use challenge.", Input: true,
		Fields: []swagger.Field{
			{Name: "challenge_id", Kind: swagger.KindString, Required: true, Description: "Opaque ID returned with the assertion options."},
			{Name: "credential", Kind: swagger.KindJSON, Required: true, Description: "Credential assertion response returned by the browser authenticator."},
		},
	},
	{
		Name: "PasskeyLoginStart", Description: "WebAuthn assertion options and a one-use challenge ID, bound to a partial session or to an anonymous discoverable login.",
		Fields: []swagger.Field{
			{Name: "options", Kind: swagger.KindJSON, Required: true, Description: "WebAuthn credential assertion options generated by the server."},
			{Name: "challenge_id", Kind: swagger.KindString, Required: true, Description: "Opaque identifier for the stored assertion challenge."},
		},
	},
	{
		Name: "LoginRecoveryInput", Description: "A partial login token and single-use recovery key.", Input: true,
		Fields: []swagger.Field{
			{Name: "partial_token", Kind: swagger.KindString, Required: true, Description: "Single-use credential returned by password login."},
			{Name: "recovery_key", Kind: swagger.KindString, Required: true, Description: "Unused recovery key belonging to the challenged account."},
		},
	},
	{
		Name:        "ForgotPasswordInput",
		Description: "A request for a password reset link.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "identifier", Kind: swagger.KindString, Required: true, Description: "Username or email address."},
		},
	},
	{
		Name:        "ResetPasswordInput",
		Description: "A password reset redeeming a mailed token.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "token", Kind: swagger.KindString, Required: true, Description: "Single-use token from the reset email."},
			{Name: "password", Kind: swagger.KindString, Required: true, Description: "The new password."},
		},
	},
	{
		Name:        "ProfileInput",
		Description: "The editable parts of an account profile.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "display_name", Kind: swagger.KindString, Description: "Name shown in the interface."},
			{Name: "bio", Kind: swagger.KindString, Description: "Free-text profile biography."},
			{Name: "location", Kind: swagger.KindString, Description: "Self-declared location."},
			{Name: "website", Kind: swagger.KindString, Description: "Profile link."},
			{Name: "avatar_url", Kind: swagger.KindString, Description: "Profile image URL."},
			{Name: "timezone", Kind: swagger.KindString, Description: "IANA timezone used to render timestamps."},
			{Name: "language", Kind: swagger.KindString, Description: "Preferred interface language."},
			{Name: "notification_email", Kind: swagger.KindString, Description: "Address notifications are sent to, when it differs from the primary address."},
			{Name: "visibility", Kind: swagger.KindString, Description: "public or private profile visibility."},
			{Name: "org_visibility", Kind: swagger.KindBool, Description: "Whether organization memberships appear on the public profile."},
		},
	},
	{
		Name:        "ChangePasswordInput",
		Description: "A password change. The current password is required, so a stolen session cannot lock the owner out.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "current_password", Kind: swagger.KindString, Required: true, Description: "The password in force."},
			{Name: "new_password", Kind: swagger.KindString, Required: true, Description: "The replacement password."},
		},
	},
	{
		Name:        "PasswordChangeRequiredInput",
		Description: "The replacement password submitted from the forced-change state.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "new_password", Kind: swagger.KindString, Required: true, Description: "The replacement password."},
		},
	},
	{
		Name:        "EmailInput",
		Description: "An email address to verify.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "email", Kind: swagger.KindString, Required: true, Description: "Address a verification message is sent to."},
		},
	},
	{
		Name:        "PasswordInput",
		Description: "A password confirmation guarding a security change.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "password", Kind: swagger.KindString, Required: true, Description: "The account password."},
		},
	},
	{
		Name: "TwoFactorVerifyInput", Description: "An authenticator code proving TOTP enrollment.", Input: true,
		Fields: []swagger.Field{{Name: "code", Kind: swagger.KindString, Required: true, Description: "The current six-digit authenticator code."}},
	},
	{
		Name: "RecoveryKeysAckInput", Description: "An explicit acknowledgment bound to one verified enrollment.", Input: true,
		Fields: []swagger.Field{
			{Name: "acknowledgement_id", Kind: swagger.KindString, Required: true, Description: "One-use ID returned with the recovery keys."},
			{Name: "acknowledged", Kind: swagger.KindBool, Required: true, Description: "Must be true after the recovery keys have been saved."},
		},
	},
	{
		Name: "RecoveryKeysRegenerateInput", Description: "The current password and active TOTP code required to replace all recovery keys.", Input: true,
		Fields: []swagger.Field{
			{Name: "current_password", Kind: swagger.KindString, Required: true, Description: "The account password."},
			{Name: "totp_code", Kind: swagger.KindString, Required: true, Description: "The current six-digit authenticator code."},
		},
	},
	{
		Name: "ReauthenticationFactorInput", Description: "One required second-factor proof.", Input: true,
		Fields: []swagger.Field{
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "totp, recovery_key, or passkey."},
			{Name: "proof", Kind: swagger.KindJSON, Required: true, Description: "TOTP or recovery-key string, or a WebAuthn assertion object."},
			{Name: "challenge_id", Kind: swagger.KindString, Description: "Required only for a passkey assertion."},
		},
	},
	{
		Name: "ReauthenticationInput", Description: "The current password and any required second-factor proof.", Input: true,
		Fields: []swagger.Field{
			{Name: "password", Kind: swagger.KindString, Required: true, Description: "The current account password."},
			{Name: "second_factor", Kind: swagger.KindObject, Ref: "ReauthenticationFactorInput", Description: "Required when the account has second-factor authentication enabled."},
		},
	},
	{
		Name:        "TokenInput",
		Description: "A request for an API token. The issuer's role caps the resulting permissions; omitted name defaults to default.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Description: "Label for the token; defaults to default."},
			{Name: "org", Kind: swagger.KindString, Required: true, Description: "Slug of an organization the issuer belongs to."},
			{Name: "zone_id", Kind: swagger.KindInt, Description: "Zone the token is confined to, narrower than an organization."},
			{Name: "capability", Kind: swagger.KindString, Description: "Narrower capability within the resource."},
			{Name: "role", Kind: swagger.KindString, Description: "Role requested. A higher role than the issuer holds is capped, not refused."},
			{Name: "scope", Kind: swagger.KindString, Description: "global (default), read-write, or read; agent is issued only by the agent flow."},
			{Name: "expires_in_days", Kind: swagger.KindInt, Description: "Lifetime in days. Zero or absent uses the configured default; the default is never."},
		},
	},
	{
		Name:        "CreateOrgInput",
		Description: "A new shared organization. Which fields are required depends on the organization creation mode in force.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "slug", Kind: swagger.KindString, Required: true, Description: "URL segment that will address the organization."},
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Display name."},
			{Name: "description", Kind: swagger.KindString, Description: "Free-text description."},
			{Name: "website", Kind: swagger.KindString, Description: "Profile link."},
			{Name: "location", Kind: swagger.KindString, Description: "Self-declared location."},
			{Name: "invite", Kind: swagger.KindString, Description: "Invitation code. Required in invite mode, accepted in open mode."},
		},
	},
	{
		Name:        "OrgProfileInput",
		Description: "The editable parts of an organization profile.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Description: "Display name."},
			{Name: "description", Kind: swagger.KindString, Description: "Free-text description."},
			{Name: "website", Kind: swagger.KindString, Description: "Profile link."},
			{Name: "location", Kind: swagger.KindString, Description: "Self-declared location."},
		},
	},
	{
		Name:        "OrgVisibilityInput",
		Description: "The visibility an organization profile should have.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "visibility", Kind: swagger.KindString, Required: true, Description: "public or private."},
		},
	},
	{
		Name:        "TransferOrgInput",
		Description: "The member who should hold the owner role.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "owner_id", Kind: swagger.KindInt, Required: true, Description: "Account identifier of an existing member."},
		},
	},
	{
		Name:        "MemberRoleInput",
		Description: "The role a member should hold.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "role", Kind: swagger.KindString, Required: true, Description: "owner, admin, editor, or viewer."},
		},
	},
	{
		Name:        "CreateInviteInput",
		Description: "An invitation into an organization.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "email", Kind: swagger.KindString, Description: "Restrict the invitation to one address."},
			{Name: "role", Kind: swagger.KindString, Required: true, Description: "Role granted on acceptance, never above the issuer's own."},
			{Name: "max_uses", Kind: swagger.KindInt, Description: "How many times the code may be redeemed."},
		},
	},
	{
		Name:        "ZoneGrantInput",
		Description: "A per-zone permission for one member.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "member_id", Kind: swagger.KindInt, Required: true, Description: "Member the grant belongs to."},
			{Name: "permission", Kind: swagger.KindString, Required: true, Description: "Permission granted on that zone."},
		},
	},
	{
		Name:        "AddDomainInput",
		Description: "A custom domain claim. The domain is stored unverified and is not served until ownership is proven.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "domain", Kind: swagger.KindString, Required: true, Description: "The domain name to claim."},
			{Name: "purpose", Kind: swagger.KindString, Description: "What the domain should front."},
		},
	},
	{
		Name: "UserDomainInput", Description: "A user-owned custom domain claim.", Input: true,
		Fields: []swagger.Field{
			{Name: "domain", Kind: swagger.KindString, Required: true, Description: "The domain name to claim."},
		},
	},
	{
		Name: "DomainSSLInput", Description: "ACME challenge settings and optional DNS provider credentials for a verified custom domain.", Input: true,
		Fields: []swagger.Field{
			{Name: "challenge", Kind: swagger.KindString, Required: true, Description: "auto, http-01, tls-alpn-01, or dns-01."},
			{Name: "provider", Kind: swagger.KindString, Description: "lego DNS provider name; required for dns-01."},
			{Name: "credentials", AdditionalProperties: true, ValueKind: swagger.KindString, Description: "Flat map of lego environment variable names to secret values; encrypted at rest and never returned."},
		},
	},
	{
		Name:        "DomainPurposeInput",
		Description: "What a verified domain should be used for.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "purpose", Kind: swagger.KindString, Required: true, Description: "The purpose to store."},
		},
	},
	{
		Name:        "PublicAboutPage",
		Description: "The public About page source, derived from IDEA.md and the active application identity.",
		Fields: []swagger.Field{
			{Name: "title", Kind: swagger.KindString, Required: true, Description: "Application name."},
			{Name: "content", Kind: swagger.KindString, Required: true, Description: "Markdown source used by the About page."},
			{Name: "format", Kind: swagger.KindString, Required: true, Description: "Content format; markdown for the built-in page."},
		},
	},
	{
		Name:        "PublicTermsPage",
		Description: "The public Terms of Service source, from the operator override or the built-in default.",
		Fields: []swagger.Field{
			{Name: "title", Kind: swagger.KindString, Required: true, Description: "Terms page title."},
			{Name: "content", Kind: swagger.KindString, Required: true, Description: "Localized source after placeholder substitution; never rendered HTML."},
			{Name: "format", Kind: swagger.KindString, Required: true, Description: "markdown, html, or text."},
		},
	},
	{
		Name:        "PublicHelpPage",
		Description: "The public Help page source and its registered sub-pages.",
		Fields: []swagger.Field{
			{Name: "title", Kind: swagger.KindString, Required: true, Description: "Translated page title."},
			{Name: "content", Kind: swagger.KindString, Required: true, Description: "Markdown source used by the Help page."},
			{Name: "format", Kind: swagger.KindString, Required: true, Description: "Content format; markdown for the built-in page."},
			{Name: "pages", Kind: swagger.KindObject, Ref: "HelpPageLink", List: true, Required: true, Description: "Registered help pages in display order."},
		},
	},
	{
		Name:        "PublicPrivacyPage",
		Description: "Public privacy and consent facts derived from privacy and the active visitor's CCPA opt-out cookie.",
		Fields: []swagger.Field{
			{Name: "summary", Kind: swagger.KindObject, Ref: "PrivacySummary", Required: true, Description: "Whether data is server-stored or sold and whether users have control."},
			{Name: "cookies", AdditionalProperties: true, ValueKind: swagger.KindObject, ValueRef: "PrivacyCookie", Required: true, Description: "Cookie categories and their settings."},
			{Name: "data", Kind: swagger.KindObject, Ref: "PrivacyData", Required: true, Description: "Data sale, storage, and configured sharing conditions."},
			{Name: "tracking", Kind: swagger.KindObject, Ref: "PrivacyTracking", Required: true, Description: "Tracking status and provider identity."},
			{Name: "retention", Kind: swagger.KindObject, Ref: "PrivacyRetention", Required: true, Description: "Retention period and export/deletion availability."},
			{Name: "third_party", Kind: swagger.KindObject, Ref: "PrivacyThirdParty", Required: true, Description: "Configured third-party services."},
			{Name: "ccpa", Kind: swagger.KindObject, Ref: "PrivacyCCPA", Description: "Present only when data.sold is true."},
			{Name: "content", Kind: swagger.KindObject, Ref: "PrivacyContent", Required: true, Description: "Resolved consent message and data usage text."},
			{Name: "extension", Kind: swagger.KindString, Required: true, Description: "Sanitized, localized branding.content.privacy extension, or an empty string when none is configured."},
		},
	},
	{
		Name:        "PrivacySummary",
		Description: "Summary of storage, sale, and user control.",
		Fields: []swagger.Field{
			{Name: "data_stored_on_server", Kind: swagger.KindBool, Required: true},
			{Name: "data_sold", Kind: swagger.KindBool, Required: true},
			{Name: "user_control", Kind: swagger.KindBool, Required: true},
		},
	},
	{
		Name:        "PrivacyCookie",
		Description: "A cookie category's enabled state and user-facing description.",
		Fields: []swagger.Field{
			{Name: "enabled", Kind: swagger.KindBool, Required: true},
			{Name: "description", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name:        "PrivacyData",
		Description: "Data storage and sale facts with configured sharing conditions.",
		Fields: []swagger.Field{
			{Name: "sold", Kind: swagger.KindBool, Required: true},
			{Name: "stored_on_server", Kind: swagger.KindBool, Required: true},
			{Name: "sharing", Kind: swagger.KindObject, Ref: "PrivacySharing", List: true, Required: true},
		},
	},
	{
		Name:        "PrivacySharing",
		Description: "A configured data-sharing condition.",
		Fields: []swagger.Field{
			{Name: "condition", Kind: swagger.KindString, Required: true},
			{Name: "when", Kind: swagger.KindString, Required: true},
			{Name: "data", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name:        "PrivacyTracking",
		Description: "Tracking integration status and provider identity.",
		Fields: []swagger.Field{
			{Name: "enabled", Kind: swagger.KindBool, Required: true},
			{Name: "type", Kind: swagger.KindString, Required: true},
			{Name: "type_name", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name:        "PrivacyRetention",
		Description: "Retention period and data export or deletion availability.",
		Fields: []swagger.Field{
			{Name: "period", Kind: swagger.KindString, Required: true},
			{Name: "export_available", Kind: swagger.KindBool, Required: true},
			{Name: "deletion_available", Kind: swagger.KindBool, Required: true},
		},
	},
	{
		Name:        "PrivacyThirdParty",
		Description: "Configured third-party services.",
		Fields: []swagger.Field{
			{Name: "services", Kind: swagger.KindObject, Ref: "PrivacyService", List: true, Required: true},
		},
	},
	{
		Name:        "PrivacyService",
		Description: "A configured third-party service and its data use.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true},
			{Name: "purpose", Kind: swagger.KindString, Required: true},
			{Name: "data_sent", Kind: swagger.KindString, Required: true},
			{Name: "policy_url", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name:        "PrivacyCCPA",
		Description: "California privacy opt-out status, present only when data is sold.",
		Fields: []swagger.Field{
			{Name: "applicable", Kind: swagger.KindBool, Required: true},
			{Name: "opt_out_url", Kind: swagger.KindString, Required: true},
			{Name: "user_opted_out", Kind: swagger.KindBool, Required: true},
		},
	},
	{
		Name:        "PrivacyContent",
		Description: "Resolved consent message and data usage text.",
		Fields: []swagger.Field{
			{Name: "consent_message", Kind: swagger.KindString, Required: true},
			{Name: "data_usage", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name:        "PublicDPOContact",
		Description: "Public Data Protection Officer contact and privacy policy URL, with the configured general-contact fallback.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Configured DPO name, or empty when unset."},
			{Name: "email", Kind: swagger.KindString, Required: true, Description: "Configured DPO email, then general email, or empty when neither is set."},
			{Name: "privacy_url", Kind: swagger.KindString, Required: true, Description: "Absolute URL to the public privacy page resolved for this request."},
		},
	},
	{
		Name:        "SecurityContact",
		Description: "A public security reporting contact in RFC 9116 preference order.",
		Fields: []swagger.Field{
			{Name: "type", Kind: swagger.KindString, Required: true},
			{Name: "value", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name:        "PublicSecurityPage",
		Description: "Public coordinated-disclosure contacts and related URLs.",
		Fields: []swagger.Field{
			{Name: "contacts", Kind: swagger.KindObject, Ref: "SecurityContact", List: true, Required: true},
			{Name: "expires", Kind: swagger.KindString, Required: true},
			{Name: "pgp", Kind: swagger.KindObject, Ref: "PublicPGP", Required: true},
			{Name: "policy_url", Kind: swagger.KindString, Required: true},
			{Name: "thanks_url", Kind: swagger.KindString, Required: true},
			{Name: "report_url", Kind: swagger.KindString, Description: "Present only while the public contact form is enabled."},
		},
	},
	{
		Name:        "PublicPGP",
		Description: "Public PGP key availability and optional retrieval details.",
		Fields: []swagger.Field{
			{Name: "available", Kind: swagger.KindBool, Required: true},
			{Name: "url", Kind: swagger.KindString},
			{Name: "fingerprint", Kind: swagger.KindString},
		},
	},
	{
		Name:        "PublicSecurityPolicy",
		Description: "The coordinated-disclosure policy in Markdown.",
		Fields:      []swagger.Field{{Name: "policy", Kind: swagger.KindString, Required: true}},
	},
	{
		Name:        "PublicSecurityThanks",
		Description: "Public researcher acknowledgments, newest first.",
		Fields:      []swagger.Field{{Name: "entries", Kind: swagger.KindObject, Ref: "SecurityThanksEntry", List: true, Required: true}},
	},
	{
		Name:        "SecurityReportReceived",
		Description: "Public confirmation details for a submitted security report.",
		Fields: []swagger.Field{
			{Name: "tracking_id", Kind: swagger.KindString, Required: true},
			{Name: "ack_sent", Kind: swagger.KindBool, Required: true},
		},
	},
	{
		Name:        "SecurityThanksEntry",
		Description: "A public researcher acknowledgment.",
		Fields: []swagger.Field{
			{Name: "credit", Kind: swagger.KindString, Required: true},
			{Name: "date", Kind: swagger.KindString, Required: true},
			{Name: "severity", Kind: swagger.KindString, Required: true},
		},
	},
	{
		Name:        "HelpPageLink",
		Description: "A registered public Help page.",
		Fields: []swagger.Field{
			{Name: "title", Kind: swagger.KindString, Required: true, Description: "Translated page title."},
			{Name: "path", Kind: swagger.KindString, Required: true, Description: "Canonical page path."},
		},
	},
}

// preferenceFields are shared by the stored preferences and the body
// that writes them, because the two are the same shape. Declaring them
// once keeps the request and the response from drifting apart.
var preferenceFields = []swagger.Field{
	{Name: "show_email", Kind: swagger.KindBool, Required: true, Description: "Show the email address on the public profile."},
	{Name: "show_activity", Kind: swagger.KindBool, Required: true, Description: "Show recent activity on the public profile."},
	{Name: "show_orgs", Kind: swagger.KindBool, Required: true, Description: "Show organization memberships on the public profile."},
	{Name: "searchable", Kind: swagger.KindBool, Required: true, Description: "Allow the profile to be found by search."},
	{Name: "email_security", Kind: swagger.KindBool, Required: true, Description: "Receive security notices by email."},
	{Name: "email_org", Kind: swagger.KindBool, Required: true, Description: "Receive organization notices by email."},
	{Name: "email_product", Kind: swagger.KindBool, Required: true, Description: "Receive product announcements by email."},
	{Name: "theme", Kind: swagger.KindString, Required: true, Description: "light, dark, or auto."},
	{Name: "font_size", Kind: swagger.KindString, Required: true, Description: "Interface font size."},
	{Name: "reduce_motion", Kind: swagger.KindBool, Required: true, Description: "Suppress non-essential animation."},
	{Name: "date_format", Kind: swagger.KindString, Required: true, Description: "How dates are rendered."},
	{Name: "time_format", Kind: swagger.KindString, Required: true, Description: "How times are rendered."},
}

// Reusable parameter declarations. A path parameter that means the same
// thing on twenty routes is described once.
var (
	// slugParam addresses an organization.
	slugParam = swagger.Param{Name: "slug", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Slug of the organization. An organization the caller does not belong to is reported as absent rather than forbidden."}
	// memberParam addresses a member within an organization.
	memberParam     = swagger.Param{Name: "member_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Account identifier of a member of that organization."}
	domainNameParam = swagger.Param{Name: "domain", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Canonical custom domain owned by that organization."}
	// zoneParam addresses a zone within an organization.
	zoneParam = swagger.Param{Name: "zone_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of a zone owned by that organization."}
	// recordParam addresses a record within an organization-owned zone.
	recordParam = swagger.Param{Name: "record_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of a record in that zone."}
)

// apiRoutes is the documented REST surface served by this handler.
//
// Auth records the strongest credential that is refused: a route marked
// session accepts only a browser session, because it changes a
// credential and an API token must not be able to escalate itself. A
// route marked bearer accepts either a token or a session.
func apiRoutes() []apiRoute {
	routes := []apiRoute{
		{
			op: swagger.Operation{ID: "data.search", Method: "GET", Scope: swagger.ScopeAPI, GraphQLExcluded: true,
				Path: "/data/{dataset}/search", Tag: "data", Auth: swagger.AuthNone,
				Summary: "Search a published dataset", Description: "Searches CVE records for cve or cvedex, or key/value entries in an unambiguous enabled organization dataset.",
				Params:       []swagger.Param{{Name: "dataset", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}, {Name: "query", In: swagger.ParamQuery, Kind: swagger.KindString}, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}},
				ResponseKind: swagger.KindJSON, ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPublicDatasetSearch },
		},
		{
			op: swagger.Operation{ID: "data.read", Method: "GET", Scope: swagger.ScopeAPI, GraphQLExcluded: true,
				Path: "/data/{dataset}/{key}", Tag: "data", Auth: swagger.AuthNone,
				Summary: "Read a published dataset entry", Description: "Reads one CVE record for cve or cvedex, or one key/value entry from an unambiguous enabled organization dataset.",
				Params:       []swagger.Param{{Name: "dataset", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}, {Name: "key", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}},
				ResponseKind: swagger.KindJSON},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPublicDatasetEntry },
		},
		{
			op: swagger.Operation{ID: "ddns.update", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/ddns/update", Tag: "ddns", Auth: swagger.AuthBearer,
				Summary: "Update a dynamic DNS host", Description: "Updates only the hostname assigned to the host-scoped credential; updates A/AAAA/TXT data and records anonymized history.",
				RequestType: "DDNSUpdateInput", ResponseKind: swagger.KindObject, ResponseType: "DDNSUpdateResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDDNSUpdate },
		},
		{
			op: swagger.Operation{ID: "server.auth.check", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/auth/check", Tag: "server", Auth: swagger.AuthBearer,
				Summary: "Check bearer token", Description: "Validates the bearer token without returning or logging the credential.",
				ResponseKind: swagger.KindObject, ResponseType: "TokenCheck"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiAuthCheck },
		},
		{
			op: swagger.Operation{ID: "server.help.mcp", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/help/mcp", Tag: "server", Auth: swagger.AuthNone,
				Summary: "MCP connection help", Description: "Returns the MCP endpoint URL, aliases, authentication scheme, live read-scope tool list, and project-specific guide.",
				ResponseKind: swagger.KindObject, ResponseType: "MCPHelp"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiMCPHelp },
		},
		{
			op: swagger.Operation{
				ID: "server.about", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/about", Tag: "server", Auth: swagger.AuthNone,
				Summary:      "Read public About content",
				Description:  "Returns the localized Markdown source rendered by the public About page.",
				ResponseKind: swagger.KindObject, ResponseType: "PublicAboutPage",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiAbout },
		},
		{
			op: swagger.Operation{
				ID: "server.help", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/help", Tag: "server", Auth: swagger.AuthNone,
				Summary:      "Read public Help content",
				Description:  "Returns the localized Markdown source rendered by the public Help page and its registered pages.",
				ResponseKind: swagger.KindObject, ResponseType: "PublicHelpPage",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiHelp },
		},
		{
			op: swagger.Operation{
				ID: "server.terms", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/terms", Tag: "server", Auth: swagger.AuthNone,
				Summary:      "Read public Terms of Service",
				Description:  "Returns the localized Terms source and format, using the built-in default when no operator override is configured.",
				ResponseKind: swagger.KindObject, ResponseType: "PublicTermsPage",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiTerms },
		},
		{
			op: swagger.Operation{
				ID: "server.privacy", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/privacy", Tag: "server", Auth: swagger.AuthNone,
				Summary:      "Read public privacy settings",
				Description:  "Returns public privacy, cookie, retention, sharing, and CCPA information from the effective configuration.",
				ResponseKind: swagger.KindObject, ResponseType: "PublicPrivacyPage",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPrivacy },
		},
		{
			op: swagger.Operation{
				ID: "server.dpo", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/dpo", Tag: "server", Auth: swagger.AuthNone,
				Summary: "Read public DPO contact", Description: "Returns configured DPO contact information, using the general email as fallback without exposing the admin contact.",
				ResponseKind: swagger.KindObject, ResponseType: "PublicDPOContact",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDPO },
		},
		{
			op:      swagger.Operation{ID: "server.security", Method: "GET", Scope: swagger.ScopeAPI, Path: "/server/security", Tag: "server", Auth: swagger.AuthNone, Summary: "Read public security reporting details", Description: "Returns current RFC 9116 contact channels, expiry, policy, acknowledgments, and optional report form URL.", ResponseKind: swagger.KindObject, ResponseType: "PublicSecurityPage"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSecurityOverview },
		},
		{
			op:      swagger.Operation{ID: "server.security.policy", Method: "GET", Scope: swagger.ScopeAPI, Path: "/server/security/policy", Tag: "server", Auth: swagger.AuthNone, Summary: "Read disclosure policy", Description: "Returns the public coordinated-disclosure policy as Markdown.", ResponseKind: swagger.KindObject, ResponseType: "PublicSecurityPolicy"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSecurityPolicy },
		},
		{
			op:      swagger.Operation{ID: "server.security.thanks", Method: "GET", Scope: swagger.ScopeAPI, Path: "/server/security/thanks", Tag: "server", Auth: swagger.AuthNone, Summary: "Read security acknowledgments", Description: "Returns public disclosure credits ordered newest first.", ResponseKind: swagger.KindObject, ResponseType: "PublicSecurityThanks"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSecurityThanks },
		},
		{
			op:      swagger.Operation{ID: "server.security.report.received", Method: "GET", Scope: swagger.ScopeAPI, Path: "/server/security/report-received", Tag: "server", Auth: swagger.AuthNone, Summary: "Read security report receipt", Description: "Returns the tracking identifier and acknowledgment status for a submitted security report.", ResponseKind: swagger.KindObject, ResponseType: "SecurityReportReceived"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSecurityReportReceived },
		},
		{
			op:      swagger.Operation{ID: "server.preferences.sync.export", Method: "GET", Scope: swagger.ScopeAPI, Path: "/server/preferences/sync", Tag: "server", Auth: swagger.AuthNone, Summary: "Export guest preferences", Description: "Returns stateless guest preference values and their shareable URL and code.", ResponseKind: swagger.KindObject, ResponseType: "GuestPreferenceSync", Personalized: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPreferenceSync },
		},
		{
			op:      swagger.Operation{ID: "server.preferences.read", Method: "GET", Scope: swagger.ScopeAPI, Path: "/server/preferences", Tag: "server", Auth: swagger.AuthNone, Summary: "Read guest preferences", Description: "Returns the effective theme, language, and application-specific guest preferences from the current browser's cookies.", ResponseKind: swagger.KindObject, ResponseType: "GuestPreferences", Personalized: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGuestPreferences },
		},
		{
			op:      swagger.Operation{ID: "server.preferences.sync.import", Method: "GET", Scope: swagger.ScopeAPI, Path: "/server/preferences/sync/import", Tag: "server", Auth: swagger.AuthNone, Summary: "Import guest preferences", Description: "Imports validated preference cookies from direct query values or a shared code, subject to the device's Preferences consent.", ResponseKind: swagger.KindObject, ResponseType: "GuestPreferenceSyncResult", CookieWrite: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPreferenceSyncImport },
		},
		{
			op:      swagger.Operation{ID: "server.preferences.update", Method: "POST", Scope: swagger.ScopeAPI, Path: "/server/preferences", Tag: "server", Auth: swagger.AuthNone, Summary: "Save guest preferences", Description: "Applies a partial update to the caller's guest preference cookies, subject to the device's Preferences consent.", RequestType: "GuestPreferencesInput", ResponseKind: swagger.KindObject, ResponseType: "GuestPreferenceSyncResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSaveGuestPreferences },
		},
		{
			op: swagger.Operation{ID: "server.auth.oidc.native.start", Method: "GET", Scope: swagger.ScopeAPI, MountedWhen: "auth.oidc.has_enabled_provider", ErrorStatuses: []int{http.StatusNotFound},
				Path: "/server/auth/oidc/{provider}", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Begin native OIDC login", Description: "Mounted only for an enabled provider. Creates a five-minute server-held state, nonce, PKCE verifier, and request binding; the redirect uses the fixed browser callback. Disabled providers return 404.",
				Params: []swagger.Param{{Name: "provider", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OIDCNativeLogin"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOIDCStart },
		},
		{
			op: swagger.Operation{ID: "server.auth.oidc.native.exchange", Method: "POST", Scope: swagger.ScopeAPI, MountedWhen: "auth.oidc.has_enabled_provider", ErrorStatuses: []int{http.StatusBadRequest, http.StatusNotFound},
				Path: "/server/auth/oidc/{provider}/callback", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Exchange native OIDC login", Description: "Mounted only for an enabled provider. Returns 202 with pending until the browser callback or onboarding completes, then 200 with the normal login or MFA response. Invalid, expired, mismatched, or replayed state, request IDs, and codes return 400 INVALID_REQUEST and invalidate the transaction.",
				Params: []swagger.Param{{Name: "provider", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, RequestType: "OIDCNativeExchangeInput", ResponseKind: swagger.KindObject, ResponseType: "OIDCNativeExchange"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOIDCCallbackExchange },
		},
		{
			op: swagger.Operation{ID: "server.auth.saml.providers", Method: "GET", Scope: swagger.ScopeAPI, MountedWhen: "auth.saml.has_enabled_provider", ErrorStatuses: []int{http.StatusNotFound},
				Path: "/server/auth/saml", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "List enabled SAML providers", Description: "Returns enabled SAML provider identifiers and display names.", ResponseKind: swagger.KindObject, ResponseType: "ExternalAuthProviders"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSAMLProviders },
		},
		{
			op: swagger.Operation{ID: "server.auth.ldap.providers", Method: "GET", Scope: swagger.ScopeAPI, MountedWhen: "auth.ldap.has_enabled_provider", ErrorStatuses: []int{http.StatusNotFound},
				Path: "/server/auth/ldap", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "List enabled LDAP providers", Description: "Returns enabled LDAP provider identifiers and display names.", ResponseKind: swagger.KindObject, ResponseType: "ExternalAuthProviders"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiLDAPProviders },
		},
		{
			op: swagger.Operation{ID: "server.auth.ldap.login", Method: "POST", Scope: swagger.ScopeAPI, MountedWhen: "auth.ldap.has_enabled_provider", ErrorStatuses: []int{http.StatusBadRequest, http.StatusNotFound, http.StatusUnauthorized},
				Path: "/server/auth/ldap/{provider}", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Sign in with LDAP", Description: "Verifies directory credentials and returns a bearer token or MFA challenge. A new account receives a browser username-confirmation handoff.",
				Params: []swagger.Param{{Name: "provider", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, RequestType: "LDAPLoginInput", ResponseKind: swagger.KindObject, ResponseType: "OIDCNativeExchange"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiLDAPLogin },
		},
		{
			op: swagger.Operation{ID: "server.auth.ldap.exchange", Method: "POST", Scope: swagger.ScopeAPI, MountedWhen: "auth.ldap.has_enabled_provider", ErrorStatuses: []int{http.StatusBadRequest, http.StatusNotFound},
				Path: "/server/auth/ldap/{provider}/exchange", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Exchange LDAP onboarding", Description: "Polls a browser-completed username confirmation and returns 202 while pending or the normal login response once the account exists.",
				Params: []swagger.Param{{Name: "provider", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, RequestType: "OIDCNativeExchangeInput", ResponseKind: swagger.KindObject, ResponseType: "OIDCNativeExchange"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiLDAPExchange },
		},
		{
			op: swagger.Operation{ID: "server.auth.saml.native.start", Method: "GET", Scope: swagger.ScopeAPI, MountedWhen: "auth.saml.has_enabled_provider", ErrorStatuses: []int{http.StatusNotFound},
				Path: "/server/auth/saml/{provider}", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Begin native SAML login", Description: "Creates a five-minute browser-bound SAML request and returns its redirect URL and native request identifier.",
				Params: []swagger.Param{{Name: "provider", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OIDCNativeLogin"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSAMLStart },
		},
		{
			op: swagger.Operation{ID: "server.auth.saml.metadata", Method: "GET", Scope: swagger.ScopeAPI, MountedWhen: "auth.saml.has_enabled_provider", ErrorStatuses: []int{http.StatusNotFound},
				Path: "/server/auth/saml/{provider}/metadata", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Read SAML SP metadata", Description: "Returns public SP metadata XML for an enabled provider.",
				Params: []swagger.Param{{Name: "provider", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindString},
			handler: func(h *Handler) http.HandlerFunc { return h.samlMetadata },
		},
		{
			op: swagger.Operation{ID: "server.auth.saml.native.exchange", Method: "POST", Scope: swagger.ScopeAPI, MountedWhen: "auth.saml.has_enabled_provider", ErrorStatuses: []int{http.StatusBadRequest, http.StatusNotFound},
				Path: "/server/auth/saml/{provider}/exchange", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Exchange native SAML login", Description: "Polls the browser-completed SAML transaction and returns 202 while pending or the standard login or MFA response after completion.",
				Params: []swagger.Param{{Name: "provider", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, RequestType: "OIDCNativeExchangeInput", ResponseKind: swagger.KindObject, ResponseType: "OIDCNativeExchange"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSAMLandExchange },
		},
		{
			op: swagger.Operation{ID: "server.auth.saml.logout", Method: "POST", Scope: swagger.ScopeAPI, MountedWhen: "auth.saml.has_enabled_provider", ErrorStatuses: []int{http.StatusNotFound, http.StatusUnauthorized},
				Path: "/server/auth/saml/{provider}/slo", Tag: "auth", Auth: swagger.AuthBearer,
				Summary: "Sign out of SAML", Description: "Ends the current local session and returns an IdP logout URL when SAML single logout is enabled.",
				Params: []swagger.Param{{Name: "provider", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "SAMLLogout"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSAMLLogout },
		},
		{
			op: swagger.Operation{ID: "users.activation.validate", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/auth/activate/{token}", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Validate account activation", Description: "Checks a direct-admin activation token without consuming it.",
				Params:       []swagger.Param{{Name: "token", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}},
				ResponseKind: swagger.KindObject, ResponseType: "ActivationValidity"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiValidateUserActivation },
		},
		{
			op: swagger.Operation{ID: "users.activation.complete", Method: "POST", Scope: swagger.ScopeAPI, SuccessStatus: http.StatusOK,
				Path: "/server/auth/activate/{token}", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Complete account activation", Description: "Sets the user's password and consumes a valid direct-admin activation token.",
				Params:      []swagger.Param{{Name: "token", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}},
				RequestType: "ActivationInput", ResponseKind: swagger.KindObject, ResponseType: "ActivationResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCompleteUserActivation },
		},
		{
			op: swagger.Operation{
				ID: "users.register.form", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/auth/register", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Read registration form descriptor", Description: "Returns current registration availability and whether an invitation is required.",
				ResponseKind: swagger.KindObject, ResponseType: "RegisterFormDescriptor",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRegisterForm },
		},
		{
			op: swagger.Operation{
				ID: "users.register.invite.form", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/auth/invite/user/{code}", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Read invitation registration form descriptor", Description: "Returns current registration availability and the invitation code carried by the route.",
				Params:       []swagger.Param{{Name: "code", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}},
				ResponseKind: swagger.KindObject, ResponseType: "RegisterFormDescriptor",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRegisterForm },
		},
		{
			op: swagger.Operation{
				ID: "users.register", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/register", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Register an account",
				Description: "Creates a Regular User account subject to the registration mode in force. Refused outright when registration is disabled.",
				RequestType: "RegisterInput", ResponseKind: swagger.KindObject, ResponseType: "User",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRegister },
		},
		{
			op: swagger.Operation{
				ID: "users.register.invite", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/invite/user/{code}", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Register from an invitation link",
				Description: "Creates an account redeeming the invitation code carried in the path, so a mailed link needs no further input beyond the account details.",
				Params:      []swagger.Param{{Name: "code", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Invitation code. Only its hash is stored."}},
				RequestType: "RegisterInput", ResponseKind: swagger.KindObject, ResponseType: "User",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRegisterWithInvite },
		},
		{
			op: swagger.Operation{
				ID: "users.login.form", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/auth/login", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Read sign-in form descriptor", Description: "Returns registration availability and enabled external sign-in providers.",
				ResponseKind: swagger.KindObject, ResponseType: "LoginFormDescriptor",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiLoginForm },
		},
		{
			op: swagger.Operation{
				ID: "users.login", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/login", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Sign in",
				Description: "Checks a Regular User or Server Admin credential without setting a cookie. Returns a 24-hour Bearer token or a partial token when a second factor is required.",
				RequestType: "SignInInput", ResponseKind: swagger.KindObject, ResponseType: "SignInResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiLogin },
		},
		{
			op: swagger.Operation{
				ID: "users.twofactor.challenge", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/2fa", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Answer a second-factor challenge",
				Description: "Consumes a one-time partial login token and verifies an authenticator code before issuing a full API Bearer token.",
				RequestType: "TwoFactorCodeInput", ResponseKind: swagger.KindObject, ResponseType: "SignInResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiTwoFactorChallenge },
		},
		{
			op: swagger.Operation{
				ID: "users.passkey.login.challenge", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/passkey/challenge", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Start passkey sign-in verification",
				Description: "Creates a five-minute WebAuthn assertion challenge bound to the Regular User or Server Admin password-verified partial session, origin and RP ID.",
				RequestType: "PasskeyLoginChallengeInput", ResponseKind: swagger.KindObject, ResponseType: "PasskeyLoginStart",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiStartPartialPasskeyLogin },
		},
		{
			op: swagger.Operation{
				ID: "users.passkey.login.verify", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/passkey/verify", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Complete sign-in with a passkey",
				Description: "Consumes the partial session and one-use challenge after validating the Regular User or Server Admin passkey assertion, origin, RP ID, user verification and credential counter.",
				RequestType: "PasskeyLoginVerifyInput", ResponseKind: swagger.KindObject, ResponseType: "SignInResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCompletePartialPasskeyLogin },
		},
		{
			op: swagger.Operation{
				ID: "admins.passkey.primary.challenge", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/passkey/primary/challenge", Tag: "auth", Auth: swagger.AuthNone,
				Summary:      "Start primary Server Admin passkey sign-in",
				Description:  "Creates a five-minute discoverable WebAuthn assertion challenge bound to the request origin and RP ID.",
				ResponseKind: swagger.KindObject, ResponseType: "PasskeyLoginStart",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiStartPrimaryPasskeyLogin },
		},
		{
			op: swagger.Operation{
				ID: "admins.passkey.primary.verify", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/passkey/primary/verify", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Complete primary Server Admin passkey sign-in",
				Description: "Consumes a one-use discoverable challenge after validating a confirmed credential, account state, origin, RP ID, user verification and credential counter.",
				RequestType: "PasskeyPrimaryLoginVerifyInput", ResponseKind: swagger.KindObject, ResponseType: "SignInResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCompletePrimaryPasskeyLogin },
		},
		{
			op: swagger.Operation{
				ID: "users.login.recovery", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/recovery/use", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Complete sign-in with a recovery key",
				Description: "Consumes a single-use recovery key and partial login token, then issues a 24-hour login token and reports remaining recovery keys.",
				RequestType: "LoginRecoveryInput", ResponseKind: swagger.KindObject, ResponseType: "SignInResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUseLoginRecovery },
		},
		{
			op: swagger.Operation{
				ID: "users.logout", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/logout", Tag: "auth", Auth: swagger.AuthSession,
				Summary:      "Sign out",
				Description:  "Ends the session carrying the request and clears its cookie. For an OIDC-backed session with RP-initiated logout enabled and a discovered end-session endpoint, a native caller also receives logout_url to open in a browser.",
				ResponseKind: swagger.KindObject, ResponseType: "SignOutResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiLogout },
		},
		{
			op: swagger.Operation{
				ID: "users.password.change_required", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/password/change-required", Tag: "auth", Auth: swagger.AuthBearer,
				Summary:     "Complete a required password change",
				Description: "Accepts only the new password while the account is restricted, checks the full current policy and history, and preserves the same bearer token.",
				RequestType: "PasswordChangeRequiredInput", ResponseKind: swagger.KindObject, ResponseType: "PasswordChangeRequiredResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRequiredPassword },
		},
		{
			op: swagger.Operation{
				ID: "users.password.forgot.form", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/auth/password/forgot", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Read password-reset request form descriptor", Description: "Returns the empty identifier field for a password-reset request without checking account existence.",
				ResponseKind: swagger.KindObject, ResponseType: "ForgotPasswordFormDescriptor",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiForgotPasswordForm },
		},
		{
			op: swagger.Operation{
				ID: "users.password.forgot", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/password/forgot", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Request a password reset",
				Description: "Sends a single-use reset token to the address on file. The same answer is given whether or not the account exists.",
				RequestType: "ForgotPasswordInput", ResponseKind: swagger.KindObject, ResponseType: "MailSentResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPasswordForgot },
		},
		{
			op: swagger.Operation{
				ID: "users.password.reset.form", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/auth/password/reset", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Read password-reset form descriptor", Description: "Returns the reset token carried by the current form URL.",
				ResponseKind: swagger.KindObject, ResponseType: "ResetPasswordFormDescriptor",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiResetPasswordForm },
		},
		{
			op: swagger.Operation{
				ID: "users.password.reset", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/password/reset", Tag: "auth", Auth: swagger.AuthNone,
				Summary:     "Reset a password",
				Description: "Redeems a reset token and stores a new Argon2id hash. The token is single use and every existing session is ended.",
				RequestType: "ResetPasswordInput", ResponseKind: swagger.KindObject, ResponseType: "UpdateResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPasswordReset },
		},
		{
			op: swagger.Operation{
				ID: "users.email.verify.form", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/auth/verify/{code}", Tag: "auth", Auth: swagger.AuthNone,
				Summary: "Read email verification form descriptor", Description: "Validates the single-use token from the verification message without consuming it.",
				Params:       []swagger.Param{{Name: "code", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}},
				ResponseKind: swagger.KindObject, ResponseType: "VerifyEmailFormDescriptor",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiEmailVerifyForm },
		},
		{
			op: swagger.Operation{
				ID: "users.email.verify", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/server/auth/verify", Tag: "auth", Auth: swagger.AuthNone,
				Summary:      "Verify an email address",
				Description:  "Redeems the single-use token from a verification message. Malformed, invalid, expired, and replayed tokens return the same 400 INVALID_VERIFICATION_TOKEN response.",
				RequestType:  "VerifyEmailInput",
				ResponseKind: swagger.KindObject, ResponseType: "VerifiedResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiEmailVerify },
		},
		{
			op: swagger.Operation{
				ID: "users.me", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users", Tag: "users", Auth: swagger.AuthBearer,
				Summary:      "Read the signed-in account",
				Description:  "Returns the account the credential names. No identifier appears in the path, so a caller cannot address somebody else's record by changing a segment.",
				ResponseKind: swagger.KindObject, ResponseType: "User",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiMe },
		},
		{
			op:      swagger.Operation{ID: "users.avatar.read", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/users/avatar", Tag: "users", Auth: swagger.AuthBearer, Summary: "Read current avatar settings", ResponseKind: swagger.KindObject, ResponseType: "AvatarSettings"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUserAvatar },
		},
		{
			op:      swagger.Operation{ID: "users.avatar.upload", Method: http.MethodPost, Scope: swagger.ScopeAPI, Path: "/users/avatar", Tag: "users", Auth: swagger.AuthBearer, Summary: "Upload current avatar", Description: "Uploads a supported raster image as multipart field file.", ResponseKind: swagger.KindObject, ResponseType: "AvatarSettings"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUserAvatar },
		},
		{
			op:      swagger.Operation{ID: "users.avatar.update", Method: http.MethodPatch, Scope: swagger.ScopeAPI, Path: "/users/avatar", Tag: "users", Auth: swagger.AuthBearer, Summary: "Select current avatar source", RequestType: "AvatarTypeInput", ResponseKind: swagger.KindObject, ResponseType: "AvatarSettings"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUserAvatar },
		},
		{
			op:      swagger.Operation{ID: "users.avatar.reset", Method: http.MethodDelete, Scope: swagger.ScopeAPI, Path: "/users/avatar", Tag: "users", Auth: swagger.AuthBearer, Summary: "Reset current avatar to Gravatar", ResponseKind: swagger.KindObject, ResponseType: "AvatarSettings"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUserAvatar },
		},
		{
			op: swagger.Operation{
				ID: "users.profile.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/users", Tag: "users", Auth: swagger.AuthBearer,
				Summary:     "Update the signed-in account",
				Description: "Writes the editable parts of the caller's own profile.",
				RequestType: "ProfileInput", ResponseKind: swagger.KindObject, ResponseType: "User",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateProfile },
		},
		{
			op: swagger.Operation{
				ID: "users.preferences", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/settings", Tag: "users", Auth: swagger.AuthBearer,
				Summary:      "Read preferences",
				Description:  "Returns the caller's privacy, notification, and presentation settings.",
				ResponseKind: swagger.KindObject, ResponseType: "Preferences",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPreferences },
		},
		{
			op: swagger.Operation{
				ID: "users.preferences.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/users/settings", Tag: "users", Auth: swagger.AuthBearer,
				Summary:     "Write preferences",
				Description: "Stores the caller's settings. The owner of the row is taken from the credential, never from the body.",
				RequestType: "PreferencesInput", ResponseKind: swagger.KindObject, ResponseType: "Preferences",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSavePreferences },
		},
		{
			op: swagger.Operation{
				ID: "users.security", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/security", Tag: "users", Auth: swagger.AuthBearer,
				Summary:      "Summarize authentication state",
				Description:  "Reports address verification, second-factor state, and how many sessions and tokens are live.",
				ResponseKind: swagger.KindObject, ResponseType: "SecurityOverview",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSecurity },
		},
		{
			op: swagger.Operation{
				ID: "users.password.change", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/security/password", Tag: "users", Auth: swagger.AuthSession,
				Summary:     "Change the password",
				Description: "Replaces the password after checking the current one. A token cannot reach this route, so a leaked token cannot take the account.",
				RequestType: "ChangePasswordInput", ResponseKind: swagger.KindObject, ResponseType: "UpdateResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiChangePassword },
		},
		{
			op: swagger.Operation{
				ID: "users.email.change", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/security/email", Tag: "users", Auth: swagger.AuthSession,
				Summary:     "Start email verification",
				Description: "Sends a verification message to an address. The address is not adopted until the code is redeemed.",
				RequestType: "EmailInput", ResponseKind: swagger.KindObject, ResponseType: "MailSentResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiStartEmailVerification },
		},
		{
			op: swagger.Operation{
				ID: "users.twofactor.start", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/security/2fa/start", Tag: "users", Auth: swagger.AuthSession,
				Summary:      "Begin second-factor enrollment",
				Description:  "Rechecks the current password and issues a TOTP seed. The seed is encrypted at rest; recovery keys are issued only after the authenticator code is verified.",
				RequestType:  "PasswordInput",
				ResponseKind: swagger.KindObject, ResponseType: "TwoFactorEnrollment",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiTwoFactorStart },
		},
		{
			op: swagger.Operation{
				ID: "users.twofactor.confirm", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/security/2fa/verify", Tag: "users", Auth: swagger.AuthSession,
				Summary:     "Confirm second-factor enrollment",
				Description: "Verifies the authenticator and returns ten one-time recovery keys. The factor remains pending until the keys are acknowledged.",
				RequestType: "TwoFactorVerifyInput", ResponseKind: swagger.KindObject, ResponseType: "RecoveryKeyEnrollment",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiTwoFactorConfirm },
		},
		{
			op: swagger.Operation{
				ID: "users.twofactor.acknowledge", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/security/recovery-keys/ack", Tag: "users", Auth: swagger.AuthSession,
				Summary:      "Acknowledge saved recovery keys",
				Description:  "Activates the verified pending second factor after ten recovery keys were issued; pending enrollment expires after 15 minutes.",
				RequestType:  "RecoveryKeysAckInput",
				ResponseKind: swagger.KindObject, ResponseType: "TwoFactorState",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiTwoFactorAcknowledge },
		},
		{
			op: swagger.Operation{
				ID: "users.twofactor.disable", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/security/2fa/disable", Tag: "users", Auth: swagger.AuthSession,
				Summary:     "Remove the second factor",
				Description: "Drops the stored seed and recovery codes after checking the account password.",
				RequestType: "PasswordInput", ResponseKind: swagger.KindObject, ResponseType: "TwoFactorState",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiTwoFactorDisable },
		},
		{
			op: swagger.Operation{
				ID: "users.recovery.regenerate", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/security/recovery/regenerate", Tag: "users", Auth: swagger.AuthSession,
				Summary:     "Regenerate recovery keys",
				Description: "Verifies the current password and active TOTP code, invalidates every prior recovery key, and returns the new keys once.",
				RequestType: "RecoveryKeysRegenerateInput", ResponseKind: swagger.KindObject, ResponseType: "RecoveryKeysResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRegenerateRecoveryKeys },
		},
		{
			op: swagger.Operation{
				ID: "users.passkeys", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/security/passkeys", Tag: "users", Auth: swagger.AuthSession,
				Summary: "List active passkeys", Description: "Lists the caller's active passkey names and timestamps without returning credential IDs or public-key material, using standard page/limit pagination.",
				Params:       []swagger.Param{{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."}},
				ResponseKind: swagger.KindObject, ResponseType: "PasskeyInfo", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListPasskeys },
		},
		{
			op: swagger.Operation{
				ID: "users.passkeys.registration.start", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/security/passkeys/registration/start", Tag: "users", Auth: swagger.AuthSession,
				Summary: "Start passkey registration", Description: "Rechecks the current password and issues origin-bound WebAuthn creation options and a five-minute, one-use challenge.",
				RequestType: "PasswordInput", ResponseKind: swagger.KindObject, ResponseType: "PasskeyRegistrationStart",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiStartPasskeyRegistration },
		},
		{
			op: swagger.Operation{
				ID: "users.passkeys.registration.complete", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/security/passkeys/registration/complete", Tag: "users", Auth: swagger.AuthSession,
				Summary: "Complete passkey registration", Description: "Validates the WebAuthn attestation and returns a fresh recovery-key set once; the passkey remains pending until acknowledgment.",
				RequestType: "PasskeyRegistrationCompleteInput", ResponseKind: swagger.KindObject, ResponseType: "RecoveryKeyEnrollment",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCompletePasskeyRegistration },
		},
		{
			op: swagger.Operation{
				ID: "users.passkeys.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/users/security/passkeys/{passkey_id}", Tag: "users", Auth: swagger.AuthSession,
				Summary: "Revoke a passkey", Description: "Removes one active passkey owned by the caller after verifying the current password.",
				SuccessStatus: http.StatusNoContent, ResponseKind: swagger.KindJSON,
				Params:      []swagger.Param{{Name: "passkey_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of one of the caller's passkeys."}},
				RequestType: "PasskeyRevokeInput",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeletePasskey },
		},
		{
			op: swagger.Operation{
				ID: "users.reauthenticate.passkey.challenge", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/reauthenticate/passkey/challenge", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Start reauthentication with a passkey", Description: "Issues a five-minute, one-use WebAuthn challenge bound to this account and exact session or token fingerprint.",
				ResponseKind: swagger.KindObject, ResponseType: "ReauthPasskeyChallenge",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReauthPasskeyChallenge },
		},
		{
			op: swagger.Operation{
				ID: "users.reauthenticate", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/reauthenticate", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Verify account identity", Description: "Checks the password and any required second factor, then issues a 15-minute proof bound to this exact session or token fingerprint.",
				RequestType: "ReauthenticationInput", ResponseKind: swagger.KindObject, ResponseType: "ReauthenticationResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReauthenticate },
		},
		{
			op: swagger.Operation{
				ID: "users.consents.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/consents", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Read account consent history", Description: "Returns the authenticated account's latest optional consent choices and append-only history.",
				ResponseKind: swagger.KindJSON,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGetUserConsents },
		},
		{
			op: swagger.Operation{
				ID: "users.consents.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/users/consents", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Append account consent choices", Description: "Appends preferences and/or analytics choices with the current server policy version; essential consent is always true and cannot be supplied.",
				RequestType: "UserConsentsInput", ResponseKind: swagger.KindJSON,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPatchUserConsents },
		},
		{
			op: swagger.Operation{
				ID: "users.consents.import", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/consents/import", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Import current browser consent choices", Description: "Validates and appends the current cookie snapshot as the authenticated user's assertion, not as proof of when the choice was made.",
				RequestType: "UserConsentImportInput", ResponseKind: swagger.KindJSON,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiImportUserConsents },
		},
		{
			op: swagger.Operation{
				ID: "users.data.export.request", Method: "POST", Scope: swagger.ScopeAPI,
				Class: "job",
				Path:  "/users/data/export", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Request a personal data export", Description: "Consumes a fresh identity proof and queues an export of the authenticated account's own data.",
				SuccessStatus: http.StatusAccepted, ResponseKind: swagger.KindObject, ResponseType: "PrivacyRequestAccepted",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRequestDataExport },
		},
		{
			op: swagger.Operation{
				ID: "users.data.export.download", Method: "GET", Scope: swagger.ScopeAPI,
				Class: "download",
				Path:  "/users/data/export/{export_id}", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Download a ready personal data export", Description: "Downloads the encrypted-at-rest export after decryption for its requesting account only.",
				Params:       []swagger.Param{{Name: "export_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}},
				ResponseKind: swagger.KindJSON, Binary: "application/json",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDownloadDataExport },
		},
		{
			op: swagger.Operation{
				ID: "users.data.request.status", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/data/requests/{request_id}", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Read personal data-request status", Description: "Returns only the authenticated caller's request status.",
				Params:       []swagger.Param{{Name: "request_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}},
				ResponseKind: swagger.KindObject, ResponseType: "PrivacyRequestStatus",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGetDataRequest },
		},
		{
			op: swagger.Operation{
				ID: "users.data.delete.request", Method: "POST", Scope: swagger.ScopeAPI,
				Class: "job",
				Path:  "/users/data/delete", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Request account deletion", Description: "Consumes a fresh identity proof and queues deletion after an explicit confirmation. Shared organization ownership must first be transferred.",
				SuccessStatus: http.StatusAccepted, RequestType: "PrivacyDeletionInput", ResponseKind: swagger.KindObject, ResponseType: "PrivacyRequestAccepted",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRequestDataDeletion },
		},
		{
			op: swagger.Operation{
				ID: "users.data.delete.cancel", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/data/delete/{request_id}/cancel", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Cancel queued account deletion", Description: "Consumes a fresh identity proof bound to the caller's current session or token and cancels only that caller's queued deletion request.",
				Params:       []swagger.Param{{Name: "request_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}},
				ResponseKind: swagger.KindObject, ResponseType: "PrivacyRequestStatus",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCancelDataDeletion },
		},
		{
			op: swagger.Operation{
				ID: "users.sessions", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/security/sessions", Tag: "users", Auth: swagger.AuthBearer,
				Summary:      "List sessions",
				Description:  "Lists the caller's live sessions using standard page/limit pagination. The stored session hash is absent, because it is half of a live credential.",
				Params:       []swagger.Param{{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."}},
				ResponseKind: swagger.KindObject, ResponseType: "SessionInfo", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSessions },
		},
		{
			op: swagger.Operation{
				ID: "users.sessions.revoke", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/users/security/sessions/{session_id}", Tag: "users", Auth: swagger.AuthBearer,
				Summary:      "End a session",
				Description:  "Ends one of the caller's own sessions. A session belonging to anybody else is reported as absent.",
				Params:       []swagger.Param{{Name: "session_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Opaque identifier of one of the caller's sessions."}},
				ResponseKind: swagger.KindObject, ResponseType: "RevokeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRevokeSession },
		},
		{
			op: swagger.Operation{
				ID: "users.notifications", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/notifications", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "List notifications", Description: "Lists the caller's notification history, newest first, using standard page/limit pagination; optional unread=true filters the result before paging.",
				Params:       []swagger.Param{{Name: "unread", In: swagger.ParamQuery, Kind: swagger.KindBool, Description: "Return only unread notifications."}, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."}},
				ResponseKind: swagger.KindObject, ResponseType: "Notification", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiNotifications },
		},
		{
			op: swagger.Operation{
				ID: "users.notifications.preferences", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/notifications/preferences", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Read notification preferences", Description: "Returns per-event notification channels with required security choices synthesized as enabled.",
				ResponseKind: swagger.KindObject, ResponseType: "UserNotificationPreferences",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUserNotificationPreferences },
		},
		{
			op: swagger.Operation{
				ID: "users.notifications.preferences.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/users/notifications/preferences", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Update notification preferences", Description: "Updates partial optional WebUI event choices for the caller; required security events cannot be disabled.",
				RequestType: "UserNotificationPreferencesInput", ResponseKind: swagger.KindObject, ResponseType: "UserNotificationPreferences",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUserNotificationPreferences },
		},
		{
			op: swagger.Operation{
				ID: "users.notifications.read", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/notifications/{notification_id}/read", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Mark notification read", Description: "Marks one of the caller's own notifications as read.",
				Params:       []swagger.Param{{Name: "notification_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Opaque notification identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "RevokeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiMarkNotificationRead },
		},
		{
			op: swagger.Operation{
				ID: "users.notifications.read_all", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/notifications/read-all", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Mark all notifications read", Description: "Marks every notification belonging to the caller as read.",
				ResponseKind: swagger.KindObject, ResponseType: "RevokeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiMarkAllNotificationsRead },
		},
		{
			op: swagger.Operation{
				ID: "users.notifications.clear", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/users/notifications", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Clear notifications", Description: "Deletes only the caller's notification-center records; audit events are retained.",
				ResponseKind: swagger.KindObject, ResponseType: "RevokeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiClearNotifications },
		},
		{
			op: swagger.Operation{
				ID: "users.notifications.ws", Method: "GET", Scope: swagger.ScopeAPI, SuccessStatus: http.StatusSwitchingProtocols,
				Path: "/users/notifications/ws", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Open notification channel", Description: "Upgrades to an owner-scoped WebSocket (HTTP 101) for live notifications. The connection uses the authenticated user token and accepts no subscription target.",
				ResponseKind: swagger.KindString, ResponseContentType: "text/plain", Internal: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiNotificationsWS },
		},
		{
			op: swagger.Operation{
				ID: "users.tokens", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/tokens", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary:      "List API tokens",
				Description:  "Lists the caller's tokens with display-only prefix and final-four metadata using standard page/limit pagination; the secret itself is stored as a SHA-256 hash.",
				Params:       []swagger.Param{{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."}},
				ResponseKind: swagger.KindObject, ResponseType: "Token", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListTokens },
		},
		{
			op: swagger.Operation{
				ID: "server.preferences.tokens", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/preferences/tokens", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary:      "List API tokens in Preferences",
				Description:  "Lists the authenticated user's API tokens from the canonical token preferences page route using standard page/limit pagination.",
				Params:       []swagger.Param{{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."}},
				ResponseKind: swagger.KindObject, ResponseType: "Token", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListTokens },
		},
		{
			op: swagger.Operation{
				ID: "users.tokens.issue", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/tokens", Tag: "tokens", Auth: swagger.AuthSession,
				Summary:     "Issue an API token",
				Description: "Creates a token scoped to the account, to one organization, or to one zone. The role is capped at the issuer's own, so a token can never exceed the member who made it.",
				RequestType: "TokenInput", ResponseKind: swagger.KindObject, ResponseType: "IssuedToken",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiIssueToken },
		},
		{
			op: swagger.Operation{
				ID: "users.tokens.get", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/tokens/{token_id}", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary:      "Read an API token record",
				Description:  "Reads one of the caller's own token records without returning any secret material.",
				Params:       []swagger.Param{{Name: "token_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of one of the caller's tokens."}},
				ResponseKind: swagger.KindObject, ResponseType: "Token",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGetToken },
		},
		{
			op: swagger.Operation{
				ID: "users.tokens.revoke", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/users/tokens/{token_id}", Tag: "tokens", Auth: swagger.AuthSession,
				Summary:      "Revoke an API token",
				Description:  "Revokes one of the caller's own tokens. A token belonging to anybody else is reported as absent.",
				Params:       []swagger.Param{{Name: "token_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of one of the caller's tokens."}},
				ResponseKind: swagger.KindObject, ResponseType: "RevokeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRevokeToken },
		},
		{
			op: swagger.Operation{
				ID: "users.tokens.rotate", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/tokens/{token_id}/rotate", Tag: "tokens", Auth: swagger.AuthSession,
				Summary: "Rotate an API token", Description: "Replaces the token secret while preserving its settings. The new secret is returned once.",
				Params:       []swagger.Param{{Name: "token_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of one of the caller's tokens."}},
				ResponseKind: swagger.KindObject, ResponseType: "IssuedToken",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRotateToken },
		},
		{
			op: swagger.Operation{
				ID: "users.invites.accept", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/users/invites/{code}", Tag: "orgs", Auth: swagger.AuthSession,
				Summary:      "Accept an invitation",
				Description:  "Joins the caller to an organization. It lives in the user scope because it acts on the caller, who is not yet a member of the organization named by the code.",
				Params:       []swagger.Param{{Name: "code", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Invitation code. Only its hash is stored."}},
				ResponseKind: swagger.KindObject, ResponseType: "Org",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiAcceptInvite },
		},
		{
			op: swagger.Operation{
				ID: "users.profile", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/{username}", Tag: "users", Auth: swagger.AuthNone,
				Summary:      "Read a public profile",
				Description:  "Serves a user's vanity profile filtered by that user's own privacy settings. A private profile is reported as absent, so the setting does not itself disclose that the account exists.",
				Params:       []swagger.Param{{Name: "username", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Vanity URL segment of the account."}},
				ResponseKind: swagger.KindObject, ResponseType: "PublicProfile",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUserProfile },
		},
		{
			op: swagger.Operation{
				ID: "orgs.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:      "List organizations",
				Description:  "Lists the organizations the caller belongs to, personal organization included, with standard page/limit pagination.",
				Params:       []swagger.Param{{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."}},
				ResponseKind: swagger.KindObject, ResponseType: "Org", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgs },
		},
		{
			op: swagger.Operation{
				ID: "orgs.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs", Tag: "orgs", Auth: swagger.AuthSession,
				Summary:     "Create an organization",
				Description: "Creates a shared organization subject to the creation mode in force. The caller becomes its owner.",
				RequestType: "CreateOrgInput", ResponseKind: swagger.KindObject, ResponseType: "Org",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateOrg },
		},
		{
			op:      swagger.Operation{ID: "orgs.avatar.read", Method: http.MethodGet, Scope: swagger.ScopeAPI, Path: "/orgs/{slug}/avatar", Tag: "orgs", Auth: swagger.AuthNone, Summary: "Read visible organization avatar settings", Params: []swagger.Param{{Name: "slug", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "AvatarSettings"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAvatar },
		},
		{
			op:      swagger.Operation{ID: "orgs.avatar.upload", Method: http.MethodPost, Scope: swagger.ScopeAPI, Path: "/orgs/{slug}/avatar", Tag: "orgs", Auth: swagger.AuthBearer, Summary: "Upload organization avatar", Params: []swagger.Param{{Name: "slug", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "AvatarSettings"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAvatar },
		},
		{
			op:      swagger.Operation{ID: "orgs.avatar.update", Method: http.MethodPatch, Scope: swagger.ScopeAPI, Path: "/orgs/{slug}/avatar", Tag: "orgs", Auth: swagger.AuthBearer, Summary: "Select organization avatar source", Params: []swagger.Param{{Name: "slug", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, RequestType: "AvatarTypeInput", ResponseKind: swagger.KindObject, ResponseType: "AvatarSettings"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAvatar },
		},
		{
			op:      swagger.Operation{ID: "orgs.avatar.reset", Method: http.MethodDelete, Scope: swagger.ScopeAPI, Path: "/orgs/{slug}/avatar", Tag: "orgs", Auth: swagger.AuthBearer, Summary: "Reset organization avatar to Gravatar", Params: []swagger.Param{{Name: "slug", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "AvatarSettings"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAvatar },
		},
		{
			op: swagger.Operation{
				ID: "orgs.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:      "Read an organization",
				Description:  "Returns an organization the caller belongs to, together with the role and permissions they hold in it.",
				Params:       []swagger.Param{slugParam},
				ResponseKind: swagger.KindObject, ResponseType: "OrgAccess",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrg },
		},
		{
			op: swagger.Operation{
				ID: "orgs.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:     "Update an organization profile",
				Description: "Writes the organization's display fields. Requires a role carrying the settings permission.",
				Params:      []swagger.Param{slugParam},
				RequestType: "OrgProfileInput", ResponseKind: swagger.KindObject, ResponseType: "Org",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateOrg },
		},
		{
			op: swagger.Operation{
				ID: "orgs.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:      "Delete an organization",
				Description:  "Deletes a shared organization. A personal organization cannot be deleted, because the account it belongs to would be left with nowhere to hold its zones.",
				Params:       []swagger.Param{slugParam},
				ResponseKind: swagger.KindObject, ResponseType: "DeleteResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteOrg },
		},
		{
			op: swagger.Operation{
				ID: "orgs.settings", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/settings", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:      "Read organization settings",
				Description:  "Returns the editable profile together with whether the caller's role may change it.",
				Params:       []swagger.Param{slugParam},
				ResponseKind: swagger.KindObject, ResponseType: "OrgSettings",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgSettings },
		},
		{
			op: swagger.Operation{
				ID: "orgs.settings.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/settings", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:     "Write organization settings",
				Description: "Changes whether the organization's profile is public.",
				Params:      []swagger.Param{slugParam},
				RequestType: "OrgVisibilityInput", ResponseKind: swagger.KindObject, ResponseType: "VisibilityResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateOrgSettings },
		},
		{
			op: swagger.Operation{
				ID: "orgs.transfer", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/transfer", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:     "Transfer ownership",
				Description: "Moves the owner role to another existing member. Only the current owner may do it, and the change is written to the audit log.",
				Params:      []swagger.Param{slugParam},
				RequestType: "TransferOrgInput", ResponseKind: swagger.KindObject, ResponseType: "TransferResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiTransferOrg },
		},
		{
			op: swagger.Operation{
				ID: "orgs.members", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/members", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:      "List members",
				Description:  "Lists the accounts belonging to the organization and the role each holds using standard page/limit pagination.",
				Params:       []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}},
				ResponseKind: swagger.KindObject, ResponseType: "Member", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiMembers },
		},
		{
			op: swagger.Operation{
				ID: "orgs.members.role", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/members/{member_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:     "Change a member's role",
				Description: "Sets the role of one member. The new role can never exceed the actor's own, and the change is written to the audit log.",
				Params:      []swagger.Param{slugParam, memberParam},
				RequestType: "MemberRoleInput", ResponseKind: swagger.KindObject, ResponseType: "MemberRoleResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSetMemberRole },
		},
		{
			op: swagger.Operation{
				ID: "orgs.members.remove", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/members/{member_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:      "Remove a member",
				Description:  "Withdraws a membership. Every token that member holds against this organization is revoked with it, so leaving the organization also leaves nothing behind that could still reach it.",
				Params:       []swagger.Param{slugParam, memberParam},
				ResponseKind: swagger.KindObject, ResponseType: "RemoveResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRemoveMember },
		},
		{
			op: swagger.Operation{
				ID: "orgs.invites", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/invites", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:      "List invitations",
				Description:  "Lists pending invitations into the organization with standard page/limit pagination. Their codes are absent, because only the hashes are stored.",
				Params:       []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}},
				ResponseKind: swagger.KindObject, ResponseType: "Invite", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListInvites },
		},
		{
			op: swagger.Operation{
				ID: "orgs.invites.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/invites", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:     "Issue an invitation",
				Description: "Creates an invitation code granting a role no higher than the issuer's own. The code is returned once and stored only as a hash.",
				Params:      []swagger.Param{slugParam},
				RequestType: "CreateInviteInput", ResponseKind: swagger.KindObject, ResponseType: "IssuedInvite",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateInvite },
		},
		{
			op: swagger.Operation{
				ID: "orgs.invites.revoke", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/invites/{invite_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:      "Revoke an invitation",
				Description:  "Stops a pending invitation from being redeemable.",
				Params:       []swagger.Param{slugParam, {Name: "invite_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of an invitation into that organization."}},
				ResponseKind: swagger.KindObject, ResponseType: "RevokeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRevokeInvite },
		},
		{
			op: swagger.Operation{
				ID: "orgs.audit", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/audit", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:     "Read the audit log",
				Description: "Lists recorded changes inside the organization, newest first, using standard page/limit pagination. Membership and role changes always appear here.",
				Params: []swagger.Param{
					slugParam,
					{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."},
					{Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."},
				},
				ResponseKind: swagger.KindObject, ResponseType: "AuditEntry", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAudit },
		},
		{
			op: swagger.Operation{
				ID: "orgs.tokens", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/tokens", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary:      "List organization tokens",
				Description:  "Lists the tokens issued against this organization by any member with standard page/limit pagination.",
				Params:       []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}},
				ResponseKind: swagger.KindObject, ResponseType: "Token", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgTokens },
		},
		{
			op: swagger.Operation{
				ID: "orgs.tokens.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/tokens", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary: "Create an organization token", Description: "Issues a token scoped to the organization and returns its secret once.",
				Params: []swagger.Param{slugParam}, RequestType: "OrgTokenCreateInput", ResponseKind: swagger.KindObject,
				ResponseType: "OrgTokenCreateResult", SuccessStatus: http.StatusCreated,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateOrgToken },
		},
		{
			op: swagger.Operation{
				ID: "orgs.tokens.get", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/tokens/{token_id}", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary: "Read an organization token", Description: "Returns metadata for one token issued against this organization, without its secret.",
				Params:       []swagger.Param{slugParam, {Name: "token_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}},
				ResponseKind: swagger.KindObject, ResponseType: "Token",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGetOrgToken },
		},
		{
			op: swagger.Operation{
				ID: "orgs.tokens.rotate", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/tokens/{token_id}/rotate", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary: "Rotate an organization token", Description: "Replaces the secret in place and returns the new secret once.",
				Params:       []swagger.Param{slugParam, {Name: "token_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}},
				ResponseKind: swagger.KindObject, ResponseType: "IssuedToken",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRotateOrgToken },
		},
		{
			op: swagger.Operation{
				ID: "orgs.tokens.revoke", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/tokens/{token_id}", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary:      "Revoke an organization token",
				Description:  "Revokes a token issued against this organization. Requires a role carrying the token permission.",
				Params:       []swagger.Param{slugParam, {Name: "token_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of a token issued against that organization."}},
				ResponseKind: swagger.KindObject, ResponseType: "RevokeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRevokeOrgToken },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "List organization zones", Description: "Lists zones visible to an organization member using standard page/limit pagination.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "Zone", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListZones },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Create a DNS zone", Description: "Creates an inactive zone and returns a one-time TXT ownership challenge.",
				Params: []swagger.Param{slugParam}, RequestType: "ZoneInput", ResponseKind: swagger.KindObject, ResponseType: "CreatedZone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateZone },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Read a DNS zone", Description: "Returns one zone scoped to the organization.",
				Params: []swagger.Param{slugParam, zoneParam}, ResponseKind: swagger.KindObject, ResponseType: "Zone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadZone },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.history.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/history", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "List zone history", Description: "Lists immutable zone snapshots newest first for an organization member using standard page/limit pagination.",
				Params: []swagger.Param{slugParam, zoneParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "ZoneVersion", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListZoneHistory },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.history.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/history/{version_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Read zone version", Description: "Returns one organization-scoped snapshot and its diff.",
				Params:       []swagger.Param{slugParam, zoneParam, {Name: "version_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric version identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "ZoneVersion"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadZoneVersion },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.history.restore", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/history/{version_id}/restore", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Restore zone version", Description: "Restores saved zone content as a new version; restricted to organization Owners and Admins.",
				Params:       []swagger.Param{slugParam, zoneParam, {Name: "version_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric version identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "Zone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRestoreZoneVersion },
		},
		{
			op: swagger.Operation{ID: "orgs.ddns.hosts.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/ddns/hosts", Tag: "ddns", Auth: swagger.AuthBearer,
				Summary: "Create a dynamic DNS host", Description: "Registers a hostname beneath an active operator-designated parent zone, optionally with an MX record and a separately named CNAME alias, and returns its update credential once.",
				Params: []swagger.Param{slugParam}, RequestType: "DDNSHostCreateInput", ResponseKind: swagger.KindObject, ResponseType: "DDNSHostCreated"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateDDNSHost },
		},
		{
			op: swagger.Operation{ID: "orgs.ddns.hosts.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/ddns/hosts", Tag: "ddns", Auth: swagger.AuthBearer,
				Summary: "List dynamic DNS hosts", Description: "Lists host metadata for members of the organization.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "DDNSHost", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListDDNSHosts },
		},
		{
			op: swagger.Operation{ID: "orgs.ddns.hosts.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/ddns/hosts/{host_id}", Tag: "ddns", Auth: swagger.AuthBearer,
				Summary: "Read a dynamic DNS host", Description: "Returns host metadata and up to 100 recent update history entries.",
				Params:       []swagger.Param{slugParam, {Name: "host_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric dynamic DNS host identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "DDNSHostDetails"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadDDNSHost },
		},
		{
			op: swagger.Operation{ID: "orgs.ddns.hosts.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/ddns/hosts/{host_id}", Tag: "ddns", Auth: swagger.AuthBearer,
				Summary: "Update dynamic DNS host settings", Description: "Changes parking settings, the optional MX record, or the separately named CNAME alias; requires Editor, Admin, or Owner role.",
				Params:      []swagger.Param{slugParam, {Name: "host_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric dynamic DNS host identifier."}},
				RequestType: "DDNSHostPatch", ResponseKind: swagger.KindObject, ResponseType: "DDNSHost"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateDDNSHost },
		},
		{
			op: swagger.Operation{ID: "orgs.ddns.hosts.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/ddns/hosts/{host_id}", Tag: "ddns", Auth: swagger.AuthBearer,
				Summary: "Delete a dynamic DNS host", Description: "Removes the host, its update credential, and its managed records; restricted to organization Admins and Owners.",
				Params:       []swagger.Param{slugParam, {Name: "host_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric dynamic DNS host identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteDDNSHost },
		},
		{
			op: swagger.Operation{ID: "orgs.tsig.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/tsig", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "List TSIG key metadata", Description: "Lists organization TSIG keys without shared secrets.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "TSIGKey", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListTSIGKeys },
		},
		{
			op: swagger.Operation{ID: "orgs.tsig.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/tsig", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Create a TSIG key", Description: "Generates a scoped TSIG key and returns its shared secret once.",
				Params: []swagger.Param{slugParam}, RequestType: "TSIGKeyInput", ResponseKind: swagger.KindObject, ResponseType: "TSIGKeyCreated"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateTSIGKey },
		},
		{
			op: swagger.Operation{ID: "orgs.tsig.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/tsig/{key_id}", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Read TSIG key metadata", Description: "Reads one organization key without its shared secret.",
				Params:       []swagger.Param{slugParam, {Name: "key_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric key identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "TSIGKey"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadTSIGKey },
		},
		{
			op: swagger.Operation{ID: "orgs.tsig.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/tsig/{key_id}", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Update TSIG key", Description: "Changes organization-scoped grants or lifecycle state.",
				Params:      []swagger.Param{slugParam, {Name: "key_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric key identifier."}},
				RequestType: "TSIGKeyPatchInput", ResponseKind: swagger.KindObject, ResponseType: "TSIGKey"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateTSIGKey },
		},
		{
			op: swagger.Operation{ID: "orgs.tsig.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/tsig/{key_id}", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Revoke TSIG key", Description: "Revokes one organization key and removes its encrypted secret.",
				Params:       []swagger.Param{slugParam, {Name: "key_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric key identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "TSIGRevokedResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteTSIGKey },
		},
		{
			op: swagger.Operation{ID: "orgs.gss_tsig.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/gss-tsig", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "List GSS-TSIG identity metadata", Description: "Lists organization Kerberos principals and update grants without exposing Kerberos credentials.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "GSSTSIGIdentity", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListGSSTSIGIdentities },
		},
		{
			op: swagger.Operation{ID: "orgs.gss_tsig.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/gss-tsig", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Create a GSS-TSIG identity", Description: "Maps a Kerberos principal to organization-scoped DNS update grants.",
				Params: []swagger.Param{slugParam}, RequestType: "GSSTSIGIdentityInput", ResponseKind: swagger.KindObject, ResponseType: "GSSTSIGIdentity"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateGSSTSIGIdentity },
		},
		{
			op: swagger.Operation{ID: "orgs.gss_tsig.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/gss-tsig/{identity_id}", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Read GSS-TSIG identity metadata", Description: "Reads one organization-owned Kerberos principal and its update grants.",
				Params:       []swagger.Param{slugParam, {Name: "identity_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric identity identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "GSSTSIGIdentity"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadGSSTSIGIdentity },
		},
		{
			op: swagger.Operation{ID: "orgs.gss_tsig.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/gss-tsig/{identity_id}", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Update GSS-TSIG identity", Description: "Changes the Kerberos realm, update grants, or enabled state.",
				Params:      []swagger.Param{slugParam, {Name: "identity_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric identity identifier."}},
				RequestType: "GSSTSIGIdentityPatchInput", ResponseKind: swagger.KindObject, ResponseType: "GSSTSIGIdentity"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateGSSTSIGIdentity },
		},
		{
			op: swagger.Operation{ID: "orgs.gss_tsig.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/gss-tsig/{identity_id}", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Revoke GSS-TSIG identity", Description: "Disables one organization Kerberos principal and retains its audit history.",
				Params:       []swagger.Param{slugParam, {Name: "identity_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric identity identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "GSSTSIGRevokedResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteGSSTSIGIdentity },
		},
		{
			op: swagger.Operation{ID: "orgs.sig0.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/sig0", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "List SIG(0) identities", Description: "Lists organization public KEY registrations and update grants.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "SIG0Identity", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListSIG0Identities },
		},
		{
			op: swagger.Operation{ID: "orgs.sig0.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/sig0", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Register SIG(0) identity", Description: "Registers a public KEY RR and organization-scoped DNS UPDATE grants.",
				Params: []swagger.Param{slugParam}, RequestType: "SIG0IdentityInput", ResponseKind: swagger.KindObject, ResponseType: "SIG0Identity"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateSIG0Identity },
		},
		{
			op: swagger.Operation{ID: "orgs.sig0.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/sig0/{identity_id}", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Read SIG(0) identity", Description: "Reads one organization-owned public KEY registration and its grants.",
				Params:       []swagger.Param{slugParam, {Name: "identity_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric identity identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "SIG0Identity"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadSIG0Identity },
		},
		{
			op: swagger.Operation{ID: "orgs.sig0.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/sig0/{identity_id}", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Update SIG(0) identity", Description: "Changes its public KEY record, update grants, or lifecycle state.",
				Params:      []swagger.Param{slugParam, {Name: "identity_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric identity identifier."}},
				RequestType: "SIG0IdentityPatchInput", ResponseKind: swagger.KindObject, ResponseType: "SIG0Identity"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateSIG0Identity },
		},
		{
			op: swagger.Operation{ID: "orgs.sig0.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/keys/sig0/{identity_id}", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Revoke SIG(0) identity", Description: "Disables one public KEY registration and retains its audit history.",
				Params:       []swagger.Param{slugParam, {Name: "identity_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Numeric identity identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "SIG0RevokedResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteSIG0Identity },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.dnssec.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/dnssec", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Read zone DNSSEC status", Description: "Returns DNSSEC settings and public key metadata.",
				Params: []swagger.Param{slugParam, zoneParam}, ResponseKind: swagger.KindObject, ResponseType: "DNSSECStatus"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDNSSECStatus },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.dnssec.keys.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/dnssec/keys", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "List public DNSSEC keys", Description: "Returns public key metadata and lifecycle state.",
				Params: []swagger.Param{slugParam, zoneParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "DNSSECKey", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListDNSSECKeys },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.dnssec.keys.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/dnssec/keys", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Generate a DNSSEC key", Description: "Generates and encrypts a signing key for an active zone.",
				Params: []swagger.Param{slugParam, zoneParam}, RequestType: "DNSSECKeyInput", ResponseKind: swagger.KindObject, ResponseType: "DNSSECKey"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGenerateDNSSECKey },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.dnssec.keys.rotate", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/dnssec/keys/{key_id}/rotate", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Start DNSSEC key rotation", Description: "Prepublishes a same-role, same-algorithm replacement and returns its public metadata and DS record while the selected key remains active.",
				Params:       []swagger.Param{slugParam, zoneParam, {Name: "key_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "The active key to rotate."}},
				ResponseKind: swagger.KindObject, ResponseType: "DNSSECKeyRotation"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRotateDNSSECKey },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.dnssec.rollovers.schedule", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/dnssec/rollovers", Tag: "dnssec", Auth: swagger.AuthBearer,
				Summary: "Schedule a DNSSEC key rollover", Description: "Starts an audited rollover for the selected active key by prepublishing a same-role, same-algorithm replacement; the response reports pending status and public DS metadata.",
				Params: []swagger.Param{slugParam, zoneParam}, RequestType: "DNSSECRolloverInput", ResponseKind: swagger.KindObject, ResponseType: "DNSSECKeyRotation"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiScheduleDNSSECRollover },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.transfers.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/transfers", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Read zone transfer status", Description: "Reports supported transfer capabilities and recent organization-scoped transfer notifications.",
				Params: []swagger.Param{slugParam, zoneParam}, ResponseKind: swagger.KindObject, ResponseType: "ZoneTransferStatus"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgZoneTransfers },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.transfers.notify", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/transfers/notify", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Notify zone secondaries", Description: "Sends TSIG-authorized DNS NOTIFY messages for an active primary zone.",
				Params: []swagger.Param{slugParam, zoneParam}, ResponseKind: swagger.KindObject, ResponseType: "ZoneTransferNotifyResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiNotifyOrgZoneTransfers },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.query_log", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/query-log", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Read zone query summaries", Description: "Returns unexpired query events only for a zone in the caller's organization. Stored client IPs are anonymized. Supports exact name, type, response code, transport, RFC3339 time range, and standard page/limit pagination.",
				Params: []swagger.Param{slugParam, zoneParam,
					{Name: "qname", In: swagger.ParamQuery, Kind: swagger.KindString, Description: "Exact DNS name; normalized to lowercase with a trailing dot."},
					{Name: "qtype", In: swagger.ParamQuery, Kind: swagger.KindString, Description: "Exact DNS query type, case-insensitive."},
					{Name: "rcode", In: swagger.ParamQuery, Kind: swagger.KindString, Description: "Exact DNS response code, case-insensitive."},
					{Name: "transport", In: swagger.ParamQuery, Kind: swagger.KindString, Description: "Exact DNS transport, case-insensitive."},
					{Name: "since", In: swagger.ParamQuery, Kind: swagger.KindTime, Description: "Inclusive RFC3339 lower timestamp bound."},
					{Name: "until", In: swagger.ParamQuery, Kind: swagger.KindTime, Description: "Exclusive RFC3339 upper timestamp bound."},
					{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."},
					{Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."}},
				ResponseKind: swagger.KindObject, ResponseType: "QueryLog", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiZoneQueryLogs },
		},
		{
			op: swagger.Operation{ID: "orgs.analytics", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/analytics", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read organization DNS analytics", Description: "Returns retained query counts and average latency for the organization, optionally bounded by an RFC3339 time range.",
				Params: []swagger.Param{slugParam,
					{Name: "since", In: swagger.ParamQuery, Kind: swagger.KindTime, Description: "Inclusive RFC3339 lower timestamp bound."},
					{Name: "until", In: swagger.ParamQuery, Kind: swagger.KindTime, Description: "Exclusive RFC3339 upper timestamp bound."}},
				ResponseKind: swagger.KindObject, ResponseType: "OrgQueryAnalytics"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrganizationAnalytics },
		},
		{
			op: swagger.Operation{ID: "orgs.security.sessions.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/security/sessions", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List organization sessions", Description: "Lists active sessions for organization members. Owner and admin only; session identifiers are short opaque values and credentials are never returned.",
				Params: []swagger.Param{slugParam,
					{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."},
					{Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 25 and maximum 100."}},
				ResponseKind: swagger.KindObject, ResponseType: "OrgSession", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgSessions },
		},
		{
			op: swagger.Operation{ID: "orgs.security.sessions.revoke", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/security/sessions/{session_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "End an organization session", Description: "Ends an active member session. Owner and admin only; an admin cannot end an owner's session.",
				Params:       []swagger.Param{slugParam, {Name: "session_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Short opaque session identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "OrgSessionDeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRevokeOrgSession },
		},
		{
			op: swagger.Operation{ID: "orgs.zone_templates.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zone-templates", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "List zone templates", Description: "Lists reusable templates owned by the organization.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "ZoneTemplate", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListZoneTemplates },
		},
		{
			op: swagger.Operation{ID: "orgs.zone_templates.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zone-templates", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Create zone template", Description: "Creates an organization-owned zone blueprint.",
				Params: []swagger.Param{slugParam}, RequestType: "ZoneTemplateInput", ResponseKind: swagger.KindObject, ResponseType: "ZoneTemplate"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateZoneTemplate },
		},
		{
			op: swagger.Operation{ID: "orgs.zone_templates.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zone-templates/{template_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Read zone template", Description: "Reads a blueprint owned by the organization.",
				Params:       []swagger.Param{slugParam, {Name: "template_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Template identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "ZoneTemplate"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadZoneTemplate },
		},
		{
			op: swagger.Operation{ID: "orgs.zone_templates.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zone-templates/{template_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Update zone template", Description: "Replaces supplied blueprint fields for an organization-owned template.",
				Params:      []swagger.Param{slugParam, {Name: "template_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Template identifier."}},
				RequestType: "ZoneTemplatePatchInput", ResponseKind: swagger.KindObject, ResponseType: "ZoneTemplate"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateZoneTemplate },
		},
		{
			op: swagger.Operation{ID: "orgs.zone_templates.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zone-templates/{template_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Delete zone template", Description: "Deletes a template owned by the organization.",
				Params:       []swagger.Param{slugParam, {Name: "template_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Template identifier."}},
				ResponseKind: swagger.KindObject, ResponseType: "ZoneTemplateDeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteZoneTemplate },
		},
		{
			op: swagger.Operation{ID: "orgs.git_sync.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/git-sync", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read organization Git sync state", Description: "Returns push-only zone synchronization state without credentials.",
				Params: []swagger.Param{slugParam}, ResponseKind: swagger.KindObject, ResponseType: "OrgGitSync"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGetOrgGitSync },
		},
		{
			op: swagger.Operation{ID: "orgs.git_sync.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/git-sync", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Configure organization Git sync", Description: "Stores remote and credential settings; credential material is never returned.",
				Params: []swagger.Param{slugParam}, RequestType: "OrgGitSyncPatch", ResponseKind: swagger.KindObject, ResponseType: "OrgGitSync"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPatchOrgGitSync },
		},
		{
			op: swagger.Operation{ID: "orgs.git_sync.push", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/git-sync/push", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Push organization zones to Git", Description: "Publishes active zone snapshots as BIND files to the configured escrow remote.",
				Params: []swagger.Param{slugParam}, ResponseKind: swagger.KindObject, ResponseType: "OrgGitPushResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPushOrgGitSync },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List organization agents", Description: "Lists agent health and assignments for the organization.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "OrgAgent", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgents },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Enroll organization agent", Description: "Creates a scoped agent enrollment and returns its credential once.",
				Params: []swagger.Param{slugParam}, RequestType: "OrgAgentInput", ResponseKind: swagger.KindObject, ResponseType: "OrgAgentCreated"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgents },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.register", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents/register", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Register organization agent", Description: "Consumes the matching pending organization agent credential once and returns the server signing key.",
				Params: []swagger.Param{slugParam}, RequestType: "AgentRegistrationInput", ResponseKind: swagger.KindObject, ResponseType: "AgentRegistrationResponse"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRegisterOrgAgent },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.heartbeat", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents/heartbeat", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Report organization agent liveness", Description: "Updates liveness for the organization agent authenticated by its own credential.",
				Params: []swagger.Param{slugParam}, RequestType: "AgentHeartbeatInput", ResponseKind: swagger.KindObject, ResponseType: "AgentHeartbeatResponse"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgentHeartbeat },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.report", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents/report", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Submit organization agent metrics", Description: "Stores metrics only for the organization agent authenticated by its own credential.",
				Params: []swagger.Param{slugParam}, RequestType: "AgentReportInput", ResponseKind: swagger.KindObject, ResponseType: "AgentReportResponse"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgentReport },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.policy", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents/policy", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Poll organization agent instructions", Description: "Returns signed instructions after the requested sequence for the authenticated agent.",
				Params: []swagger.Param{slugParam, {Name: "after_seq", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Return instructions after this sequence."}}, ResponseKind: swagger.KindObject, ResponseType: "AgentInstruction", ResponseList: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgentPolicy },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents/{agent_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read organization agent", Description: "Reads agent health and assigned zones and policies within the organization.",
				Params: []swagger.Param{slugParam, {Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OrgAgent"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgent },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.metrics", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents/{agent_id}/metrics", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read organization agent metrics", Description: "Returns bounded metric history for an agent owned by the organization.",
				Params: []swagger.Param{slugParam, {Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Maximum number of samples (1-1000)."}}, ResponseKind: swagger.KindObject, ResponseType: "AgentMetricsResponse"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgentMetrics },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.token.rotate", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents/{agent_id}/token", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Rotate organization agent credential", Description: "Revokes the current agent credential and returns its replacement once.",
				Params: []swagger.Param{slugParam, {Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OrgAgentTokenResponse"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgentToken },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents/{agent_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Update organization agent assignments", Description: "Changes agent name, tags, and org-owned zone and policy assignments.",
				Params: []swagger.Param{slugParam, {Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, RequestType: "OrgAgentPatch", ResponseKind: swagger.KindObject, ResponseType: "OrgAgent"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgent },
		},
		{
			op: swagger.Operation{ID: "orgs.agents.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/agents/{agent_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Revoke organization agent", Description: "Removes the scoped agent enrollment and credential.",
				Params: []swagger.Param{slugParam, {Name: "agent_id", In: swagger.ParamPath, Kind: swagger.KindString, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAgent },
		},
		{
			op: swagger.Operation{ID: "orgs.policies.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/policies", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List organization DNS policies", Description: "Lists DNS policies owned by the organization.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDNSPolicy", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgDNSPolicies },
		},
		{
			op: swagger.Operation{ID: "orgs.policies.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/policies", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Create organization DNS policy", Description: "Creates a DNS policy with rules and scope for the organization.",
				Params: []swagger.Param{slugParam}, RequestType: "OrgDNSPolicyInput", ResponseKind: swagger.KindObject, ResponseType: "OrgDNSPolicy"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateOrgDNSPolicy },
		},
		{
			op: swagger.Operation{ID: "orgs.policies.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/policies/{policy_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read organization DNS policy", Description: "Reads one DNS policy within the organization.",
				Params: []swagger.Param{slugParam, {Name: "policy_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDNSPolicy"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadOrgDNSPolicy },
		},
		{
			op: swagger.Operation{ID: "orgs.policies.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/policies/{policy_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Update organization DNS policy", Description: "Changes policy metadata, rules, or scope.",
				Params: []swagger.Param{slugParam, {Name: "policy_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, RequestType: "OrgDNSPolicyPatch", ResponseKind: swagger.KindObject, ResponseType: "OrgDNSPolicy"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateOrgDNSPolicy },
		},
		{
			op: swagger.Operation{ID: "orgs.policies.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/policies/{policy_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Delete organization DNS policy", Description: "Deletes one DNS policy within the organization.",
				Params: []swagger.Param{slugParam, {Name: "policy_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteOrgDNSPolicy },
		},
		{
			op: swagger.Operation{ID: "orgs.boot_profiles.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/boot-profiles", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List organization boot profiles", Description: "Lists profiles and safe metadata for their published assets.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "OrgBootProfile", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgBootProfiles },
		},
		{
			op: swagger.Operation{ID: "orgs.boot_profiles.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/boot-profiles", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Create organization boot profile", Description: "Creates a profile only from an instance-published, verified asset.",
				Params: []swagger.Param{slugParam}, RequestType: "OrgBootProfileInput", ResponseKind: swagger.KindObject, ResponseType: "OrgBootProfile"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateOrgBootProfile },
		},
		{
			op: swagger.Operation{ID: "orgs.boot_profiles.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/boot-profiles/{profile_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read organization boot profile", Description: "Returns one organization profile and safe published asset metadata.",
				Params: []swagger.Param{slugParam, {Name: "profile_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OrgBootProfile"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgBootProfile },
		},
		{
			op: swagger.Operation{ID: "orgs.boot_profiles.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/boot-profiles/{profile_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Update organization boot profile", Description: "Changes selected profile fields after validating its published asset.",
				Params: []swagger.Param{slugParam, {Name: "profile_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, RequestType: "OrgBootProfilePatch", ResponseKind: swagger.KindObject, ResponseType: "OrgBootProfile"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgBootProfile },
		},
		{
			op: swagger.Operation{ID: "orgs.boot_profiles.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/boot-profiles/{profile_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Delete organization boot profile", Description: "Removes a profile only when no DHCP scope references it.",
				Params: []swagger.Param{slugParam, {Name: "profile_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgBootProfile },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.scopes.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/scopes", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List organization DHCP scopes", Description: "Lists the caller's organization-owned DHCPv4/v6 scopes with bounded pagination.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDHCPScope", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgDHCPScope },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.scopes.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/scopes", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Create an organization DHCP scope", Description: "Creates a validated DHCPv4/v6 scope and its relay, options, DNS-update policy, and optional boot profile.",
				Params: []swagger.Param{slugParam}, RequestType: "OrgDHCPScopeInput", ResponseKind: swagger.KindObject, ResponseType: "OrgDHCPScope"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateOrgDHCPScope },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.scopes.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/scopes/{scope_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read an organization DHCP scope", Description: "Reads one scope and its effective client and boot options.",
				Params: []swagger.Param{slugParam, {Name: "scope_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDHCPScope"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadOrgDHCPScope },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.scopes.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/scopes/{scope_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Update an organization DHCP scope", Description: "Updates pool, relay, client options, DNS-update policy, or boot-profile settings.",
				Params: []swagger.Param{slugParam, {Name: "scope_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, RequestType: "OrgDHCPScopePatch", ResponseKind: swagger.KindObject, ResponseType: "OrgDHCPScope"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateOrgDHCPScope },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.scopes.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/scopes/{scope_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Delete an organization DHCP scope", Description: "Disables and removes a scope only when active-lease safeguards allow it.",
				Params: []swagger.Param{slugParam, {Name: "scope_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteOrgDHCPScope },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.reservations.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/scopes/{scope_id}/reservations", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List DHCP reservations", Description: "Lists client match criteria and reserved addresses for one authorized scope.",
				Params: []swagger.Param{slugParam, {Name: "scope_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDHCPReservation", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgDHCPReservations },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.reservations.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/scopes/{scope_id}/reservations", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Create a DHCP reservation", Description: "Creates a reservation from a validated client identifier, in-scope address, and optional settings.",
				Params: []swagger.Param{slugParam, {Name: "scope_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, RequestType: "OrgDHCPReservationInput", ResponseKind: swagger.KindObject, ResponseType: "OrgDHCPReservation"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateOrgDHCPReservation },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.reservations.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/scopes/{scope_id}/reservations/{reservation_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Update a DHCP reservation", Description: "Updates a reservation within the caller's organization and scope.",
				Params: []swagger.Param{slugParam, {Name: "scope_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}, {Name: "reservation_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, RequestType: "OrgDHCPReservationPatch", ResponseKind: swagger.KindObject, ResponseType: "OrgDHCPReservation"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateOrgDHCPReservation },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.reservations.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/scopes/{scope_id}/reservations/{reservation_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Delete a DHCP reservation", Description: "Removes a reservation only within the caller's organization and scope.",
				Params: []swagger.Param{slugParam, {Name: "scope_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}, {Name: "reservation_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteOrgDHCPReservation },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.leases.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/leases", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List organization DHCP leases", Description: "Lists only the caller's organization leases with bounded pagination, scope, and state filters.",
				Params: []swagger.Param{slugParam, {Name: "scope_id", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "state", In: swagger.ParamQuery, Kind: swagger.KindString}, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDHCPLease", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgDHCPLeases },
		},
		{
			op: swagger.Operation{ID: "orgs.dhcp.leases.release", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/dhcp/leases/{lease_id}/release", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Release an organization DHCP lease", Description: "Releases a lease and applies the configured DNS cleanup behavior.",
				Params: []swagger.Param{slugParam, {Name: "lease_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDHCPLease"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReleaseOrgDHCPLease },
		},
		{
			op: swagger.Operation{ID: "orgs.blocklists.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/blocklists", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List organization blocklists", Description: "Lists subscribed blocklist feeds and their status for the organization.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "OrgBlocklist", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgBlocklists },
		},
		{
			op: swagger.Operation{ID: "orgs.blocklists.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/blocklists", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Subscribe to organization blocklist", Description: "Adds a validated HTTPS blocklist feed with its format and policy scope.",
				Params: []swagger.Param{slugParam}, RequestType: "OrgBlocklistInput", ResponseKind: swagger.KindObject, ResponseType: "OrgBlocklist"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgBlocklists },
		},
		{
			op: swagger.Operation{ID: "orgs.blocklists.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/blocklists/{list_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read organization blocklist", Description: "Reads feed status and entry counts scoped to the organization.",
				Params: []swagger.Param{slugParam, {Name: "list_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OrgBlocklist"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgBlocklist },
		},
		{
			op: swagger.Operation{ID: "orgs.blocklists.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/blocklists/{list_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Update organization blocklist", Description: "Changes a feed URL, format, policy scope, or enabled state.",
				Params: []swagger.Param{slugParam, {Name: "list_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, RequestType: "OrgBlocklistPatch", ResponseKind: swagger.KindObject, ResponseType: "OrgBlocklist"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgBlocklist },
		},
		{
			op: swagger.Operation{ID: "orgs.blocklists.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/blocklists/{list_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Unsubscribe from organization blocklist", Description: "Removes the feed subscription scoped to the organization.",
				Params: []swagger.Param{slugParam, {Name: "list_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgBlocklist },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zones.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List organization datasets", Description: "Lists datasets published by the organization using standard page/limit pagination.",
				Params: []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDataZone", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgDataZones },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zones.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Publish organization dataset", Description: "Publishes organization-owned dataset metadata and source settings.",
				Params: []swagger.Param{slugParam}, RequestType: "OrgDataZoneInput", ResponseKind: swagger.KindObject, ResponseType: "OrgDataZone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateOrgDataZone },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zones.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones/{dataset_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read organization dataset", Description: "Reads one dataset scoped to the organization.",
				Params: []swagger.Param{slugParam, {Name: "dataset_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDataZone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadOrgDataZone },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zones.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones/{dataset_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Update organization dataset", Description: "Updates dataset metadata and source settings.",
				Params: []swagger.Param{slugParam, {Name: "dataset_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, RequestType: "OrgDataZonePatch", ResponseKind: swagger.KindObject, ResponseType: "OrgDataZone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateOrgDataZone },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zones.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones/{dataset_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Unpublish organization dataset", Description: "Removes one dataset scoped to the organization.",
				Params: []swagger.Param{slugParam, {Name: "dataset_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteOrgDataZone },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zone_records.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones/{dataset_id}/records", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "List dataset entries", Description: "Lists organization dataset entries using standard page/limit pagination.",
				Params: []swagger.Param{slugParam, {Name: "dataset_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDatasetRecord", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgDatasetRecords },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zone_records.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones/{dataset_id}/records", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Create dataset entry", Description: "Adds an entry to an organization-owned dataset.",
				Params: []swagger.Param{slugParam, {Name: "dataset_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, RequestType: "OrgDatasetRecordInput", ResponseKind: swagger.KindObject, ResponseType: "OrgDatasetRecord"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateOrgDatasetRecord },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zone_records.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones/{dataset_id}/records/{record_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Read dataset entry", Description: "Reads one entry scoped to the dataset and organization.",
				Params: []swagger.Param{slugParam, {Name: "dataset_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}, {Name: "record_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "OrgDatasetRecord"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadOrgDatasetRecord },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zone_records.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones/{dataset_id}/records/{record_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Update dataset entry", Description: "Updates an entry scoped to the dataset and organization.",
				Params: []swagger.Param{slugParam, {Name: "dataset_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}, {Name: "record_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, RequestType: "OrgDatasetRecordPatch", ResponseKind: swagger.KindObject, ResponseType: "OrgDatasetRecord"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateOrgDatasetRecord },
		},
		{
			op: swagger.Operation{ID: "orgs.data_zone_records.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/data-zones/{dataset_id}/records/{record_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary: "Delete dataset entry", Description: "Deletes an entry scoped to the dataset and organization.",
				Params: []swagger.Param{slugParam, {Name: "dataset_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}, {Name: "record_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true}}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteOrgDatasetRecord },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.export", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/export", Tag: "zones", Auth: swagger.AuthBearer,
				Class:   "download",
				Summary: "Export a DNS zone", Description: "Downloads the zone as BIND, JSON, or CSV. BIND is the default format.",
				Params: []swagger.Param{slugParam, zoneParam,
					{Name: "format", In: swagger.ParamQuery, Kind: swagger.KindString, Description: "bind (default), json, or csv."}},
				ResponseKind: swagger.KindObject, ResponseType: "ZoneExport"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiExportZone },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.import", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/import", Tag: "zones", Auth: swagger.AuthBearer,
				Class:   "upload",
				Summary: "Import a BIND zone", Description: "Validates a BIND master file and caller-supplied in-memory include files, then atomically creates a pending primary zone, or accepts a secondary declaration with explicit primaries and no copied records. Include paths never read from the server filesystem. The response includes the one-time TXT ownership challenge.",
				Params: []swagger.Param{slugParam}, RequestType: "ZoneImportInput", ResponseKind: swagger.KindObject, ResponseType: "ImportedZone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiImportZone },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.migration.preview", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zone-migrations/preview", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Preview BIND migration", Description: "Parses named.conf structure, identifies zone roles, keys, ACLs, and reports directives requiring manual mapping. It never reads include files or creates zones.",
				Params: []swagger.Param{slugParam}, RequestType: "BINDMigrationPreviewInput", ResponseKind: swagger.KindObject, ResponseType: "BINDMigrationReport"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPreviewBINDMigration },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.migration.axfr_preview", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zone-migrations/axfr-preview", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Preview a live BIND zone transfer", Description: "Fetches one bounded AXFR, validates the SOA boundaries and zone records, and returns a BIND master file without creating a zone. Private RFC 1918 and IPv6 unique-local targets require the operator's dns.migration.allow_private_targets setting; loopback, link-local, carrier-grade NAT, and metadata destinations are always refused. Request TSIG secrets are never stored or returned.",
				Params: []swagger.Param{slugParam}, RequestType: "BINDAXFRMigrationInput", ResponseKind: swagger.KindObject, ResponseType: "BINDAXFRMigrationReport"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPreviewBINDAXFRMigration },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.migration.live_preview", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zone-migrations/live-preview", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Preview a live BIND migration", Description: "Analyzes supplied named.conf and attempts a bounded AXFR for every explicitly declared primary or secondary zone. Secondary master endpoints are tried in configured order until one transfer succeeds, and associated TSIG key names are retained; matching inline key secrets are used only in memory for their transfers. Request credentials can supply an unavailable or external key. No include files are read, no zones or keys are created, and no TSIG credentials are returned. Private RFC 1918 and IPv6 unique-local targets require the operator default-off setting.",
				Params: []swagger.Param{slugParam}, RequestType: "BINDLiveMigrationInput", ResponseKind: swagger.KindObject, ResponseType: "BINDLiveMigrationReport"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiPreviewBINDLiveMigration },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.migration.apply", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zone-migrations/apply", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Apply a live BIND migration", Description: "Analyzes the submitted named.conf, performs bounded AXFR for explicitly declared zones, and imports only zones whose role, transfer settings, and supported key policies can be recreated safely. Existing zones and keys are never overwritten; unsupported mappings are reported. Request TSIG secrets are used only for this request and never returned. A successfully imported zone returns its one-time TXT ownership challenge.",
				Params: []swagger.Param{slugParam}, RequestType: "BINDLiveMigrationInput", ResponseKind: swagger.KindObject, ResponseType: "BINDLiveMigrationApplyReport"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiApplyBINDLiveMigration },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Update zone settings", Description: "Applies supplied settings to an organization-owned zone.",
				Params: []swagger.Param{slugParam, zoneParam}, RequestType: "ZonePatchInput", ResponseKind: swagger.KindObject, ResponseType: "Zone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateZone },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Delete a DNS zone", Description: "Deletes an organization-owned zone and its records.",
				Params: []swagger.Param{slugParam, zoneParam}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteZone },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.verification", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/verification", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Verify DNS zone ownership", Description: "Checks the one-time TXT challenge and activates the zone.",
				Params: []swagger.Param{slugParam, zoneParam}, ResponseKind: swagger.KindObject, ResponseType: "Zone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiVerifyZone },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.records.list", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/records", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "List zone records", Description: "Lists records in an organization-owned zone using standard page/limit pagination.",
				Params: []swagger.Param{slugParam, zoneParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt}}, ResponseKind: swagger.KindObject, ResponseType: "Record", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListZoneRecords },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.records.create", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/records", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Create a zone record", Description: "Creates a validated record in a zone the caller may edit.",
				Params: []swagger.Param{slugParam, zoneParam}, RequestType: "RecordInput", ResponseKind: swagger.KindObject, ResponseType: "Record"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiCreateZoneRecord },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.records.read", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/records/{record_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Read a zone record", Description: "Returns a record scoped to its organization and zone.",
				Params: []swagger.Param{slugParam, zoneParam, recordParam}, ResponseKind: swagger.KindObject, ResponseType: "Record"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiReadZoneRecord },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.records.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/records/{record_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Update a zone record", Description: "Applies supplied editable fields to a zone record.",
				Params: []swagger.Param{slugParam, zoneParam, recordParam}, RequestType: "RecordPatchInput", ResponseKind: swagger.KindObject, ResponseType: "Record"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateZoneRecord },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.records.delete", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/records/{record_id}", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Delete a zone record", Description: "Deletes a record from an organization-owned zone.",
				Params: []swagger.Param{slugParam, zoneParam, recordParam}, ResponseKind: swagger.KindObject, ResponseType: "DeleteResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDeleteZoneRecord },
		},
		{
			op: swagger.Operation{
				ID: "orgs.zones.grant", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/grants", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:     "Grant a member access to one zone",
				Description: "Narrows a member's reach to a single zone within the organization. The zone must belong to the organization in the path.",
				Params:      []swagger.Param{slugParam, zoneParam},
				RequestType: "ZoneGrantInput", ResponseKind: swagger.KindObject, ResponseType: "ZoneGrant",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGrantZone },
		},
		{
			op: swagger.Operation{
				ID: "orgs.zones.revoke", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/grants/{member_id}", Tag: "orgs", Auth: swagger.AuthBearer,
				Summary:      "Withdraw a member's zone access",
				Description:  "Removes a per-zone grant from one member.",
				Params:       []swagger.Param{slugParam, zoneParam, memberParam},
				ResponseKind: swagger.KindObject, ResponseType: "RevokeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRevokeZone },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:      "List custom domains",
				Description:  "Lists the domains claimed by the organization using standard page/limit pagination. The verification token is absent, so an ordinary listing does not disclose the challenge value.",
				Params:       []swagger.Param{slugParam, {Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."}},
				ResponseKind: swagger.KindObject, ResponseType: "Domain", ResponseList: true, Paginated: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListDomains },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains.add", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:     "Claim a custom domain",
				Description: "Records a domain as pending. Claiming it proves nothing and serves nothing; the domain is inert until ownership is verified.",
				Params:      []swagger.Param{slugParam},
				RequestType: "AddDomainInput", ResponseKind: swagger.KindObject, ResponseType: "DomainClaim",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiAddDomain },
		},
		{
			op: swagger.Operation{ID: "orgs.domains.get", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain}", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Read a custom domain", Description: "Reads details only when the caller is an owner or administrator of the organization that owns the domain.",
				Params: []swagger.Param{slugParam, domainNameParam}, ResponseKind: swagger.KindObject, ResponseType: "Domain"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGetOrgDomain },
		},
		{
			op: swagger.Operation{ID: "orgs.domains.dns", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain}/dns", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Read DNS instructions", Description: "Returns ownership verification and routing records for the organization's domain.",
				Params: []swagger.Param{slugParam, domainNameParam}, ResponseKind: swagger.KindObject, ResponseType: "DomainDNSInstructions"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgDomainDNS },
		},
		{
			op: swagger.Operation{ID: "orgs.domains.ssl", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain}/ssl", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Read SSL status", Description: "Returns certificate state without provider credentials or private key material.",
				Params: []swagger.Param{slugParam, domainNameParam}, ResponseKind: swagger.KindObject, ResponseType: "DomainSSLStatus"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgDomainSSL },
		},
		{
			op: swagger.Operation{ID: "orgs.domains.ssl.configure", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain}/ssl", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Configure custom-domain SSL", Description: "Validates challenge settings, encrypts DNS credentials, and issues a certificate.",
				Params: []swagger.Param{slugParam, domainNameParam}, RequestType: "DomainSSLInput", ResponseKind: swagger.KindObject, ResponseType: "DomainSSLStatus"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiConfigureOrgDomainSSL },
		},
		{
			op: swagger.Operation{ID: "orgs.domains.ssl.renew", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain}/ssl/renew", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Renew custom-domain SSL", Description: "Forces renewal of an enabled certificate for a verified organization domain.",
				Params: []swagger.Param{slugParam, domainNameParam}, ResponseKind: swagger.KindObject, ResponseType: "DomainSSLStatus"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRenewOrgDomainSSL },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain}", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:     "Change what a domain fronts",
				Description: "Writes the purpose of a domain the organization already owns.",
				Params:      []swagger.Param{slugParam, domainNameParam},
				RequestType: "DomainPurposeInput", ResponseKind: swagger.KindObject, ResponseType: "DomainPurposeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateDomain },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains.remove", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain}", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:      "Release a custom domain",
				Description:  "Drops the claim and stops serving the name.",
				Params:       []swagger.Param{slugParam, domainNameParam},
				ResponseKind: swagger.KindObject, ResponseType: "RemoveResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRemoveDomain },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains.verify", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain}/verify", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:      "Prove ownership of a domain",
				Description:  "Resolves the published TXT record and activates the domain only if it carries the issued token. On success a certificate is requested through the server's existing ACME manager, never through a second TLS path.",
				Params:       []swagger.Param{slugParam, domainNameParam},
				ResponseKind: swagger.KindObject, ResponseType: "Domain",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiVerifyDomain },
		},
	}
	routes = append(routes, userDomainRoutes()...)
	return append(routes, userAgentRoutes()...)
}
