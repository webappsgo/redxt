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
		Name: "VerifiedResult", Description: "Confirmation that the email address was verified.",
		Fields: []swagger.Field{{Name: "verified", Kind: swagger.KindBool, Required: true, Description: "True after the one-time token is consumed."}},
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
		Name: "DNSSECStatus", Description: "Zone DNSSEC settings and public signing key metadata.",
		Fields: []swagger.Field{
			{Name: "zone", Kind: swagger.KindObject, Ref: "Zone", Required: true, Description: "Zone settings."},
			{Name: "keys", Kind: swagger.KindObject, Ref: "DNSSECKey", List: true, Required: true, Description: "Public signing keys."},
			{Name: "ds_records", Kind: swagger.KindString, List: true, Required: true, Description: "DS records using the SHA-256 digest type."},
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
			{Name: "default_ttl", Kind: swagger.KindInt, Required: true, Description: "Default record TTL."},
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
			{Name: "kind", Kind: swagger.KindString, Description: "primary, secondary, forward, or stub."},
			{Name: "view", Kind: swagger.KindString, Description: "DNS view; defaults to default."},
			{Name: "serial_policy", Kind: swagger.KindString, Description: "date, unixtime, or increment."},
			{Name: "soa_mname", Kind: swagger.KindString, Description: "SOA primary server name."},
			{Name: "soa_rname", Kind: swagger.KindString, Description: "SOA responsible mailbox name."},
			{Name: "refresh", Kind: swagger.KindInt, Description: "SOA refresh interval in seconds."},
			{Name: "retry", Kind: swagger.KindInt, Description: "SOA retry interval in seconds."},
			{Name: "expire", Kind: swagger.KindInt, Description: "SOA expiry interval in seconds."},
			{Name: "minimum_ttl", Kind: swagger.KindInt, Description: "SOA negative-cache TTL."},
			{Name: "default_ttl", Kind: swagger.KindInt, Description: "Default record TTL."},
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
			{Name: "minimum_ttl", Kind: swagger.KindInt, Description: "Negative-cache TTL."},
			{Name: "default_ttl", Kind: swagger.KindInt, Description: "Default record TTL."},
		},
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
		Name: "ZoneImportInput", Description: "BIND master file and the zone it describes.", Input: true,
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Canonical zone name represented by the master file."},
			{Name: "master_file", Kind: swagger.KindString, Required: true, Description: "BIND master-file content, limited to 10 MiB."},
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
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Session identifier used to revoke it."},
			{Name: "ip_address", Kind: swagger.KindString, Description: "Address the session was last seen from."},
			{Name: "user_agent", Kind: swagger.KindString, Description: "Client the session was opened with."},
			{Name: "two_factor_ok", Kind: swagger.KindBool, Required: true, Description: "Whether the second factor has been satisfied."},
			{Name: "created_at", Kind: swagger.KindTime, Required: true, Description: "When the session was opened."},
			{Name: "last_active_at", Kind: swagger.KindTime, Required: true, Description: "When the session was last used."},
			{Name: "expires_at", Kind: swagger.KindTime, Required: true, Description: "When the session stops being accepted."},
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
		Name:        "Domain",
		Description: "A custom domain owned by an organization. Custom domains change branding only; they grant no additional access.",
		Fields: []swagger.Field{
			{Name: "id", Kind: swagger.KindInt, Required: true, Description: "Domain identifier."},
			{Name: "org_id", Kind: swagger.KindInt, Required: true, Description: "Organization that owns the domain."},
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
		Name:        "DomainChallenge",
		Description: "The DNS record that proves ownership of a domain.",
		Fields: []swagger.Field{
			{Name: "name", Kind: swagger.KindString, Required: true, Description: "Owner name the record is published at."},
			{Name: "type", Kind: swagger.KindString, Required: true, Description: "Record type, TXT."},
			{Name: "value", Kind: swagger.KindString, Required: true, Description: "Token the record must carry."},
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
		Description: "Confirms the session was ended.",
		Fields: []swagger.Field{
			{Name: "signed_out", Kind: swagger.KindBool, Required: true, Description: "Always true."},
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
		Name:        "SignInInput",
		Description: "A credential check. A wrong password and an unknown account are answered identically.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "identifier", Kind: swagger.KindString, Required: true, Description: "Username or email address."},
			{Name: "password", Kind: swagger.KindString, Required: true, Description: "The account password."},
		},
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
		Name: "PasskeyLoginStart", Description: "WebAuthn assertion options and a one-use, partial-session-bound challenge ID.",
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
		Name:        "DomainPurposeInput",
		Description: "What a verified domain should be used for.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "purpose", Kind: swagger.KindString, Required: true, Description: "The purpose to store."},
		},
	},
	{
		Name:        "SuspendDomainInput",
		Description: "A reason for taking a domain out of service without releasing the claim.",
		Input:       true,
		Fields: []swagger.Field{
			{Name: "reason", Kind: swagger.KindString, Description: "Why the domain is being suspended."},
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
		Description: "Public privacy and consent facts derived from server.privacy and the active visitor's CCPA opt-out cookie.",
		Fields: []swagger.Field{
			{Name: "summary", Kind: swagger.KindObject, Ref: "PrivacySummary", Required: true, Description: "Whether data is server-stored or sold and whether users have control."},
			{Name: "cookies", AdditionalProperties: true, ValueKind: swagger.KindObject, ValueRef: "PrivacyCookie", Required: true, Description: "Cookie categories and their settings."},
			{Name: "data", Kind: swagger.KindObject, Ref: "PrivacyData", Required: true, Description: "Data sale, storage, and configured sharing conditions."},
			{Name: "tracking", Kind: swagger.KindObject, Ref: "PrivacyTracking", Required: true, Description: "Tracking status and provider identity."},
			{Name: "retention", Kind: swagger.KindObject, Ref: "PrivacyRetention", Required: true, Description: "Retention period and export/deletion availability."},
			{Name: "third_party", Kind: swagger.KindObject, Ref: "PrivacyThirdParty", Required: true, Description: "Configured third-party services."},
			{Name: "ccpa", Kind: swagger.KindObject, Ref: "PrivacyCCPA", Description: "Present only when data.sold is true."},
			{Name: "content", Kind: swagger.KindObject, Ref: "PrivacyContent", Required: true, Description: "Resolved consent message and data usage text."},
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
	memberParam = swagger.Param{Name: "member_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Account identifier of a member of that organization."}
	// domainParam addresses a custom domain within an organization.
	domainParam = swagger.Param{Name: "domain_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of a domain owned by that organization."}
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
	return []apiRoute{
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
				Description:  "Ends the session carrying the request and clears its cookie.",
				ResponseKind: swagger.KindObject, ResponseType: "SignOutResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiLogout },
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
				Summary: "List active passkeys", Description: "Lists the caller's active passkey names and timestamps without returning credential IDs or public-key material.",
				ResponseKind: swagger.KindObject, ResponseType: "PasskeyInfo", ResponseList: true,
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
				Path: "/users/data/export", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "Request a personal data export", Description: "Consumes a fresh identity proof and queues an export of the authenticated account's own data.",
				SuccessStatus: http.StatusAccepted, ResponseKind: swagger.KindObject, ResponseType: "PrivacyRequestAccepted",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRequestDataExport },
		},
		{
			op: swagger.Operation{
				ID: "users.data.export.download", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/data/export/{export_id}", Tag: "users", Auth: swagger.AuthBearer,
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
				Path: "/users/data/delete", Tag: "users", Auth: swagger.AuthBearer,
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
				Path: "/users/sessions", Tag: "users", Auth: swagger.AuthBearer,
				Summary:      "List sessions",
				Description:  "Lists the caller's live sessions. The stored session hash is absent, because it is half of a live credential.",
				ResponseKind: swagger.KindObject, ResponseType: "SessionInfo", ResponseList: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSessions },
		},
		{
			op: swagger.Operation{
				ID: "users.sessions.revoke", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/users/sessions/{session_id}", Tag: "users", Auth: swagger.AuthBearer,
				Summary:      "End a session",
				Description:  "Ends one of the caller's own sessions. A session belonging to anybody else is reported as absent.",
				Params:       []swagger.Param{{Name: "session_id", In: swagger.ParamPath, Kind: swagger.KindInt, Required: true, Description: "Identifier of one of the caller's sessions."}},
				ResponseKind: swagger.KindObject, ResponseType: "RevokeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRevokeSession },
		},
		{
			op: swagger.Operation{
				ID: "users.notifications", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/notifications", Tag: "users", Auth: swagger.AuthBearer,
				Summary: "List notifications", Description: "Lists the caller's notification history, newest first; optional unread=true filters the result.",
				Params:       []swagger.Param{{Name: "unread", In: swagger.ParamQuery, Kind: swagger.KindBool, Description: "Return only unread notifications."}},
				ResponseKind: swagger.KindObject, ResponseType: "Notification", ResponseList: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiNotifications },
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
				ID: "users.tokens", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/users/tokens", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary:      "List API tokens",
				Description:  "Lists the caller's tokens with display-only prefix and final-four metadata; the secret itself is stored as a SHA-256 hash.",
				ResponseKind: swagger.KindObject, ResponseType: "Token", ResponseList: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListTokens },
		},
		{
			op: swagger.Operation{
				ID: "server.preferences.tokens", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/server/preferences/tokens", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary:      "List API tokens in Preferences",
				Description:  "Lists the authenticated user's API tokens from the canonical token preferences page route.",
				ResponseKind: swagger.KindObject, ResponseType: "Token", ResponseList: true,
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
				Description:  "Lists the organizations the caller belongs to, personal organization included.",
				ResponseKind: swagger.KindObject, ResponseType: "Org", ResponseList: true,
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
				Description:  "Lists the accounts belonging to the organization and the role each holds.",
				Params:       []swagger.Param{slugParam},
				ResponseKind: swagger.KindObject, ResponseType: "Member", ResponseList: true,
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
				Description:  "Lists pending invitations into the organization. Their codes are absent, because only the hashes are stored.",
				Params:       []swagger.Param{slugParam},
				ResponseKind: swagger.KindObject, ResponseType: "Invite", ResponseList: true,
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
				Description: "Lists recorded changes inside the organization, newest first. Membership and role changes always appear here.",
				Params: []swagger.Param{
					slugParam,
					{Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "How many entries to return. Defaults to 50."},
					{Name: "offset", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "How many entries to skip. Defaults to 0."},
				},
				ResponseKind: swagger.KindObject, ResponseType: "AuditEntry", ResponseList: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiOrgAudit },
		},
		{
			op: swagger.Operation{
				ID: "orgs.tokens", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/tokens", Tag: "tokens", Auth: swagger.AuthBearer,
				Summary:      "List organization tokens",
				Description:  "Lists the tokens issued against this organization by any member.",
				Params:       []swagger.Param{slugParam},
				ResponseKind: swagger.KindObject, ResponseType: "Token", ResponseList: true,
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListOrgTokens },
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
				Summary: "List organization zones", Description: "Lists zones visible to an organization member.",
				Params: []swagger.Param{slugParam}, ResponseKind: swagger.KindObject, ResponseType: "Zone", ResponseList: true},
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
				Summary: "List zone history", Description: "Lists immutable zone snapshots newest first for an organization member.",
				Params: []swagger.Param{slugParam, zoneParam}, ResponseKind: swagger.KindObject, ResponseType: "ZoneVersion", ResponseList: true},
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
				Params: []swagger.Param{slugParam, zoneParam}, ResponseKind: swagger.KindObject, ResponseType: "DNSSECKey", ResponseList: true},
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
			op: swagger.Operation{ID: "orgs.zones.export", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/{zone_id}/export", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Export a DNS zone", Description: "Downloads the zone as BIND, JSON, or CSV. BIND is the default format.",
				Params: []swagger.Param{slugParam, zoneParam,
					{Name: "format", In: swagger.ParamQuery, Kind: swagger.KindString, Description: "bind (default), json, or csv."}},
				ResponseKind: swagger.KindObject, ResponseType: "ZoneExport"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiExportZone },
		},
		{
			op: swagger.Operation{ID: "orgs.zones.import", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/zones/import", Tag: "zones", Auth: swagger.AuthBearer,
				Summary: "Import a BIND zone", Description: "Validates a BIND master file, then atomically creates a pending primary zone and its records. The response includes the one-time TXT ownership challenge.",
				Params: []swagger.Param{slugParam}, RequestType: "ZoneImportInput", ResponseKind: swagger.KindObject, ResponseType: "ImportedZone"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiImportZone },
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
				Summary: "List zone records", Description: "Lists records in an organization-owned zone.",
				Params: []swagger.Param{slugParam, zoneParam}, ResponseKind: swagger.KindObject, ResponseType: "Record", ResponseList: true},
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
				Description:  "Lists the domains claimed by the organization. The verification token is absent, so an ordinary listing does not disclose the challenge value.",
				Params:       []swagger.Param{slugParam},
				ResponseKind: swagger.KindObject, ResponseType: "Domain", ResponseList: true,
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
				RequestType: "AddDomainInput", ResponseKind: swagger.KindObject, ResponseType: "Domain",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiAddDomain },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains.update", Method: "PATCH", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain_id}", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:     "Change what a domain fronts",
				Description: "Writes the purpose of a domain the organization already owns.",
				Params:      []swagger.Param{slugParam, domainParam},
				RequestType: "DomainPurposeInput", ResponseKind: swagger.KindObject, ResponseType: "DomainPurposeResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUpdateDomain },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains.remove", Method: "DELETE", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain_id}", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:      "Release a custom domain",
				Description:  "Drops the claim and stops serving the name.",
				Params:       []swagger.Param{slugParam, domainParam},
				ResponseKind: swagger.KindObject, ResponseType: "RemoveResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRemoveDomain },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains.challenge", Method: "GET", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain_id}/verification", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:      "Read the ownership challenge",
				Description:  "Returns the TXT record that must be published to prove control of the domain. It requires the organization settings permission, so a viewer cannot read the challenge value.",
				Params:       []swagger.Param{slugParam, domainParam},
				ResponseKind: swagger.KindObject, ResponseType: "DomainChallenge",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiDomainVerification },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains.verify", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain_id}/verify", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:      "Prove ownership of a domain",
				Description:  "Resolves the published TXT record and activates the domain only if it carries the issued token. On success a certificate is requested through the server's existing ACME manager, never through a second TLS path.",
				Params:       []swagger.Param{slugParam, domainParam},
				ResponseKind: swagger.KindObject, ResponseType: "Domain",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiVerifyDomain },
		},
		{
			op: swagger.Operation{
				ID: "orgs.domains.suspend", Method: "POST", Scope: swagger.ScopeAPI,
				Path: "/orgs/{slug}/domains/{domain_id}/suspend", Tag: "domains", Auth: swagger.AuthBearer,
				Summary:     "Stop serving a domain",
				Description: "Takes a domain out of service while leaving the claim and its verification in place.",
				Params:      []swagger.Param{slugParam, domainParam},
				RequestType: "SuspendDomainInput", ResponseKind: swagger.KindObject, ResponseType: "SuspendResult",
			},
			handler: func(h *Handler) http.HandlerFunc { return h.apiSuspendDomain },
		},
	}
}
