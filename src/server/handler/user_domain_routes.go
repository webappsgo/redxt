package handler

import (
	"net/http"

	"github.com/webappsgo/redxt/src/swagger"
)

func userDomainRoutes() []apiRoute {
	domainParam := swagger.Param{Name: "domain", In: swagger.ParamPath, Kind: swagger.KindString, Required: true, Description: "Canonical custom domain name."}
	return []apiRoute{
		{
			op: swagger.Operation{ID: "users.domains", Method: http.MethodGet, Scope: swagger.ScopeAPI,
				Path: "/users/domains", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "List custom domains", Description: "Lists only domains owned by the authenticated user.",
				Params:       []swagger.Param{{Name: "page", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page number, default 1."}, {Name: "limit", In: swagger.ParamQuery, Kind: swagger.KindInt, Description: "Page size, default 250 and maximum 250."}},
				ResponseKind: swagger.KindObject, ResponseType: "Domain", ResponseList: true, Paginated: true},
			handler: func(h *Handler) http.HandlerFunc { return h.apiListUserDomains },
		},
		{
			op: swagger.Operation{ID: "users.domains.add", Method: http.MethodPost, Scope: swagger.ScopeAPI,
				Path: "/users/domains", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Claim a custom domain", Description: "Creates a pending user-owned claim and returns the TXT verification and DNS routing instructions.",
				RequestType: "UserDomainInput", ResponseKind: swagger.KindObject, ResponseType: "DomainClaim"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiAddUserDomain },
		},
		{
			op: swagger.Operation{ID: "users.domains.get", Method: http.MethodGet, Scope: swagger.ScopeAPI,
				Path: "/users/domains/{domain}", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Read a custom domain", Description: "Reads details only when the authenticated user owns the named domain.",
				Params: []swagger.Param{domainParam}, ResponseKind: swagger.KindObject, ResponseType: "Domain"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiGetUserDomain },
		},
		{
			op: swagger.Operation{ID: "users.domains.remove", Method: http.MethodDelete, Scope: swagger.ScopeAPI,
				Path: "/users/domains/{domain}", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Release a custom domain", Description: "Releases only the authenticated user's claim.",
				Params: []swagger.Param{domainParam}, ResponseKind: swagger.KindObject, ResponseType: "RemoveResult"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRemoveUserDomain },
		},
		{
			op: swagger.Operation{ID: "users.domains.dns", Method: http.MethodGet, Scope: swagger.ScopeAPI,
				Path: "/users/domains/{domain}/dns", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Read DNS instructions", Description: "Returns ownership verification and routing records for the user's domain.",
				Params: []swagger.Param{domainParam}, ResponseKind: swagger.KindObject, ResponseType: "DomainDNSInstructions"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUserDomainDNS },
		},
		{
			op: swagger.Operation{ID: "users.domains.ssl", Method: http.MethodGet, Scope: swagger.ScopeAPI,
				Path: "/users/domains/{domain}/ssl", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Read SSL status", Description: "Returns certificate state without disclosing provider credentials or private key material.",
				Params: []swagger.Param{domainParam}, ResponseKind: swagger.KindObject, ResponseType: "DomainSSLStatus"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiUserDomainSSL },
		},
		{
			op: swagger.Operation{ID: "users.domains.ssl.configure", Method: http.MethodPost, Scope: swagger.ScopeAPI,
				Path: "/users/domains/{domain}/ssl", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Configure custom-domain SSL", Description: "Validates the ACME challenge settings, encrypts any DNS credentials, and issues a certificate for the verified domain.",
				Params: []swagger.Param{domainParam}, RequestType: "DomainSSLInput", ResponseKind: swagger.KindObject, ResponseType: "DomainSSLStatus"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiConfigureUserDomainSSL },
		},
		{
			op: swagger.Operation{ID: "users.domains.ssl.renew", Method: http.MethodPost, Scope: swagger.ScopeAPI,
				Path: "/users/domains/{domain}/ssl/renew", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Renew custom-domain SSL", Description: "Forces renewal of an enabled certificate for the authenticated user's verified domain.",
				Params: []swagger.Param{domainParam}, ResponseKind: swagger.KindObject, ResponseType: "DomainSSLStatus"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiRenewUserDomainSSL },
		},
		{
			op: swagger.Operation{ID: "users.domains.verify", Method: http.MethodPost, Scope: swagger.ScopeAPI,
				Path: "/users/domains/{domain}/verify", Tag: "domains", Auth: swagger.AuthBearer,
				Summary: "Verify a custom domain", Description: "Checks the published ownership TXT value and activates the domain only on a constant-time match.",
				Params: []swagger.Param{domainParam}, ResponseKind: swagger.KindObject, ResponseType: "Domain"},
			handler: func(h *Handler) http.HandlerFunc { return h.apiVerifyUserDomain },
		},
	}
}
