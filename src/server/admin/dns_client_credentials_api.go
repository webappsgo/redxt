package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

type dnsClientCredentialInput struct {
	Name                 string `json:"name"`
	DoHEnabled           bool   `json:"doh_enabled"`
	DoTCertificateSHA256 string `json:"dot_certificate_sha256"`
}

type dnsClientCredentialView struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	DoHEnabled bool     `json:"doh_enabled"`
	DoTEnabled bool     `json:"dot_enabled"`
	Enabled    bool     `json:"enabled"`
	CreatedAt  string   `json:"created_at"`
	Groups     []string `json:"groups,omitempty"`
}

func (h *Handler) apiDNSClientCredentials(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := database.ListDNSClientCredentials(r.Context(), h.svc.serverDB)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		groupNames, err := database.ListDNSClientCredentialGroups(r.Context(), h.svc.serverDB)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		views := make([]dnsClientCredentialView, 0, len(items))
		for _, item := range items {
			views = append(views, dnsClientCredentialView{ID: item.ID, Name: item.Name, DoHEnabled: item.DoHTokenSHA256 != "",
				DoTEnabled: item.DoTCertificateSHA256 != "", Enabled: item.Enabled, CreatedAt: item.CreatedAt, Groups: groupNames[item.ID]})
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, map[string]any{"credentials": views})
	case http.MethodPost:
		var input dnsClientCredentialInput
		if !decodeDNSCredentialJSON(w, r, &input) || strings.TrimSpace(input.Name) == "" || len(input.Name) > 100 {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		fingerprint := ""
		if input.DoTCertificateSHA256 != "" {
			var valid bool
			fingerprint, valid = canonicalCertificateFingerprint(input.DoTCertificateSHA256)
			if !valid {
				_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
				return
			}
		}
		if !input.DoHEnabled && fingerprint == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		idToken, err := security.GenerateOneShotToken()
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		item := database.DNSClientCredential{ID: "dns_" + idToken[:20], Name: strings.TrimSpace(input.Name), DoTCertificateSHA256: fingerprint, Enabled: true}
		var secret string
		if input.DoHEnabled {
			secret, err = security.GenerateOneShotToken()
			if err != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			item.DoHTokenSHA256 = security.HashToken(secret)
		}
		if err := database.SaveDNSClientCredential(r.Context(), h.svc.serverDB, item); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		h.auditAPI(r.Context(), "dns.client_credential_created", actor, map[string]any{"credential_id": item.ID}, true)
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, map[string]any{"credential": dnsClientCredentialView{ID: item.ID, Name: item.Name, DoHEnabled: item.DoHTokenSHA256 != "", DoTEnabled: fingerprint != "", Enabled: true}, "doh_secret": secret})
	default:
		w.Header().Set("Allow", "GET, POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiDNSClientCredential(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, h.config.APIBasePath()+h.config.AdminBasePath()+"/dns/client-credentials/"), "/")
	parts := strings.Split(path, "/")
	if len(parts) == 2 && parts[1] == "rotate" && r.Method == http.MethodPost {
		items, err := database.ListDNSClientCredentials(r.Context(), h.svc.serverDB)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		for _, item := range items {
			if item.ID != parts[0] || !item.Enabled {
				continue
			}
			secret, err := security.GenerateOneShotToken()
			if err != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			item.DoHTokenSHA256 = security.HashToken(secret)
			if err := database.SaveDNSClientCredential(r.Context(), h.svc.serverDB, item); err != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			_ = apierror.SendOK(w, map[string]any{"id": item.ID, "doh_secret": secret})
			return
		}
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if len(parts) == 1 && r.Method == http.MethodDelete {
		if err := database.DeleteDNSClientCredential(r.Context(), h.svc.serverDB, parts[0]); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditAPI(r.Context(), "dns.client_credential_revoked", "operator", map[string]any{"credential_id": parts[0]}, true)
		_ = apierror.SendOK(w, map[string]any{"revoked": true})
		return
	}
	w.Header().Set("Allow", "POST, DELETE")
	_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
}

func decodeDNSCredentialJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return false
	}
	return errors.Is(decoder.Decode(new(any)), io.EOF)
}

func canonicalCertificateFingerprint(value string) (string, bool) {
	value = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), ":", ""))
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return "", false
	}
	return hex.EncodeToString(decoded), true
}
