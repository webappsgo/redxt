package admin

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/security"
)

type samlCertificateRequest struct {
	Mode string `json:"mode"`
}

func (h *Handler) apiSAMLProviderCertificate(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if !auth.operator && auth.scope != string(security.ScopeGlobal) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	mode, certificatePEM, privateKeyPEM, err := readSAMLProviderCertificateRequest(w, r)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	provider, err := h.replaceSAMLProviderCertificate(r.PathValue("provider"), mode, certificatePEM, privateKeyPEM)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	actor := auth.actor
	if actor == "" {
		actor = "operator"
	}
	if h.audit != nil {
		h.audit("config.saml_provider_certificate_updated", actor, map[string]any{"provider": r.PathValue("provider"), "mode": mode}, true)
	}
	_ = apierror.SendOK(w, map[string]any{"provider": redactExternalAuthProvider("saml", provider)})
}

func (h *Handler) samlProviderCertificatePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseSSLForm(w, r); err != nil {
		h.renderSAMLProviderCertificateError(w, r)
		return
	}
	mode := strings.TrimSpace(r.FormValue("mode"))
	certificatePEM, privateKeyPEM, err := readSAMLUploadedPair(r)
	if err != nil {
		h.renderSAMLProviderCertificateError(w, r)
		return
	}
	if _, err := h.replaceSAMLProviderCertificate(r.PathValue("provider"), mode, certificatePEM, privateKeyPEM); err != nil {
		h.renderSAMLProviderCertificateError(w, r)
		return
	}
	if h.audit != nil {
		h.audit("config.saml_provider_certificate_updated", admin.Username, map[string]any{"provider": r.PathValue("provider"), "mode": mode}, true)
	}
	http.Redirect(w, r, h.config.AdminBasePath()+"/security/auth/saml/"+r.PathValue("provider")+"?certificate=1", http.StatusSeeOther)
}

func (h *Handler) replaceSAMLProviderCertificate(name, mode string, certificatePEM, privateKeyPEM []byte) (map[string]any, error) {
	family, valid := externalAuthFamily(h.config, "saml")
	if !valid {
		return nil, errors.New("admin: SAML providers are unavailable")
	}
	index := externalAuthProviderIndex(family.Providers, name)
	if index < 0 {
		return nil, errors.New("admin: SAML provider not found")
	}
	previous := cloneExternalAuthProviders(family.Providers)
	provider := cloneExternalAuthProviders([]map[string]any{family.Providers[index]})[0]
	var uploadDir, uploadedCertPath, uploadedKeyPath string
	switch mode {
	case "generate":
		provider["auto_generate_cert"] = true
		delete(provider, "sp_cert_path")
		delete(provider, "sp_key_path")
		delete(provider, "sp_certificate_pem")
		delete(provider, "sp_private_key_pem")
		if err := externalauth.EnsureSAMLSPCertificate(provider); err != nil {
			return nil, err
		}
	case "upload":
		if err := externalauth.ValidateSAMLSPCertificatePair(string(certificatePEM), string(privateKeyPEM)); err != nil {
			return nil, err
		}
		var err error
		uploadedCertPath, uploadedKeyPath, uploadDir, err = h.storeUploadedSSLPair(certificatePEM, privateKeyPEM)
		if err != nil {
			return nil, err
		}
		provider["auto_generate_cert"] = false
		provider["sp_cert_path"] = uploadedCertPath
		provider["sp_key_path"] = uploadedKeyPath
		delete(provider, "sp_certificate_pem")
		delete(provider, "sp_private_key_pem")
	default:
		return nil, errors.New("admin: invalid SAML certificate mode")
	}
	family.Providers[index] = provider
	if err := h.config.Save(); err != nil {
		family.Providers = previous
		if uploadDir != "" {
			removeUploadedSSLPair(uploadDir, uploadedCertPath, uploadedKeyPath)
		}
		return nil, err
	}
	return cloneExternalAuthProviders([]map[string]any{provider})[0], nil
}

func readSAMLProviderCertificateRequest(w http.ResponseWriter, r *http.Request) (string, []byte, []byte, error) {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return "", nil, nil, err
	}
	if contentType == "multipart/form-data" || contentType == "application/x-www-form-urlencoded" {
		if err := parseSSLForm(w, r); err != nil {
			return "", nil, nil, err
		}
		mode := strings.TrimSpace(r.FormValue("mode"))
		certificatePEM, privateKeyPEM, err := readSAMLUploadedPair(r)
		return mode, certificatePEM, privateKeyPEM, err
	}
	if contentType != "application/json" {
		return "", nil, nil, errors.New("admin: unsupported SAML certificate request content type")
	}
	var body samlCertificateRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		return "", nil, nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", nil, nil, errors.New("admin: multiple SAML certificate request values")
	}
	return strings.TrimSpace(body.Mode), nil, nil, nil
}

func readSAMLUploadedPair(r *http.Request) ([]byte, []byte, error) {
	if r.FormValue("mode") != "upload" {
		return nil, nil, nil
	}
	certificatePEM, certificatePresent, err := readUploadedSSLFile(r, "certificate")
	if err != nil || !certificatePresent {
		return nil, nil, errors.New("admin: SAML certificate upload is missing or invalid")
	}
	privateKeyPEM, privateKeyPresent, err := readUploadedSSLFile(r, "private_key")
	if err != nil || !privateKeyPresent {
		return nil, nil, errors.New("admin: SAML private-key upload is missing or invalid")
	}
	return certificatePEM, privateKeyPEM, nil
}

func (h *Handler) renderSAMLProviderCertificateError(w http.ResponseWriter, r *http.Request) {
	h.renderExternalAuthProviderError(w, r, "saml", r.PathValue("provider"), false)
}
