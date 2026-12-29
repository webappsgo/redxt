package admin

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

const dnsClientDeliveryCookie = "redxt_delivery"

type dnsClientCredentialPageItem struct {
	ID        string
	Name      string
	DoH       bool
	DoT       bool
	Groups    []string
	CreatedAt adminAgentTimeView
}

type dnsClientCredentialsPageData struct {
	Credentials []dnsClientCredentialPageItem
	Secret      string
	Error       string
}

func (h *Handler) dnsClientCredentialsPage(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	data := dnsClientCredentialsPageData{}
	if cookie, err := r.Cookie(dnsClientDeliveryCookie); err == nil {
		idHash := security.HashToken(cookie.Value)
		var view database.DeliveryView
		var found bool
		var consumeErr error
		if r.Method == http.MethodHead {
			view, found, consumeErr = database.ReadDeliveryView(r.Context(), h.svc.serverDB, idHash, "admin", account.ID, time.Now().UTC())
		} else {
			view, found, consumeErr = database.ConsumeDeliveryView(r.Context(), h.svc.serverDB, idHash, "admin", account.ID, time.Now().UTC())
		}
		if consumeErr == nil && found && view.PagePath == h.config.AdminBasePath()+"/dns/client-credentials" {
			data.Secret, consumeErr = h.svc.DecryptDeliveryValue(view.ValueEncrypted)
		}
		if r.Method != http.MethodHead {
			clearDNSClientDeliveryCookie(w, r, h.config.AdminBasePath()+"/dns/client-credentials", h.cookieSecure(h.config.Server.Session.Secure, r))
		}
		if consumeErr != nil {
			data.Error = h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")
		}
	}
	items, err := database.ListDNSClientCredentials(r.Context(), h.svc.serverDB)
	if err != nil {
		h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, data)
		return
	}
	groups, err := database.ListDNSClientCredentialGroups(r.Context(), h.svc.serverDB)
	if err != nil {
		h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, data)
		return
	}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, account.ID)
	for _, item := range items {
		data.Credentials = append(data.Credentials, dnsClientCredentialPageItem{ID: item.ID, Name: item.Name,
			DoH: item.DoHTokenSHA256 != "", DoT: item.DoTCertificateSHA256 != "", Groups: groups[item.ID],
			CreatedAt: formatAdminAgentTime(database.ScanTime(item.CreatedAt), lang, zone, dateFormat, timeFormat)})
	}
	h.renderDNSClientCredentials(w, r, http.StatusOK, data)
}

func (h *Handler) createDNSClientCredentialPage(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderDNSClientCredentials(w, r, http.StatusBadRequest, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_invalid")})
		return
	}
	name := strings.TrimSpace(formValue(r, "name"))
	if name == "" || len(name) > 100 {
		h.renderDNSClientCredentials(w, r, http.StatusUnprocessableEntity, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_invalid")})
		return
	}
	dohEnabled := formValue(r, "doh_enabled") == "on"
	fingerprint := ""
	if raw := strings.TrimSpace(formValue(r, "dot_certificate_sha256")); raw != "" {
		var valid bool
		fingerprint, valid = canonicalCertificateFingerprint(raw)
		if !valid {
			h.renderDNSClientCredentials(w, r, http.StatusUnprocessableEntity, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_invalid")})
			return
		}
	}
	if !dohEnabled && fingerprint == "" {
		h.renderDNSClientCredentials(w, r, http.StatusUnprocessableEntity, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_invalid")})
		return
	}
	idToken, err := security.GenerateOneShotToken()
	if err != nil {
		h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")})
		return
	}
	item := database.DNSClientCredential{ID: "dns_" + idToken[:20], Name: name, DoTCertificateSHA256: fingerprint, Enabled: true}
	if dohEnabled {
		secret, genErr := security.GenerateOneShotToken()
		if genErr != nil {
			h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")})
			return
		}
		item.DoHTokenSHA256 = security.HashToken(secret)
		if err := h.saveDNSCredentialAndDeliver(w, r, account, item, secret); err != nil {
			h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")})
			return
		}
	} else if err := database.SaveDNSClientCredential(r.Context(), h.svc.serverDB, item); err != nil {
		h.renderDNSClientCredentials(w, r, http.StatusUnprocessableEntity, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")})
		return
	}
	if h.audit != nil {
		h.audit("dns.client_credential_created", account.Username, map[string]any{"credential_id": item.ID}, true)
	}
	if !dohEnabled {
		redirect(w, r, h.config.AdminBasePath()+"/dns/client-credentials?result=saved")
	}
}

func (h *Handler) rotateDNSClientCredentialPage(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	items, err := database.ListDNSClientCredentials(r.Context(), h.svc.serverDB)
	if err != nil {
		h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")})
		return
	}
	id := r.PathValue("credential_id")
	for _, item := range items {
		if item.ID != id || !item.Enabled || item.DoHTokenSHA256 == "" {
			continue
		}
		secret, err := security.GenerateOneShotToken()
		if err != nil {
			h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")})
			return
		}
		item.DoHTokenSHA256 = security.HashToken(secret)
		if err := h.saveDNSCredentialAndDeliver(w, r, account, item, secret); err != nil {
			h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")})
			return
		}
		if h.audit != nil {
			h.audit("dns.client_credential_rotated", account.Username, map[string]any{"credential_id": item.ID}, true)
		}
		return
	}
	h.renderDNSClientCredentials(w, r, http.StatusNotFound, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_not_found")})
}

func (h *Handler) deleteDNSClientCredentialPage(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderDNSClientCredentials(w, r, http.StatusBadRequest, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_invalid")})
		return
	}
	id := r.PathValue("credential_id")
	items, err := database.ListDNSClientCredentials(r.Context(), h.svc.serverDB)
	if err != nil {
		h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")})
		return
	}
	for _, item := range items {
		if item.ID == id {
			if err := database.DeleteDNSClientCredential(r.Context(), h.svc.serverDB, id); err != nil {
				h.renderDNSClientCredentials(w, r, http.StatusInternalServerError, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_save_error")})
				return
			}
			if h.audit != nil {
				h.audit("dns.client_credential_revoked", account.Username, map[string]any{"credential_id": id}, true)
			}
			redirect(w, r, h.config.AdminBasePath()+"/dns/client-credentials?result=revoked")
			return
		}
	}
	h.renderDNSClientCredentials(w, r, http.StatusNotFound, dnsClientCredentialsPageData{Error: h.translate(w, r, "admin_dns_forwarding.client_credentials_not_found")})
}

func (h *Handler) saveDNSCredentialAndDeliver(w http.ResponseWriter, r *http.Request, account Admin, item database.DNSClientCredential, secret string) error {
	pagePath := h.config.AdminBasePath() + "/dns/client-credentials"
	encrypted, err := h.svc.EncryptDeliveryValue(secret)
	if err != nil {
		return err
	}
	cookieValue, err := security.GenerateOneShotToken()
	if err != nil {
		return err
	}
	expiresAt := time.Now().UTC().Add(60 * time.Second)
	view := database.DeliveryView{IDHash: security.HashToken(cookieValue), OwnerType: "admin", OwnerID: account.ID,
		ValueEncrypted: encrypted, PagePath: pagePath, ExpiresAt: expiresAt}
	if err := database.SaveDNSClientCredentialWithDelivery(r.Context(), h.svc.serverDB, item, view); err != nil {
		return err
	}
	secure := h.cookieSecure(h.config.Server.Session.Secure, r)
	if isI2PRequest(r) {
		secure = false
	}
	http.SetCookie(w, &http.Cookie{Name: dnsClientDeliveryCookie, Value: cookieValue, Path: pagePath,
		MaxAge: 60, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode})
	redirect(w, r, pagePath)
	return nil
}

func clearDNSClientDeliveryCookie(w http.ResponseWriter, r *http.Request, path string, secure bool) {
	if isI2PRequest(r) {
		secure = false
	}
	// net/http maps the negative immediate-expiry sentinel to Max-Age=0 on the wire.
	http.SetCookie(w, &http.Cookie{Name: dnsClientDeliveryCookie, Value: "", Path: path, MaxAge: -1,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode})
}

func isI2PRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	host := r.Host
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".i2p")
}

func (h *Handler) renderDNSClientCredentials(w http.ResponseWriter, r *http.Request, status int, data dnsClientCredentialsPageData) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_dns_forwarding.client_credentials"), data)
	if r.URL.Query().Get("result") == "saved" {
		page.Notice = h.translate(w, r, "admin_dns_forwarding.client_credentials_saved")
	} else if r.URL.Query().Get("result") == "revoked" {
		page.Notice = h.translate(w, r, "admin_dns_forwarding.client_credentials_revoked")
	}
	if err := h.templates.Render(w, status, "admindnscredentials", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}
