package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/security"
)

type externalAuthField struct {
	Name   string
	Kind   string
	Secret bool
	Value  string
}

type externalAuthProviderPage struct {
	Kind      string
	KindLabel string
	Title     string
	Base      string
	CSRF      string
	New       bool
	Provider  string
	Enabled   bool
	Providers []map[string]any
	Fields    []externalAuthField
	Error     string
	Saved     bool
	TestResult string
}

var externalAuthProviderName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

var externalAuthProviderFields = map[string]map[string]string{
	"oidc": {
		"name": "string", "display_name": "string", "enabled": "bool", "issuer": "string", "client_id": "string",
		"client_secret": "secret", "scopes": "list", "auto_register": "bool", "claims_mapping": "json",
		"username_resolution": "json", "admin_groups": "list", "role_mapping": "json", "pkce": "bool",
		"use_state": "bool", "use_nonce": "bool", "discovery_cache_ttl": "duration", "clock_skew": "duration",
		"token_refresh_interval": "duration", "rp_initiated_logout": "bool", "backchannel_logout": "bool",
		"revoke_sessions_on_delete": "bool",
	},
	"ldap": {
		"name": "string", "display_name": "string", "enabled": "bool", "server": "string", "bind_dn": "string",
		"bind_password": "secret", "base_dn": "string", "user_filter": "string", "auto_register": "bool",
		"attributes": "json", "username_resolution": "json", "admin_groups": "list", "role_mapping": "json",
		"tls_mode": "string", "tls_verify": "bool", "connect_timeout": "duration", "request_timeout": "duration",
		"pool": "json", "failover_servers": "list", "follow_referrals": "bool", "page_size": "int",
		"nested_groups": "bool", "bind_failure_backoff": "duration",
	},
	"saml": {
		"name": "string", "display_name": "string", "enabled": "bool", "idp_metadata_url": "string",
		"idp_metadata_xml": "string", "sp_entity_id": "string", "acs_url": "string", "sign_requests": "bool",
		"clock_skew": "duration", "auto_register": "bool", "attribute_mapping": "json", "username_resolution": "json",
		"admin_groups": "list", "role_mapping": "json", "nameid_format": "string", "auto_generate_cert": "bool",
		"sp_cert_path": "string", "sp_key_path": "string", "cert_expiry_days": "int", "slo_enabled": "bool",
		"idp_slo_url": "string", "allow_idp_initiated": "bool",
	},
}

func externalAuthKindLabel(kind string) (string, bool) {
	switch kind {
	case "oidc":
		return "OIDC", true
	case "ldap":
		return "LDAP", true
	case "saml":
		return "SAML", true
	default:
		return "", false
	}
}

func externalAuthFamily(cfg *config.Config, kind string) (*config.AuthProviderFamily, bool) {
	switch kind {
	case "oidc":
		return &cfg.Server.Auth.OIDC, true
	case "ldap":
		return &cfg.Server.Auth.LDAP, true
	case "saml":
		return &cfg.Server.Auth.SAML, true
	default:
		return nil, false
	}
}

func cloneExternalAuthProviders(providers []map[string]any) []map[string]any {
	copy := make([]map[string]any, len(providers))
	for i, provider := range providers {
		copy[i] = make(map[string]any, len(provider))
		for key, value := range provider {
			copy[i][key] = value
		}
	}
	return copy
}

func externalAuthProviderIndex(providers []map[string]any, name string) int {
	for i, provider := range providers {
		if value, ok := provider["name"].(string); ok && value == name {
			return i
		}
	}
	return -1
}

func revokeExternalProviderSessions(provider map[string]any) bool {
	value, ok := provider["revoke_sessions_on_delete"].(bool)
	return !ok || value
}

func (h *Handler) revokeProviderSessions(r *http.Request, kind, name string, provider map[string]any, actor string) error {
	if !revokeExternalProviderSessions(provider) {
		return nil
	}
	admins, users, err := h.svc.RevokeExternalProviderSessions(r.Context(), kind+":"+name)
	if err != nil {
		return err
	}
	if h.audit != nil {
		h.audit(kind+".session_revoked", actor, map[string]any{
			"provider": name, "admin_sessions": admins, "user_sessions": users,
		}, true)
	}
	return nil
}

func authProviderSummaries(providers []map[string]any) []apiAuthProviderSummary {
	summaries := make([]apiAuthProviderSummary, 0, len(providers))
	for _, provider := range providers {
		name, _ := provider["name"].(string)
		displayName, _ := provider["display_name"].(string)
		enabled := true
		if value, ok := provider["enabled"].(bool); ok {
			enabled = value
		}
		summaries = append(summaries, apiAuthProviderSummary{Name: name, DisplayName: displayName, Enabled: enabled})
	}
	sort.Slice(summaries, func(i, j int) bool { return summaries[i].Name < summaries[j].Name })
	return summaries
}

func redactExternalAuthProvider(kind string, provider map[string]any) map[string]any {
	copy := make(map[string]any, len(provider))
	for key, value := range provider {
		if isExternalAuthSecret(kind, key) {
			continue
		}
		copy[key] = value
	}
	return copy
}

func isExternalAuthSecret(kind, key string) bool {
	return kind == "oidc" && key == "client_secret" || kind == "ldap" && key == "bind_password" ||
		kind == "saml" && (key == "sp_private_key_pem" || key == "sp_private_key_pem_next")
}

func externalAuthProviderValue(provider map[string]any, key, kind string) string {
	value := provider[key]
	if isExternalAuthSecret(kind, key) || value == nil {
		return ""
	}
	switch item := value.(type) {
	case string:
		return item
	case bool:
		return strconv.FormatBool(item)
	case []string:
		return strings.Join(item, "\n")
	case []any:
		values := make([]string, 0, len(item))
		for _, entry := range item {
			values = append(values, fmt.Sprint(entry))
		}
		return strings.Join(values, "\n")
	default:
		encoded, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return ""
		}
		return string(encoded)
	}
}

func (h *Handler) externalAuthProviderPageData(w http.ResponseWriter, r *http.Request, kind string, provider map[string]any, isNew bool) externalAuthProviderPage {
	label, _ := externalAuthKindLabel(kind)
	base := h.config.AdminBasePath() + "/security/auth/" + kind
	page := externalAuthProviderPage{
		Kind: kind, KindLabel: label, Base: base, CSRF: h.csrfToken(w, r), New: isNew,
		Provider: fmt.Sprint(provider["name"]), Enabled: true,
	}
	if value, ok := provider["enabled"].(bool); ok {
		page.Enabled = value
	}
	if isNew {
		page.Title = label + " provider"
	} else {
		page.Title = label + " provider: " + page.Provider
	}
	keys := make([]string, 0, len(externalAuthProviderFields[kind]))
	for key := range externalAuthProviderFields[kind] {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if isExternalAuthSecret(kind, key) && !isNew {
			page.Fields = append(page.Fields, externalAuthField{Name: key, Kind: "secret", Secret: true})
			continue
		}
		page.Fields = append(page.Fields, externalAuthField{Name: key, Kind: externalAuthProviderFields[kind][key], Secret: isExternalAuthSecret(kind, key), Value: externalAuthProviderValue(provider, key, kind)})
	}
	return page
}

func (h *Handler) externalAuthProviderListPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	kind := r.PathValue("kind")
	label, valid := externalAuthKindLabel(kind)
	family, supported := externalAuthFamily(h.config, kind)
	if !valid || !supported {
		h.route(w, r)
		return
	}
	providers := cloneExternalAuthProviders(family.Providers)
	for i := range providers {
		providers[i] = redactExternalAuthProvider(kind, providers[i])
	}
	pageData := externalAuthProviderPage{Kind: kind, KindLabel: label, Title: label + " providers", Base: h.config.AdminBasePath() + "/security/auth/" + kind, CSRF: h.csrfToken(w, r), Enabled: family.Enabled, Providers: providers}
	pageData.Saved = r.URL.Query().Get("saved") == "1"
	page := h.page(w, r, pageData.Title, pageData)
	if err := h.templates.Render(w, http.StatusOK, "adminauthproviders", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) externalAuthProviderNewPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	kind := r.PathValue("kind")
	if _, valid := externalAuthKindLabel(kind); !valid {
		h.route(w, r)
		return
	}
	pageData := h.externalAuthProviderPageData(w, r, kind, map[string]any{"enabled": true}, true)
	pageData.Saved = r.URL.Query().Get("saved") == "1"
	page := h.page(w, r, pageData.Title, pageData)
	if err := h.templates.Render(w, http.StatusOK, "adminauthprovider", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) externalAuthProviderDetailPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	kind, name := r.PathValue("kind"), r.PathValue("provider")
	family, valid := externalAuthFamily(h.config, kind)
	if !valid {
		h.route(w, r)
		return
	}
	index := externalAuthProviderIndex(family.Providers, name)
	if index < 0 {
		h.route(w, r)
		return
	}
	pageData := h.externalAuthProviderPageData(w, r, kind, family.Providers[index], false)
	pageData.Saved = r.URL.Query().Get("saved") == "1"
	if kind == "ldap" {
		pageData.TestResult = r.URL.Query().Get("tested")
	}
	page := h.page(w, r, pageData.Title, pageData)
	if err := h.templates.Render(w, http.StatusOK, "adminauthprovider", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) testLDAPProviderPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("provider")
	family := &h.config.Server.Auth.LDAP
	index := externalAuthProviderIndex(family.Providers, name)
	if index < 0 {
		h.route(w, r)
		return
	}
	if parseForm(r) != nil || strings.TrimSpace(formValue(r, "username")) == "" || formValue(r, "password") == "" {
		redirect(w, r, h.config.AdminBasePath()+"/security/auth/ldap/"+url.PathEscape(name)+"?tested=failed")
		return
	}
	client, err := externalauth.NewLDAPClient(family.Providers[index])
	if err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		_, err = client.Authenticate(ctx, formValue(r, "username"), formValue(r, "password"))
		cancel()
	}
	result := "failed"
	if err == nil {
		result = "success"
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/auth/ldap/"+url.PathEscape(name)+"?tested="+result)
}

func (h *Handler) saveExternalAuthProviderPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	kind, name := r.PathValue("kind"), r.PathValue("provider")
	isNew := r.URL.Path == h.config.AdminBasePath()+"/security/auth/"+kind+"/new"
	if _, valid := externalAuthKindLabel(kind); !valid {
		h.route(w, r)
		return
	}
	if err := parseForm(r); err != nil {
		h.renderExternalAuthProviderError(w, r, kind, name, isNew)
		return
	}
	values, err := externalAuthProviderForm(r, kind)
	if err != nil {
		h.renderExternalAuthProviderError(w, r, kind, name, isNew)
		return
	}
	family, _ := externalAuthFamily(h.config, kind)
	previous := cloneExternalAuthProviders(family.Providers)
	providers, err := updateExternalAuthProviders(kind, family.Providers, name, values, isNew)
	if err != nil {
		h.renderExternalAuthProviderError(w, r, kind, name, isNew)
		return
	}
	family.Providers = providers
	if err := h.config.Save(); err != nil {
		family.Providers = previous
		h.renderExternalAuthProviderError(w, r, kind, name, isNew)
		return
	}
	actor := admin.Username
	event := "config." + kind + "_provider_updated"
	if isNew {
		event = "config." + kind + "_provider_added"
	}
	if h.audit != nil {
		h.audit(event, actor, map[string]any{"provider": values["name"]}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/auth/"+kind+"/"+url.PathEscape(fmt.Sprint(values["name"]))+"?saved=1")
}

func (h *Handler) saveExternalAuthFamilyEnabledPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	kind := r.PathValue("kind")
	family, valid := externalAuthFamily(h.config, kind)
	if !valid || parseForm(r) != nil {
		h.route(w, r)
		return
	}
	previous := family.Enabled
	enabled := boolForm(r, "enabled")
	family.Enabled = enabled != nil && *enabled
	if err := h.config.Save(); err != nil {
		family.Enabled = previous
		h.externalAuthProviderListPage(w, r)
		return
	}
	if h.audit != nil {
		h.audit("config."+kind+"_provider_family_updated", admin.Username, map[string]any{"enabled": family.Enabled}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/auth/"+kind+"?saved=1")
}

func (h *Handler) removeExternalAuthProviderPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	kind, name := r.PathValue("kind"), r.PathValue("provider")
	family, valid := externalAuthFamily(h.config, kind)
	if !valid || parseForm(r) != nil || formValue(r, "confirm") != name {
		h.externalAuthProviderDetailPage(w, r)
		return
	}
	index := externalAuthProviderIndex(family.Providers, name)
	if index < 0 {
		h.route(w, r)
		return
	}
	previous := cloneExternalAuthProviders(family.Providers)
	provider := family.Providers[index]
	actor := admin.Username
	if err := h.revokeProviderSessions(r, kind, name, provider, actor); err != nil {
		h.externalAuthProviderDetailPage(w, r)
		return
	}
	family.Providers = append(family.Providers[:index], family.Providers[index+1:]...)
	if err := h.config.Save(); err != nil {
		family.Providers = previous
		h.externalAuthProviderDetailPage(w, r)
		return
	}
	if h.audit != nil {
		h.audit("config."+kind+"_provider_removed", admin.Username, map[string]any{"provider": name}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/security/auth/"+kind)
}

func (h *Handler) renderExternalAuthProviderError(w http.ResponseWriter, r *http.Request, kind, name string, isNew bool) {
	provider := map[string]any{"name": name, "enabled": true}
	if !isNew {
		if family, ok := externalAuthFamily(h.config, kind); ok {
			if index := externalAuthProviderIndex(family.Providers, name); index >= 0 {
				provider = family.Providers[index]
			}
		}
	}
	pageData := h.externalAuthProviderPageData(w, r, kind, provider, isNew)
	pageData.Error = h.translate(w, r, "admin_security.validation_error")
	page := h.page(w, r, pageData.Title, pageData)
	page.Error = pageData.Error
	if err := h.templates.Render(w, http.StatusUnprocessableEntity, "adminauthprovider", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func externalAuthProviderForm(r *http.Request, kind string) (map[string]any, error) {
	values := make(map[string]any, len(externalAuthProviderFields[kind]))
	for key, fieldKind := range externalAuthProviderFields[kind] {
		formValues, present := r.Form[key]
		if !present {
			continue
		}
		value := strings.TrimSpace(formValues[len(formValues)-1])
		parsed, err := parseExternalAuthValue(fieldKind, value)
		if err != nil {
			return nil, err
		}
		values[key] = parsed
	}
	return values, nil
}

func parseExternalAuthValue(kind, value string) (any, error) {
	switch kind {
	case "bool":
		parsed, err := config.ParseBool(value, false)
		if err != nil {
			return nil, errors.New("admin: invalid provider boolean")
		}
		return parsed, nil
	case "int":
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 {
			return nil, errors.New("admin: invalid provider integer")
		}
		return parsed, nil
	case "duration":
		if value == "" || value == "0" {
			return "0s", nil
		}
		if _, err := config.ParseDuration(value); err != nil {
			return nil, err
		}
		return value, nil
	case "list":
		var items []string
		for _, line := range strings.Split(value, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				items = append(items, line)
			}
		}
		return items, nil
	case "json":
		if value == "" {
			return map[string]any{}, nil
		}
		var parsed any
		decoder := json.NewDecoder(strings.NewReader(value))
		decoder.UseNumber()
		if err := decoder.Decode(&parsed); err != nil {
			return nil, err
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, errors.New("admin: provider JSON has trailing content")
		}
		return parsed, nil
	default:
		return value, nil
	}
}

func updateExternalAuthProviders(kind string, current []map[string]any, pathName string, update map[string]any, isNew bool) ([]map[string]any, error) {
	if len(update) == 0 {
		return nil, errors.New("admin: empty provider update")
	}
	if err := validateExternalAuthProviderValues(kind, update); err != nil {
		return nil, err
	}
	name, _ := update["name"].(string)
	if isNew {
		if !externalAuthProviderName.MatchString(name) || externalAuthProviderIndex(current, name) >= 0 {
			return nil, errors.New("admin: invalid or duplicate provider name")
		}
	} else {
		if !externalAuthProviderName.MatchString(pathName) {
			return nil, errors.New("admin: invalid provider name")
		}
		if name != "" && name != pathName {
			return nil, errors.New("admin: provider names are immutable")
		}
		index := externalAuthProviderIndex(current, pathName)
		if index < 0 {
			return nil, errors.New("admin: provider not found")
		}
		name = pathName
	}
	if label, ok := update["display_name"].(string); ok && len([]rune(label)) > 120 {
		return nil, errors.New("admin: provider display name is too long")
	}
	allowed := externalAuthProviderFields[kind]
	for key := range update {
		if _, ok := allowed[key]; !ok {
			return nil, fmt.Errorf("admin: unsupported %s provider field", kind)
		}
	}
	if _, ok := update["enabled"]; !ok && isNew {
		update["enabled"] = true
	}
	if isNew {
		defaults := map[string]any{"auto_register": false}
		switch kind {
		case "oidc":
			defaults["pkce"], defaults["use_state"], defaults["use_nonce"] = true, true, true
			defaults["scopes"] = []string{"openid", "profile", "email"}
			defaults["discovery_cache_ttl"], defaults["clock_skew"], defaults["token_refresh_interval"] = "1h", "2m", "15m"
			defaults["rp_initiated_logout"], defaults["revoke_sessions_on_delete"] = true, true
		case "ldap":
			defaults["tls_mode"], defaults["tls_verify"] = "starttls", true
			defaults["connect_timeout"], defaults["request_timeout"], defaults["bind_failure_backoff"] = "5s", "10s", "30s"
			defaults["pool"], defaults["page_size"] = map[string]any{"max_conns": 10, "max_idle": 5, "reconnect": true}, 500
		case "saml":
			defaults["sign_requests"], defaults["auto_generate_cert"], defaults["slo_enabled"] = true, true, true
			defaults["clock_skew"], defaults["cert_expiry_days"] = "2m", 3650
			defaults["nameid_format"] = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		}
		for key, value := range defaults {
			if _, exists := update[key]; !exists {
				update[key] = value
			}
		}
	}
	if _, ok := update["name"]; !ok {
		update["name"] = name
	}
	if isNew {
		switch kind {
		case "oidc":
			if strings.TrimSpace(fmt.Sprint(update["issuer"])) == "" || strings.TrimSpace(fmt.Sprint(update["client_id"])) == "" {
				return nil, errors.New("admin: OIDC issuer and client ID are required")
			}
		case "ldap":
			if strings.TrimSpace(fmt.Sprint(update["server"])) == "" || strings.TrimSpace(fmt.Sprint(update["base_dn"])) == "" || strings.TrimSpace(fmt.Sprint(update["user_filter"])) == "" {
				return nil, errors.New("admin: LDAP server, base DN, and user filter are required")
			}
		case "saml":
			if strings.TrimSpace(fmt.Sprint(update["idp_metadata_url"])) == "" && strings.TrimSpace(fmt.Sprint(update["idp_metadata_xml"])) == "" {
				return nil, errors.New("admin: SAML metadata URL or XML is required")
			}
		}
	}
	providers := cloneExternalAuthProviders(current)
	if isNew {
		providers = append(providers, update)
		if kind == "saml" {
			if err := externalauth.EnsureSAMLSPCertificate(update); err != nil {
				return nil, err
			}
		}
		return providers, nil
	}
	index := externalAuthProviderIndex(providers, name)
	for key, value := range update {
		if isExternalAuthSecret(kind, key) && value == "" {
			continue
		}
		providers[index][key] = value
	}
	if kind == "saml" {
		if err := externalauth.EnsureSAMLSPCertificate(providers[index]); err != nil {
			return nil, err
		}
	}
	return providers, nil
}

func validateExternalAuthProviderValues(kind string, values map[string]any) error {
	fields, ok := externalAuthProviderFields[kind]
	if !ok {
		return errors.New("admin: unsupported external auth provider kind")
	}
	for key, value := range values {
		fieldKind, allowed := fields[key]
		if !allowed {
			return fmt.Errorf("admin: unsupported %s provider field", kind)
		}
		if value == nil {
			return fmt.Errorf("admin: %s cannot be null", key)
		}
		switch fieldKind {
		case "bool":
			if _, valid := value.(bool); !valid {
				return fmt.Errorf("admin: %s must be a boolean", key)
			}
		case "int":
			var number int64
			switch item := value.(type) {
			case json.Number:
				parsed, err := item.Int64()
				if err != nil {
					return fmt.Errorf("admin: %s must be an integer", key)
				}
				number = parsed
			case int:
				number = int64(item)
			default:
				return fmt.Errorf("admin: %s must be an integer", key)
			}
			if number < 0 || number > 1000000 {
				return fmt.Errorf("admin: %s is out of range", key)
			}
		case "duration":
			text, valid := value.(string)
			if !valid {
				return fmt.Errorf("admin: %s must be a duration string", key)
			}
			if text != "0" && text != "0s" {
				if duration, err := config.ParseDuration(text); err != nil || duration <= 0 {
					return fmt.Errorf("admin: %s must be a positive duration", key)
				}
			}
		case "list":
			items, valid := value.([]any)
			if !valid {
				if strings, ok := value.([]string); ok {
					items = make([]any, len(strings))
					for i := range strings {
						items[i] = strings[i]
					}
					valid = true
				}
			}
			if !valid {
				return fmt.Errorf("admin: %s must be an array of strings", key)
			}
			for _, item := range items {
				if _, valid := item.(string); !valid {
					return fmt.Errorf("admin: %s must contain only strings", key)
				}
			}
		case "json":
			if _, valid := value.(map[string]any); !valid {
				return fmt.Errorf("admin: %s must be a JSON object", key)
			}
		default:
			if _, valid := value.(string); !valid {
				return fmt.Errorf("admin: %s must be a string", key)
			}
		}
	}
	return nil
}

func (h *Handler) apiExternalAuthProviders(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	kind := r.PathValue("kind")
	family, valid := externalAuthFamily(h.config, kind)
	if !valid {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		providers := make([]map[string]any, 0, len(family.Providers))
		for _, provider := range family.Providers {
			providers = append(providers, redactExternalAuthProvider(kind, provider))
		}
		_ = apierror.SendOK(w, map[string]any{"enabled": family.Enabled, "providers": providers})
	case http.MethodPost:
		if !auth.operator && auth.scope != string(security.ScopeGlobal) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		body, err := decodeExternalAuthProviderBody(w, r)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		previous := cloneExternalAuthProviders(family.Providers)
		providers, err := updateExternalAuthProviders(kind, family.Providers, "", body, true)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		family.Providers = providers
		if err := h.config.Save(); err != nil {
			family.Providers = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		if h.audit != nil {
			h.audit("config."+kind+"_provider_added", actor, map[string]any{"provider": body["name"]}, true)
		}
		w.WriteHeader(http.StatusCreated)
		_ = apierror.SendOK(w, map[string]any{"provider": redactExternalAuthProvider(kind, providers[len(providers)-1])})
	default:
		w.Header().Set("Allow", "GET, POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiExternalAuthProvider(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	kind, name := r.PathValue("kind"), r.PathValue("provider")
	family, valid := externalAuthFamily(h.config, kind)
	if !valid {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	index := externalAuthProviderIndex(family.Providers, name)
	if index < 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = apierror.SendOK(w, map[string]any{"provider": redactExternalAuthProvider(kind, family.Providers[index])})
	case http.MethodPatch:
		if !auth.operator && auth.scope != string(security.ScopeGlobal) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		body, err := decodeExternalAuthProviderBody(w, r)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		previous := cloneExternalAuthProviders(family.Providers)
		providers, err := updateExternalAuthProviders(kind, family.Providers, name, body, false)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		family.Providers = providers
		if err := h.config.Save(); err != nil {
			family.Providers = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		if h.audit != nil {
			h.audit("config."+kind+"_provider_updated", actor, map[string]any{"provider": name}, true)
		}
		_ = apierror.SendOK(w, map[string]any{"provider": redactExternalAuthProvider(kind, providers[index])})
	case http.MethodDelete:
		if !auth.operator && auth.scope != string(security.ScopeGlobal) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		previous := cloneExternalAuthProviders(family.Providers)
		provider := family.Providers[index]
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		if err := h.revokeProviderSessions(r, kind, name, provider, actor); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		family.Providers = append(family.Providers[:index], family.Providers[index+1:]...)
		if err := h.config.Save(); err != nil {
			family.Providers = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if h.audit != nil {
			h.audit("config."+kind+"_provider_removed", actor, map[string]any{"provider": name}, true)
		}
		_ = apierror.SendOK(w, map[string]bool{"removed": true})
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiTestLDAPProvider(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if !auth.operator && auth.scope != string(security.ScopeGlobal) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	family := &h.config.Server.Auth.LDAP
	name := r.PathValue("provider")
	index := externalAuthProviderIndex(family.Providers, name)
	if index < 0 {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	body, err := decodeExternalAuthProviderBody(w, r)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	username, usernameOK := body["username"].(string)
	password, passwordOK := body["password"].(string)
	if !usernameOK || !passwordOK || strings.TrimSpace(username) == "" || password == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	provider := family.Providers[index]
	client, err := externalauth.NewLDAPClient(provider)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	identity, err := client.Authenticate(ctx, username, password)
	result := map[string]any{"provider": name, "tls_mode": fmt.Sprint(provider["tls_mode"]), "bind_result": "failed", "user_lookup": "failed", "group_sample": []string{}}
	if err == nil {
		groups := identity.Groups
		if len(groups) > 20 {
			groups = groups[:20]
		}
		result["bind_result"] = "success"
		result["user_lookup"] = "success"
		result["group_sample"] = groups
	}
	_ = apierror.SendOK(w, result)
}

func decodeExternalAuthProviderBody(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminAPIBody)
	decoder := json.NewDecoder(r.Body)
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	var body map[string]any
	if err := decoder.Decode(&body); err != nil || body == nil {
		return nil, errors.New("admin: invalid provider body")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("admin: multiple provider JSON values")
	}
	return body, nil
}
