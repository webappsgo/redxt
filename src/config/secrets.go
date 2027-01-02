package config

import (
	"crypto/subtle"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
	"gopkg.in/yaml.v3"
)

type storedSecret struct {
	path  []string
	value any
}

func databaseDriverForURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	if driver, _, ok := parseNativeDatabaseString(raw); ok {
		return driver
	}
	u, err := url.Parse(raw)
	if err != nil {
		if strings.TrimSpace(raw) != "" {
			return "invalid-url"
		}
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "sqlite", "file":
		return "sqlite"
	case "libsql", "https", "http":
		return "libsql"
	case "postgres", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "mssql"
	default:
		if u.Scheme == "" && !strings.Contains(raw, "://") && !strings.Contains(raw, ";") && !strings.Contains(raw, "=") {
			return "sqlite"
		}
		if strings.TrimSpace(raw) != "" {
			return "invalid-url"
		}
		return ""
	}
}

// parseNativeDatabaseString accepts only the documented SQL Server ADO.NET
// and PostgreSQL libpq forms. A false result means the input is not native.
func parseNativeDatabaseString(raw string) (string, map[string]string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil, false
	}
	if strings.Contains(trimmed, ";") {
		fields, ok := parseADOConnectionString(trimmed)
		return "mssql", fields, ok
	}
	if strings.Contains(trimmed, "=") {
		fields, ok := parseLibPQConnectionString(trimmed)
		return "postgres", fields, ok
	}
	return "", nil, false
}

func parseADOConnectionString(raw string) (map[string]string, bool) {
	fields := make(map[string]string)
	for i := 0; i < len(raw); {
		for i < len(raw) && (raw[i] == ';' || raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i == len(raw) {
			break
		}
		start := i
		for i < len(raw) && raw[i] != '=' && raw[i] != ';' {
			i++
		}
		if i == len(raw) || raw[i] != '=' {
			return nil, false
		}
		key := strings.ToLower(strings.TrimSpace(raw[start:i]))
		if key == "" {
			return nil, false
		}
		i++
		var value strings.Builder
		if i < len(raw) && raw[i] == '{' {
			i++
			closed := false
			for i < len(raw) {
				if raw[i] == '}' {
					if i+1 < len(raw) && raw[i+1] == '}' {
						value.WriteByte('}')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				value.WriteByte(raw[i])
				i++
			}
			if !closed || (i < len(raw) && raw[i] != ';') {
				return nil, false
			}
		} else {
			for i < len(raw) && raw[i] != ';' {
				value.WriteByte(raw[i])
				i++
			}
		}
		if _, exists := fields[key]; exists {
			return nil, false
		}
		fields[key] = strings.TrimSpace(value.String())
	}
	if _, ok := fields["server"]; !ok {
		return nil, false
	}
	return fields, true
}

func parseLibPQConnectionString(raw string) (map[string]string, bool) {
	fields := make(map[string]string)
	for i := 0; i < len(raw); {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}
		if i == len(raw) {
			break
		}
		start := i
		for i < len(raw) && raw[i] != '=' && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r' {
			i++
		}
		if i == start || i == len(raw) || raw[i] != '=' {
			return nil, false
		}
		key := strings.ToLower(raw[start:i])
		i++
		var value strings.Builder
		if i < len(raw) && raw[i] == '\'' {
			i++
			closed := false
			for i < len(raw) {
				if raw[i] == '\\' && i+1 < len(raw) {
					i++
					value.WriteByte(raw[i])
					i++
					continue
				}
				if raw[i] == '\'' {
					i++
					closed = true
					break
				}
				value.WriteByte(raw[i])
				i++
			}
			if !closed || (i < len(raw) && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r') {
				return nil, false
			}
		} else {
			for i < len(raw) && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\n' && raw[i] != '\r' {
				value.WriteByte(raw[i])
				i++
			}
		}
		if _, exists := fields[key]; exists {
			return nil, false
		}
		fields[key] = value.String()
	}
	if _, ok := fields["host"]; !ok {
		return nil, false
	}
	return fields, true
}

func applyNativeDatabaseFields(db *Database, driver string, fields map[string]string) {
	db.Type = driver
	get := func(keys ...string) string {
		for _, key := range keys {
			if value := fields[key]; value != "" {
				return value
			}
		}
		return ""
	}
	switch driver {
	case "mssql":
		server := get("server", "address", "addr", "network address")
		if host, port, ok := strings.Cut(server, ","); ok {
			db.Host = strings.TrimSpace(host)
			if parsed, err := strconv.Atoi(strings.TrimSpace(port)); err == nil {
				db.Port = parsed
			}
		} else {
			db.Host = server
		}
		db.Name = get("database", "initial catalog")
		db.User = get("user id", "uid", "user")
		db.Password = get("password", "pwd")
		encrypt := strings.ToLower(get("encrypt"))
		switch encrypt {
		case "true", "yes":
			db.SSLMode = "require"
			if strings.EqualFold(get("trustservercertificate"), "false") {
				db.SSLMode = "verify-full"
			}
		case "false", "no":
			db.SSLMode = "disable"
		}
	case "postgres":
		db.Host = get("host")
		if value := get("port"); value != "" {
			if parsed, err := strconv.Atoi(value); err == nil {
				db.Port = parsed
			}
		}
		db.Name = get("dbname", "database")
		db.User = get("user", "username")
		db.Password = get("password")
		db.SSLMode = get("sslmode")
		if strings.EqualFold(db.SSLMode, "allow") {
			db.SSLMode = "prefer"
		}
		db.SSLCA = get("sslrootcert")
		db.SSLCert = get("sslcert")
		db.SSLKey = get("sslkey")
	}
}

func redactNativeDatabaseString(raw string) string {
	driver, _, ok := parseNativeDatabaseString(raw)
	if !ok {
		return ""
	}
	if driver == "mssql" {
		return redactConnectionPairs(raw, ';', "password", "pwd")
	}
	return redactConnectionPairs(raw, ' ', "password")
}

func redactConnectionPairs(raw string, separator byte, secretKeys ...string) string {
	parts := make([]string, 0, 8)
	start := 0
	braced, quoted := false, false
	for index := 0; index < len(raw); index++ {
		switch raw[index] {
		case '{':
			if !quoted {
				braced = true
			}
		case '}':
			if !quoted {
				braced = false
			}
		case '\'':
			if !braced {
				quoted = !quoted
			}
		default:
			if raw[index] == separator && !braced && !quoted {
				parts = append(parts, raw[start:index])
				start = index + 1
			}
		}
	}
	parts = append(parts, raw[start:])
	for index, part := range parts {
		key, _, found := strings.Cut(part, "=")
		if !found {
			continue
		}
		for _, secret := range secretKeys {
			if strings.EqualFold(strings.TrimSpace(key), secret) {
				parts[index] = key + "=********"
				break
			}
		}
	}
	return strings.Join(parts, string(separator))
}

func normalizeLibSQLURL(cfg *Config) bool {
	raw := strings.TrimSpace(cfg.Server.Database.URL)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "libsql" && u.Scheme != "https" && u.Scheme != "http") || u.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		cfg.warnf("invalid query in db.url; removing query options")
		u.RawQuery = ""
		u.ForceQuery = false
		cfg.Server.Database.URL = u.String()
		return true
	}
	var tokens []string
	var tokenKeys []string
	var otherKeys []string
	for key, values := range query {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt":
			tokenKeys = append(tokenKeys, key)
			tokens = append(tokens, values...)
		default:
			otherKeys = append(otherKeys, key)
		}
	}
	if len(tokens) == 1 && cfg.Server.Database.Token == "" {
		cfg.Server.Database.Token = tokens[0]
	} else if len(tokens) > 0 && cfg.Server.Database.Token != "" {
		cfg.warnf("db.token is already set; dropping URL query key %s", tokenKeys[0])
	} else if len(tokens) > 1 {
		cfg.warnf("ambiguous libSQL token query keys in db.url; dropping them")
	}
	if len(otherKeys) > 0 {
		cfg.warnf("unsupported libSQL URL query key %s; removing query options", otherKeys[0])
	}
	u.RawQuery = ""
	u.ForceQuery = false
	cfg.Server.Database.URL = u.String()
	return true
}

func persistableSecretValues(cfg *Config) []storedSecret {
	var values []storedSecret
	add := func(path string, value any) {
		if text, ok := value.(string); ok && text == "" {
			return
		}
		values = append(values, storedSecret{path: strings.Split(path, "."), value: value})
	}
	add("server.operator_token", cfg.Server.Token)
	if cfg.Server.Security.EncryptionKey != "" {
		add("security.encryption_key", cfg.Server.Security.EncryptionKey)
		if cfg.Server.Security.EncryptionKeyVersion > 0 {
			add("security.encryption_key_version", cfg.Server.Security.EncryptionKeyVersion)
		}
		add("security.encryption_key_rotated_at", cfg.Server.Security.EncryptionKeyRotatedAt)
	}
	add("agent.signing_key", cfg.Server.Agents.SigningKey)
	add("notify.email.smtp.password", cfg.Server.Notifications.Email.SMTP.Password)
	add("db.cache.password", cfg.Server.Cache.Password)
	if urlHasCredential(cfg.Server.Cache.URL) {
		add("db.cache.url", cfg.Server.Cache.URL)
	}
	add("db.password", cfg.Server.Database.Password)
	add("db.token", cfg.Server.Database.Token)
	if databaseStringHasCredential(cfg.Server.Database.URL) {
		add("db.url", cfg.Server.Database.URL)
	}
	for _, member := range cfg.DB.Cluster {
		prefix := append([]string{"db", "cluster"}, strings.Split(member.Key, ".")...)
		add(strings.Join(append(append([]string(nil), prefix...), "password"), "."), member.Database.Password)
		add(strings.Join(append(append([]string(nil), prefix...), "token"), "."), member.Database.Token)
		if databaseStringHasCredential(member.Database.URL) {
			add(strings.Join(append(append([]string(nil), prefix...), "url"), "."), member.Database.URL)
		}
	}
	add("backup.encryption.password", cfg.BackupPath.Encryption.Password)
	add("page.contact.captcha.secret_key", cfg.Server.Pages.Contact.CaptchaSecretKey)
	if cfg.Server.SSL.LetsEncrypt.DNSCredentials != nil {
		credentials := cloneStringMap(cfg.Server.SSL.LetsEncrypt.DNSCredentials)
		delete(credentials, "DNSUPDATE_TSIG_FILE")
		if len(credentials) > 0 {
			values = append(values, storedSecret{
				path:  []string{"ssl", "letsencrypt", "dns", "credentials"},
				value: credentials,
			})
		}
	}
	add("metric.prometheus.token", cfg.Metrics.Prometheus.Token)
	add("metric.grafana.token", cfg.Metrics.Grafana.Token)
	add("metric.loki.push_token", cfg.Metrics.Loki.PushToken)
	add("metric.loki.status_token", cfg.Metrics.Loki.StatusToken)
	add("metric.loki.user", cfg.Metrics.Loki.User)
	add("metric.loki.password", cfg.Metrics.Loki.Password)
	add("builds.egress_proxy_token", cfg.Builds.EgressProxyToken)
	if providers := providerSecretEntries(cfg.Server.Auth.OIDC.Providers, "client_secret"); len(providers) > 0 {
		values = append(values, storedSecret{path: []string{"auth", "oidc", "providers"}, value: providers})
	}
	if providers := providerSecretEntries(cfg.Server.Auth.LDAP.Providers, "bind_password"); len(providers) > 0 {
		values = append(values, storedSecret{path: []string{"auth", "ldap", "providers"}, value: providers})
	}
	if providers := generatedSAMLPrivateKeyEntries(cfg.Server.Auth.SAML.Providers); len(providers) > 0 {
		values = append(values, storedSecret{path: []string{"auth", "saml", "providers"}, value: providers})
	}
	for _, role := range contactRoles(&cfg.Contact) {
		webhooks := make(map[string]string)
		for transport, url := range role.role.Webhooks {
			if url != "" {
				webhooks[transport] = url
			}
		}
		for transport, secret := range role.role.WebhookSecrets {
			if secret != "" {
				webhooks[transport+"_secret"] = secret
			}
		}
		if len(webhooks) > 0 {
			values = append(values, storedSecret{
				path:  []string{"contact", role.name, "webhooks"},
				value: webhooks,
			})
		}
	}
	return values
}

func hasPersistableSecrets(cfg *Config) bool {
	return len(persistableSecretValues(cfg)) > 0
}

// RedactionValues returns configured secret strings for remote log scrubbing.
func (c *Config) RedactionValues() []string {
	if c == nil {
		return nil
	}
	values := make(map[string]struct{})
	var collect func(any)
	collect = func(value any) {
		switch typed := value.(type) {
		case string:
			if typed != "" {
				values[typed] = struct{}{}
			}
		case map[string]string:
			for _, item := range typed {
				collect(item)
			}
		case map[string]any:
			for _, item := range typed {
				collect(item)
			}
		case []any:
			for _, item := range typed {
				collect(item)
			}
		case []map[string]any:
			for _, item := range typed {
				collect(item)
			}
		}
	}
	for _, secret := range persistableSecretValues(c) {
		collect(secret.value)
	}
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Slice(result, func(i, j int) bool {
		if len(result[i]) == len(result[j]) {
			return result[i] < result[j]
		}
		return len(result[i]) > len(result[j])
	})
	return result
}

// ClusterSecretValues returns the complete persisted secret set in a stable
// YAML representation. The encryption key itself is delivered separately
// during cluster join and must never be stored in srv_secrets.
func (c *Config) ClusterSecretValues() (map[string]string, error) {
	if c == nil {
		return map[string]string{}, nil
	}
	secrets := persistableSecretValues(c)
	values := make(map[string]string, len(secrets))
	for _, secret := range secrets {
		key := strings.Join(secret.path, ".")
		if key == "security.encryption_key" {
			continue
		}
		encoded, err := yaml.Marshal(secret.value)
		if err != nil {
			return nil, fmt.Errorf("config: encode cluster secret %s", key)
		}
		values[key] = string(encoded)
	}
	return values, nil
}

// ApplyClusterSecretValues updates this node's secrets file from a decrypted
// cluster snapshot while preserving unrelated YAML nodes and comments.
func (c *Config) ApplyClusterSecretValues(values map[string]string, previousKeys []string) error {
	if c == nil || c.secretsWriteBlocked || c.SecretsUnavailable() {
		return fmt.Errorf("config: cluster secrets file is unavailable")
	}
	secrets := make([]storedSecret, 0, len(values))
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key == "security.encryption_key" {
			continue
		}
		parts := strings.Split(key, ".")
		if !validClusterSecretPath(parts) {
			return fmt.Errorf("config: invalid cluster secret key %q", key)
		}
		var document yaml.Node
		if err := yaml.Unmarshal([]byte(values[key]), &document); err != nil || len(document.Content) == 0 {
			return fmt.Errorf("config: invalid cluster secret value for %s", key)
		}
		var value any
		if err := document.Content[0].Decode(&value); err != nil {
			return fmt.Errorf("config: decode cluster secret value for %s", key)
		}
		value = normalizeClusterSecretValue(key, value)
		secrets = append(secrets, storedSecret{path: parts, value: value})
	}
	for _, protect := range []func(*Config, []storedSecret) error{
		protectDNSCredentialValues,
		protectBackupPasswordValue,
		protectSAMLPrivateKeyValues,
		protectAgentSigningKey,
	} {
		if err := protect(c, secrets); err != nil {
			return err
		}
	}
	remove := make([][]string, 0, len(previousKeys))
	for _, key := range previousKeys {
		if _, exists := values[key]; exists || key == "security.encryption_key" {
			continue
		}
		parts := strings.Split(key, ".")
		if validClusterSecretPath(parts) {
			remove = append(remove, parts)
		}
	}
	if len(secrets) == 0 && len(remove) == 0 {
		return nil
	}
	return saveSecretValues(c.SecretsFile(), secrets, remove...)
}

func normalizeClusterSecretValue(key string, value any) any {
	if strings.HasSuffix(key, ".dns_credentials") || strings.Contains(key, ".webhooks") {
		fields, ok := value.(map[string]any)
		if !ok {
			return value
		}
		result := make(map[string]string, len(fields))
		for name, item := range fields {
			if text, ok := item.(string); ok {
				result[name] = text
			}
		}
		return result
	}
	if strings.Contains(key, ".providers") {
		items, ok := value.([]any)
		if !ok {
			return value
		}
		providers := make([]map[string]any, 0, len(items))
		for _, item := range items {
			if provider, ok := item.(map[string]any); ok {
				providers = append(providers, provider)
			}
		}
		return providers
	}
	return value
}

func serverConfigWithoutSecrets(cfg *Config) Config {
	copy := *cfg
	copy.ConfigPath.Dir = ""
	copy.Server.Contact.Admin.Webhooks = nil
	copy.Server.Contact.Security.Webhooks = nil
	copy.Server.Contact.Abuse.Webhooks = nil
	copy.Server.Security.EncryptionKey = ""
	copy.Server.Security.EncryptionKeyVersion = 0
	copy.Server.Token = ""
	copy.Server.Agents.SigningKey = ""
	copy.Server.Notifications.Email.SMTP.Password = ""
	copy.Server.Cache.Password = ""
	if urlHasCredential(copy.Server.Cache.URL) {
		copy.Server.Cache.URL = ""
	}
	copy.Server.Database.Password = ""
	copy.Server.Database.Token = ""
	if databaseStringHasCredential(copy.Server.Database.URL) {
		if redacted := redactNativeDatabaseString(copy.Server.Database.URL); redacted != "" {
			copy.Server.Database.URL = redacted
		} else {
			copy.Server.Database.URL = ""
		}
	}
	copy.Server.Backup.Encryption.Password = ""
	copy.Server.Pages.Contact.CaptchaSecretKey = ""
	copy.Server.SSL.LetsEncrypt.DNSCredentials = nil
	copy.Server.Metrics.Auth.Tokens = MetricsTokens{}
	copy.Metrics.Prometheus.Token = ""
	copy.Metrics.Grafana.Token = ""
	copy.Metrics.Loki.PushToken = ""
	copy.Metrics.Loki.StatusToken = ""
	copy.Metrics.Loki.Token = LokiToken{}
	copy.Metrics.Loki.User = ""
	copy.Metrics.Loki.Username = ""
	copy.Metrics.Loki.Password = ""
	copy.Security.EncryptionKey = ""
	copy.Security.EncryptionKeyVersion = 0
	copy.Security.EncryptionKeyRotatedAt = ""
	copy.BackupPath.Encryption.Password = ""
	copy.Page.Contact.CaptchaConfig.SecretKey = ""
	copy.SSL.LetsEncrypt.DNS.Credentials = nil
	copy.Agent.SigningKey = ""
	copy.Notify.Email.SMTP.Password = ""
	copy.Builds.EgressProxyToken = ""
	copy.Contact.Admin.Webhooks = nil
	copy.Contact.Security.Webhooks = nil
	copy.Contact.Abuse.Webhooks = nil
	copy.Contact.General.Webhooks = nil
	for index := range copy.Auth.OIDC.Providers {
		delete(copy.Auth.OIDC.Providers[index], "client_secret")
	}
	for index := range copy.Auth.LDAP.Providers {
		delete(copy.Auth.LDAP.Providers[index], "bind_password")
	}
	for index := range copy.Auth.SAML.Providers {
		delete(copy.Auth.SAML.Providers[index], "sp_private_key_pem")
	}
	copy.DB.Database.Password = ""
	copy.DB.Database.Token = ""
	if databaseStringHasCredential(copy.DB.Database.URL) {
		copy.DB.Database.URL = ""
	}
	copy.DB.Cluster = publicDatabaseCluster(copy.DB.Cluster)
	copy.DB.Cache.Cache.Password = ""
	if urlHasCredential(copy.DB.Cache.Cache.URL) {
		copy.DB.Cache.Cache.URL = ""
	}
	copy.Server.Auth.OIDC.Providers = cloneProviderList(cfg.Server.Auth.OIDC.Providers)
	copy.Server.Auth.LDAP.Providers = cloneProviderList(cfg.Server.Auth.LDAP.Providers)
	copy.Server.Auth.SAML.Providers = cloneProviderList(cfg.Server.Auth.SAML.Providers)
	for _, provider := range copy.Server.Auth.OIDC.Providers {
		delete(provider, "client_secret")
	}
	for _, provider := range copy.Server.Auth.LDAP.Providers {
		delete(provider, "bind_password")
	}
	for _, provider := range copy.Server.Auth.SAML.Providers {
		delete(provider, "sp_private_key_pem")
	}
	for _, role := range contactRoles(&copy.Server.Contact) {
		role.role.WebhookSecrets = nil
	}
	return copy
}

func loadSecrets(cfg *Config, readOnly ...bool) {
	path := cfg.secretsPath
	dnsCredentialFile := cfg.Server.SSL.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_FILE"]
	noWrites := len(readOnly) > 0 && readOnly[0]
	if !noWrites {
		if err := ensureConfigMode(path); err != nil {
			cfg.markSecretsUnavailable(0)
			cfg.warnf("ignoring secrets file %s: cannot secure private file: %v", path, err)
			cfg.secretsWriteBlocked = true
			return
		}
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		cfg.markSecretsUnavailable(0)
		cfg.warnf("ignoring secrets file %s: %v", path, err)
		cfg.secretsWriteBlocked = true
		return
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		cfg.markSecretsUnavailable(yamlErrorLine(err.Error()))
		cfg.warnf("ignoring unparseable secrets file %s: %v", path, err)
		cfg.secretsWriteBlocked = true
		return
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		line := 0
		if len(document.Content) > 0 {
			line = document.Content[0].Line
		}
		cfg.markSecretsUnavailable(line)
		cfg.warnf("ignoring invalid secrets file %s: root value must be a mapping", path)
		cfg.secretsWriteBlocked = true
		return
	}
	root := document.Content[0]
	warnNonSecretValues(root, "", path, &cfg.warnings)
	selected := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	var warnings []string
	for _, secret := range configuredSecretPaths() {
		matches := findYAMLPath(root, secret.source)
		switch len(matches) {
		case 0:
			continue
		case 1:
			secretPath := strings.Join(secret.source, ".")
			credentialed := urlHasCredential(nodeString(matches[0]))
			if secretPath == "db.url" {
				credentialed = databaseStringHasCredential(nodeString(matches[0]))
			}
			if (secretPath == "db.cache.url" || secretPath == "db.url") && !credentialed {
				warnings = append(warnings, fmt.Sprintf("non-secret URL in %s at line %d key %s; ignored", path, matches[0].Line, secretPath))
				continue
			}
			selectedValue := cloneYAMLNode(matches[0])
			if secretPath == "ssl.letsencrypt.dns.credentials" && selectedValue.Kind == yaml.MappingNode {
				removeYAMLMappingKey(selectedValue, "DNSUPDATE_TSIG_FILE")
			}
			if secretPath == "auth.oidc.providers" || secretPath == "auth.ldap.providers" || secretPath == "auth.saml.providers" {
				secretField := "client_secret"
				switch secretPath {
				case "auth.ldap.providers":
					secretField = "bind_password"
				case "auth.saml.providers":
					secretField = "sp_private_key_pem"
				}
				if secretPath == "auth.saml.providers" {
					filterSAMLPrivateKeyNode(selectedValue, cfg.Server.Auth.SAML.Providers, path, &warnings)
				} else {
					filterProviderSecretNode(selectedValue, secretField, path, &warnings)
				}
				if selectedValue.Kind == yaml.SequenceNode && len(selectedValue.Content) == 0 {
					continue
				}
			}
			setYAMLPath(selected, secret.target, selectedValue)
		default:
			setYAMLPath(selected, secret.target, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null", Line: matches[0].Line})
			warnings = append(warnings, fmt.Sprintf("duplicate key in %s at line %d key %s; reset to default", path, matches[0].Line, strings.Join(secret.source, ".")))
		}
	}
	loadDatabaseClusterSecrets(root, selected, path, &warnings)
	applyConfigNode(selected, reflect.ValueOf(cfg).Elem(), reflect.ValueOf(*DefaultConfig()), "", path, &warnings)
	cfg.syncConfigRootsToServer()
	cfg.syncDatabaseFromCanonical()
	if dnsCredentialFile != "" {
		if cfg.Server.SSL.LetsEncrypt.DNSCredentials == nil {
			cfg.Server.SSL.LetsEncrypt.DNSCredentials = make(map[string]string)
		}
		cfg.Server.SSL.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_FILE"] = dnsCredentialFile
		cfg.SetSource("ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_FILE", "server.yml/server.d")
	}
	registerConfigSources(cfg, selected, path, warnings)
	for _, warning := range warnings {
		cfg.warnf("%s", warning)
	}
	loadContactWebhookSecrets(cfg, root, path)
}

func (cfg *Config) markSecretsUnavailable(line int) {
	cfg.secretsUnavailable = true
	cfg.secretsErrorLine = line
}

func yamlErrorLine(message string) int {
	index := strings.Index(message, "line ")
	if index < 0 {
		return 0
	}
	start := index + len("line ")
	end := start
	for end < len(message) && message[end] >= '0' && message[end] <= '9' {
		end++
	}
	if end == start {
		return 0
	}
	line, err := strconv.Atoi(message[start:end])
	if err != nil {
		return 0
	}
	return line
}

type configSecretPath struct {
	source []string
	target []string
}

func configuredSecretPaths() []configSecretPath {
	paths := []configSecretPath{
		{source: []string{"server", "operator_token"}, target: []string{"server", "operator_token"}},
		{source: []string{"security", "encryption_key"}, target: []string{"security", "encryption_key"}},
		{source: []string{"security", "encryption_key_version"}, target: []string{"security", "encryption_key_version"}},
		{source: []string{"security", "encryption_key_rotated_at"}, target: []string{"security", "encryption_key_rotated_at"}},
		{source: []string{"agent", "signing_key"}, target: []string{"agent", "signing_key"}},
		{source: []string{"notify", "email", "smtp", "password"}, target: []string{"notify", "email", "smtp", "password"}},
		{source: []string{"db", "cache", "password"}, target: []string{"db", "cache", "password"}},
		{source: []string{"db", "cache", "url"}, target: []string{"db", "cache", "url"}},
		{source: []string{"db", "password"}, target: []string{"db", "password"}},
		{source: []string{"db", "token"}, target: []string{"db", "token"}},
		{source: []string{"db", "url"}, target: []string{"db", "url"}},
		{source: []string{"backup", "encryption", "password"}, target: []string{"backup", "encryption", "password"}},
		{source: []string{"page", "contact", "captcha", "secret_key"}, target: []string{"page", "contact", "captcha", "secret_key"}},
		{source: []string{"ssl", "letsencrypt", "dns", "credentials"}, target: []string{"ssl", "letsencrypt", "dns", "credentials"}},
		{source: []string{"metric", "prometheus", "token"}, target: []string{"metric", "prometheus", "token"}},
		{source: []string{"metric", "grafana", "token"}, target: []string{"metric", "grafana", "token"}},
		{source: []string{"metric", "loki", "push_token"}, target: []string{"metric", "loki", "push_token"}},
		{source: []string{"metric", "loki", "status_token"}, target: []string{"metric", "loki", "status_token"}},
		{source: []string{"metric", "loki", "password"}, target: []string{"metric", "loki", "password"}},
		{source: []string{"builds", "egress_proxy_token"}, target: []string{"builds", "egress_proxy_token"}},
		{source: []string{"auth", "oidc", "providers"}, target: []string{"auth", "oidc", "providers"}},
		{source: []string{"auth", "ldap", "providers"}, target: []string{"auth", "ldap", "providers"}},
		{source: []string{"auth", "saml", "providers"}, target: []string{"auth", "saml", "providers"}},
	}
	return paths
}

func cloneStringMap(values map[string]string) map[string]string {
	copy := make(map[string]string, len(values))
	for key, value := range values {
		copy[key] = value
	}
	return copy
}

func decryptAgentSigningKey(cfg *Config) bool {
	key := &cfg.Server.Agents.SigningKey
	if *key == "" || !strings.HasPrefix(*key, "enc:") {
		return *key != ""
	}
	version := cfg.Server.Security.EncryptionKeyVersion
	if version < 1 {
		version = 1
	}
	cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
	if err == nil {
		var plaintext string
		plaintext, err = cipher.DecryptString(strings.TrimPrefix(*key, "enc:"))
		if err == nil {
			*key = plaintext
			return false
		}
	}
	cfg.warnf("ignoring unreadable agent signing key")
	*key = ""
	return false
}

func protectAgentSigningKey(cfg *Config, values []storedSecret) error {
	for i := range values {
		if strings.Join(values[i].path, ".") != "agent.signing_key" {
			continue
		}
		key, ok := values[i].value.(string)
		if !ok || key == "" {
			return nil
		}
		if strings.HasPrefix(key, "enc:") {
			version := cfg.Server.Security.EncryptionKeyVersion
			if version < 1 {
				version = 1
			}
			cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
			if err != nil {
				return fmt.Errorf("config: cannot validate encrypted agent signing key")
			}
			if _, err := cipher.DecryptString(strings.TrimPrefix(key, "enc:")); err != nil {
				return fmt.Errorf("config: encrypted agent signing key is unreadable")
			}
			return nil
		}
		version := cfg.Server.Security.EncryptionKeyVersion
		if version < 1 {
			version = 1
		}
		cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
		if err != nil {
			return fmt.Errorf("config: cannot encrypt agent signing key without a valid server encryption key")
		}
		sealed, err := cipher.EncryptString(key)
		if err != nil {
			return fmt.Errorf("config: cannot encrypt agent signing key")
		}
		values[i].value = "enc:" + sealed
		return nil
	}
	return nil
}

func decryptDNSCredentials(cfg *Config) bool {
	credentials := cfg.Server.SSL.LetsEncrypt.DNSCredentials
	if len(credentials) == 0 {
		return false
	}
	version := cfg.Server.Security.EncryptionKeyVersion
	if version < 1 {
		version = 1
	}
	cipher, cipherErr := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
	needsEncryption := false
	for name, value := range credentials {
		if name == "DNSUPDATE_TSIG_FILE" {
			continue
		}
		if !strings.HasPrefix(value, "enc:") {
			needsEncryption = true
			continue
		}
		if cipherErr != nil {
			cfg.warnf("ignoring unreadable DNS credential for %s", name)
			delete(credentials, name)
			continue
		}
		plaintext, err := cipher.DecryptString(strings.TrimPrefix(value, "enc:"))
		if err != nil {
			cfg.warnf("ignoring unreadable DNS credential for %s", name)
			delete(credentials, name)
			continue
		}
		credentials[name] = plaintext
	}
	return needsEncryption
}

func protectDNSCredentialValues(cfg *Config, values []storedSecret) error {
	var credentialSecret *storedSecret
	for i := range values {
		if strings.Join(values[i].path, ".") == "ssl.letsencrypt.dns.credentials" {
			credentialSecret = &values[i]
			break
		}
	}
	if credentialSecret == nil {
		return nil
	}
	credentials, ok := credentialSecret.value.(map[string]string)
	if !ok || len(credentials) == 0 {
		return nil
	}
	if strings.TrimSpace(cfg.Server.Security.EncryptionKey) == "" {
		return fmt.Errorf("config: DNS credentials require security.encryption_key")
	}
	version := cfg.Server.Security.EncryptionKeyVersion
	if version < 1 {
		version = 1
	}
	cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
	if err != nil {
		return fmt.Errorf("config: cannot encrypt DNS credentials without a valid server encryption key")
	}
	encrypted := make(map[string]string, len(credentials))
	for name, value := range credentials {
		if strings.HasPrefix(value, "enc:") {
			if _, err := cipher.DecryptString(strings.TrimPrefix(value, "enc:")); err != nil {
				return fmt.Errorf("config: encrypted DNS credential is unreadable for %s", name)
			}
			encrypted[name] = value
			continue
		}
		sealed, err := cipher.EncryptString(value)
		if err != nil {
			return fmt.Errorf("config: cannot encrypt DNS credential %s", name)
		}
		encrypted[name] = "enc:" + sealed
	}
	credentialSecret.value = encrypted
	return nil
}

func decryptBackupPassword(cfg *Config) bool {
	password := &cfg.Server.Backup.Encryption.Password
	if *password == "" {
		return false
	}
	if !strings.HasPrefix(*password, "enc:") {
		return true
	}
	version := cfg.Server.Security.EncryptionKeyVersion
	if version < 1 {
		version = 1
	}
	cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
	if err != nil {
		cfg.warnf("ignoring unreadable backup encryption password")
		*password = ""
		return false
	}
	plaintext, err := cipher.DecryptString(strings.TrimPrefix(*password, "enc:"))
	if err != nil {
		cfg.warnf("ignoring unreadable backup encryption password")
		*password = ""
		return false
	}
	*password = plaintext
	return false
}

func backupPasswordNeedsEncryption(cfg *Config) bool {
	password := cfg.Server.Backup.Encryption.Password
	return password != "" && !strings.HasPrefix(password, "enc:")
}

func protectBackupPasswordValue(cfg *Config, values []storedSecret) error {
	for i := range values {
		if strings.Join(values[i].path, ".") != "backup.encryption.password" {
			continue
		}
		password, ok := values[i].value.(string)
		if !ok || password == "" {
			return nil
		}
		if strings.HasPrefix(password, "enc:") {
			version := cfg.Server.Security.EncryptionKeyVersion
			if version < 1 {
				version = 1
			}
			cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
			if err != nil {
				return fmt.Errorf("config: cannot validate encrypted backup password")
			}
			if _, err := cipher.DecryptString(strings.TrimPrefix(password, "enc:")); err != nil {
				return fmt.Errorf("config: encrypted backup password is unreadable")
			}
			return nil
		}
		if strings.TrimSpace(cfg.Server.Security.EncryptionKey) == "" {
			return fmt.Errorf("config: backup encryption password requires security.encryption_key")
		}
		version := cfg.Server.Security.EncryptionKeyVersion
		if version < 1 {
			version = 1
		}
		cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
		if err != nil {
			return fmt.Errorf("config: cannot encrypt backup password without a valid server encryption key")
		}
		sealed, err := cipher.EncryptString(password)
		if err != nil {
			return fmt.Errorf("config: cannot encrypt backup password")
		}
		values[i].value = "enc:" + sealed
		return nil
	}
	return nil
}

func decryptSAMLPrivateKeys(cfg *Config) bool {
	version := cfg.Server.Security.EncryptionKeyVersion
	if version < 1 {
		version = 1
	}
	cipher, cipherErr := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
	needsEncryption := false
	for _, provider := range cfg.Server.Auth.SAML.Providers {
		if !samlProviderAutoGeneratesCert(cfg.Server.Auth.SAML.Providers, providerName(provider)) {
			continue
		}
		value, _ := provider["sp_private_key_pem"].(string)
		if value == "" {
			continue
		}
		if !strings.HasPrefix(value, "enc:") {
			needsEncryption = true
			continue
		}
		if cipherErr != nil {
			cfg.warnf("ignoring unreadable SAML SP private key for provider %s", providerName(provider))
			delete(provider, "sp_private_key_pem")
			continue
		}
		plaintext, err := cipher.DecryptString(strings.TrimPrefix(value, "enc:"))
		if err != nil {
			cfg.warnf("ignoring unreadable SAML SP private key for provider %s", providerName(provider))
			delete(provider, "sp_private_key_pem")
			continue
		}
		provider["sp_private_key_pem"] = plaintext
	}
	return needsEncryption
}

func protectSAMLPrivateKeyValues(cfg *Config, values []storedSecret) error {
	var providerSecret *storedSecret
	for i := range values {
		if strings.Join(values[i].path, ".") == "auth.saml.providers" {
			providerSecret = &values[i]
			break
		}
	}
	if providerSecret == nil {
		return nil
	}
	providers, ok := providerSecret.value.([]map[string]any)
	if !ok {
		return nil
	}
	if strings.TrimSpace(cfg.Server.Security.EncryptionKey) == "" {
		return fmt.Errorf("config: SAML SP private keys require security.encryption_key")
	}
	version := cfg.Server.Security.EncryptionKeyVersion
	if version < 1 {
		version = 1
	}
	cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
	if err != nil {
		return fmt.Errorf("config: cannot encrypt SAML SP private keys without a valid server encryption key")
	}
	for _, provider := range providers {
		value, _ := provider["sp_private_key_pem"].(string)
		if value == "" {
			continue
		}
		if strings.HasPrefix(value, "enc:") {
			if _, err := cipher.DecryptString(strings.TrimPrefix(value, "enc:")); err != nil {
				return fmt.Errorf("config: encrypted SAML SP private key is unreadable for provider %s", providerName(provider))
			}
			continue
		}
		sealed, err := cipher.EncryptString(value)
		if err != nil {
			return fmt.Errorf("config: cannot encrypt SAML SP private key for provider %s", providerName(provider))
		}
		provider["sp_private_key_pem"] = "enc:" + sealed
	}
	return nil
}

// SetRestoredBackupPassword encrypts a new scheduled-backup password into
// the restored secrets document using the restored server encryption key.
func SetRestoredBackupPassword(serverYAML, secretsYAML []byte, password string) ([]byte, error) {
	if password == "" {
		return nil, fmt.Errorf("config: scheduled-backup password is required")
	}
	var cfg Config
	if err := yaml.Unmarshal(serverYAML, &cfg); err != nil {
		return nil, fmt.Errorf("config: parse restored server configuration: %w", err)
	}
	cfg.syncConfigRootsToServer()
	var secretConfig Config
	if len(secretsYAML) > 0 {
		if err := yaml.Unmarshal(secretsYAML, &secretConfig); err != nil {
			return nil, fmt.Errorf("config: parse restored secrets file: %w", err)
		}
		secretConfig.syncConfigRootsToServer()
		if secretConfig.Server.Security.EncryptionKey != "" {
			cfg.Server.Security.EncryptionKey = secretConfig.Server.Security.EncryptionKey
		}
		if secretConfig.Server.Security.EncryptionKeyVersion > 0 {
			cfg.Server.Security.EncryptionKeyVersion = secretConfig.Server.Security.EncryptionKeyVersion
		}
	}
	if strings.TrimSpace(cfg.Server.Security.EncryptionKey) == "" {
		return nil, fmt.Errorf("config: restored server configuration has no encryption key")
	}
	version := cfg.Server.Security.EncryptionKeyVersion
	if version < 1 {
		version = 1
	}
	cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, version)
	if err != nil {
		return nil, fmt.Errorf("config: restored server encryption key is invalid")
	}
	sealed, err := cipher.EncryptString(password)
	if err != nil {
		return nil, fmt.Errorf("config: cannot encrypt scheduled-backup password")
	}
	root := emptyYAMLMap()
	if len(secretsYAML) > 0 {
		var document yaml.Node
		if err := yaml.Unmarshal(secretsYAML, &document); err != nil {
			return nil, fmt.Errorf("config: parse restored secrets file: %w", err)
		}
		if len(document.Content) > 0 {
			if document.Content[0].Kind != yaml.MappingNode {
				return nil, fmt.Errorf("config: restored secrets file must contain a mapping")
			}
			root = cloneYAMLNode(document.Content[0])
		}
	}
	setYAMLPath(root, []string{"backup", "encryption", "password"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enc:" + sealed})
	return yaml.Marshal(root)
}

func providerSecretEntries(providers []map[string]any, secretField string) []map[string]any {
	var values []map[string]any
	for _, provider := range providers {
		name := providerName(provider)
		secret, _ := provider[secretField].(string)
		if name == "" || secret == "" {
			continue
		}
		values = append(values, map[string]any{"name": name, secretField: secret})
	}
	return values
}

func generatedSAMLPrivateKeyEntries(providers []map[string]any) []map[string]any {
	var values []map[string]any
	for _, provider := range providers {
		if configured, ok := provider["auto_generate_cert"]; ok {
			enabled, ok := configured.(bool)
			if !ok || !enabled {
				continue
			}
		}
		name := providerName(provider)
		privateKey, _ := provider["sp_private_key_pem"].(string)
		if name != "" && privateKey != "" {
			values = append(values, map[string]any{"name": name, "sp_private_key_pem": privateKey})
		}
	}
	return values
}

func cloneProviderList(providers []map[string]any) []map[string]any {
	copy := make([]map[string]any, len(providers))
	for i, provider := range providers {
		copy[i] = cloneProviderMap(provider)
	}
	return copy
}

func saveSecretValues(path string, values []storedSecret, remove ...[]string) error {
	if err := ensureConfigMode(path); err != nil {
		return fmt.Errorf("config: secure secrets file %s: %w", path, err)
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	data, err := os.ReadFile(path)
	if err == nil {
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("config: cannot update unparseable secrets file %s: %w", path, err)
		}
		if len(document.Content) > 0 && document.Content[0].Kind == yaml.MappingNode {
			root = document.Content[0]
		} else if len(document.Content) > 0 {
			return fmt.Errorf("config: cannot update secrets file %s: root value must be a mapping", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("config: read secrets file %s: %w", path, err)
	}
	for _, secret := range values {
		encoded, err := yaml.Marshal(secret.value)
		if err != nil {
			return fmt.Errorf("config: marshal secret value for %s", strings.Join(secret.path, "."))
		}
		var document yaml.Node
		if err := yaml.Unmarshal(encoded, &document); err != nil || len(document.Content) == 0 {
			return fmt.Errorf("config: encode secret value for %s", strings.Join(secret.path, "."))
		}
		setYAMLPath(root, secret.path, cloneYAMLNode(document.Content[0]))
	}
	for _, keyPath := range remove {
		removeSecretYAMLPath(root, keyPath)
	}
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("config: marshal secrets file %s: %w", path, err)
	}
	return writePrivateAtomic(path, encoded, ".secrets.yml-*")
}

// StageEncryptionKey writes the next encryption key generation beside the
// active secrets file without making it active. The staged file contains the
// full existing secrets document so the later rename cannot discard settings.
func (c *Config) StageEncryptionKey(key string, version int) error {
	if c == nil || strings.TrimSpace(c.SecretsFile()) == "" {
		return fmt.Errorf("config: secrets file path is unavailable")
	}
	if c.SecretsUnavailable() || c.secretsWriteBlocked {
		return fmt.Errorf("config: secrets file is unavailable for key rotation")
	}
	if c.SourceReadOnly("security.encryption_key") || c.SourceReadOnly("security.encryption_key_version") {
		return fmt.Errorf("config: encryption key is supplied by a read-only source")
	}
	oldCipher, err := security.NewCipher(c.Server.Security.EncryptionKey, c.Server.Security.EncryptionKeyVersion)
	if err != nil {
		return fmt.Errorf("config: active encryption key is invalid")
	}
	if version != c.Server.Security.EncryptionKeyVersion+1 {
		return fmt.Errorf("config: staged encryption key version must be the next generation")
	}
	newCipher, err := security.NewCipher(key, version)
	if err != nil {
		return fmt.Errorf("config: invalid staged encryption key")
	}
	if strings.TrimSpace(key) == strings.TrimSpace(c.Server.Security.EncryptionKey) {
		return fmt.Errorf("config: staged encryption key must differ from the active key")
	}
	activePath := c.SecretsFile()
	stagedPath := activePath + ".new"
	if _, err := os.Lstat(stagedPath); err == nil {
		return fmt.Errorf("config: staged secrets file already exists")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("config: inspect staged secrets file: %w", err)
	}
	if err := ensureConfigMode(activePath); err != nil {
		return fmt.Errorf("config: secure secrets file %s: %w", activePath, err)
	}
	data, err := os.ReadFile(activePath)
	if err != nil {
		return fmt.Errorf("config: read active secrets file: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("config: cannot stage encryption key from unparseable secrets file")
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("config: cannot stage encryption key: secrets root must be a mapping")
	}
	root := document.Content[0]
	if err := rekeySecretValues(root, oldCipher, newCipher); err != nil {
		return err
	}
	setYAMLPath(root, []string{"security", "encryption_key"}, yamlStringNode(key))
	setYAMLPath(root, []string{"security", "encryption_key_version"}, yamlIntNode(version))
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("config: encode staged secrets file: %w", err)
	}
	if err := writePrivateAtomic(stagedPath, encoded, ".secrets.yml-stage-*"); err != nil {
		return err
	}
	return nil
}

func rekeySecretValues(node *yaml.Node, oldCipher, newCipher *security.Cipher) error {
	switch node.Kind {
	case yaml.MappingNode:
		for i := 1; i < len(node.Content); i += 2 {
			if err := rekeySecretValues(node.Content[i], oldCipher, newCipher); err != nil {
				return err
			}
		}
	case yaml.SequenceNode, yaml.DocumentNode:
		for _, child := range node.Content {
			if err := rekeySecretValues(child, oldCipher, newCipher); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		sealed, ok := strings.CutPrefix(node.Value, "enc:")
		if !ok {
			return nil
		}
		plaintext, err := oldCipher.DecryptString(sealed)
		if err != nil {
			return fmt.Errorf("config: cannot rotate an encrypted secrets-file value")
		}
		replacement, err := newCipher.EncryptString(plaintext)
		if err != nil {
			return fmt.Errorf("config: cannot re-encrypt a secrets-file value")
		}
		node.Value = "enc:" + replacement
	}
	return nil
}

// StagedEncryptionKey returns the key generation in secrets.yml.new when a
// staged rotation is available for startup recovery.
func (c *Config) StagedEncryptionKey() (key string, version int, exists bool, err error) {
	if c == nil || strings.TrimSpace(c.SecretsFile()) == "" {
		return "", 0, false, fmt.Errorf("config: secrets file path is unavailable")
	}
	path := c.SecretsFile() + ".new"
	if err := ensureConfigMode(path); err != nil {
		return "", 0, false, fmt.Errorf("config: secure staged secrets file: %w", err)
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, fmt.Errorf("config: read staged secrets file: %w", err)
	}
	var staged struct {
		Security struct {
			EncryptionKey        string `yaml:"encryption_key"`
			EncryptionKeyVersion int    `yaml:"encryption_key_version"`
		} `yaml:"security"`
	}
	if err := yaml.Unmarshal(data, &staged); err != nil {
		return "", 0, false, fmt.Errorf("config: parse staged secrets file")
	}
	if _, err := security.NewCipher(staged.Security.EncryptionKey, staged.Security.EncryptionKeyVersion); err != nil {
		return "", 0, false, fmt.Errorf("config: staged secrets file has an invalid encryption key")
	}
	return staged.Security.EncryptionKey, staged.Security.EncryptionKeyVersion, true, nil
}

// DiscardStagedEncryptionKey removes a staged key only when it matches the
// value created by the caller. Callers must use it only before committing the
// wrapped previous key to the database.
func (c *Config) DiscardStagedEncryptionKey(key string, version int) error {
	stagedKey, stagedVersion, exists, err := c.StagedEncryptionKey()
	if err != nil || !exists {
		return err
	}
	if stagedVersion != version || subtle.ConstantTimeCompare([]byte(stagedKey), []byte(key)) != 1 {
		return fmt.Errorf("config: staged encryption key does not match the requested cleanup")
	}
	path := c.SecretsFile() + ".new"
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("config: remove staged secrets file: %w", err)
	}
	if err := syncPrivateDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("config: sync staged secrets removal: %w", err)
	}
	return nil
}

// ActivateStagedEncryptionKey atomically replaces secrets.yml with the staged
// file after the caller has durably stored the wrapped previous key.
func (c *Config) ActivateStagedEncryptionKey() error {
	key, version, exists, err := c.StagedEncryptionKey()
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("config: staged secrets file is unavailable")
	}
	if version != c.Server.Security.EncryptionKeyVersion+1 {
		return fmt.Errorf("config: staged encryption key version is not the next generation")
	}
	oldKey := c.Server.Security.EncryptionKey
	oldVersion := c.Server.Security.EncryptionKeyVersion
	c.Server.Security.EncryptionKey = key
	c.Server.Security.EncryptionKeyVersion = version
	c.Security.EncryptionKey = key
	c.Security.EncryptionKeyVersion = version
	snapshot, err := cloneConfigSnapshot(c)
	if err != nil {
		c.Server.Security.EncryptionKey = oldKey
		c.Server.Security.EncryptionKeyVersion = oldVersion
		c.Security.EncryptionKey = oldKey
		c.Security.EncryptionKeyVersion = oldVersion
		return fmt.Errorf("config: snapshot staged encryption key: %w", err)
	}
	if err := os.Rename(c.SecretsFile()+".new", c.SecretsFile()); err != nil {
		c.Server.Security.EncryptionKey = oldKey
		c.Server.Security.EncryptionKeyVersion = oldVersion
		c.Security.EncryptionKey = oldKey
		c.Security.EncryptionKeyVersion = oldVersion
		return fmt.Errorf("config: activate staged secrets file: %w", err)
	}
	c.snapshot = snapshot
	if err := syncPrivateDirectory(filepath.Dir(c.SecretsFile())); err != nil {
		return fmt.Errorf("config: sync activated secrets file: %w", err)
	}
	return nil
}

func yamlStringNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func yamlIntNode(value int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(value)}
}

func syncPrivateDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

// RemoveBackupPasswordSecret deletes the scheduled-backup password from secrets.yml.
func (c *Config) RemoveBackupPasswordSecret() error {
	path := c.secretsPath
	if path == "" {
		path = filepath.Join(filepath.Dir(c.path), "secrets.yml")
	}
	if err := ensureConfigMode(path); err != nil {
		return fmt.Errorf("config: secure secrets file %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("config: read secrets file %s: %w", path, err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("config: cannot update unparseable secrets file %s: %w", path, err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("config: cannot update secrets file %s: root value must be a mapping", path)
	}
	if !removeSecretYAMLPath(document.Content[0], []string{"backup", "encryption", "password"}) {
		return nil
	}
	encoded, err := yaml.Marshal(document.Content[0])
	if err != nil {
		return fmt.Errorf("config: marshal secrets file %s: %w", path, err)
	}
	return writePrivateAtomic(path, encoded, ".secrets.yml-*")
}

func removeSecretYAMLPath(mapping *yaml.Node, path []string) bool {
	if mapping.Kind != yaml.MappingNode || len(path) == 0 {
		return false
	}
	child, index, ok := mappingValue(mapping, path[0])
	if !ok {
		return false
	}
	if len(path) == 1 {
		removeMappingEntry(mapping, index)
		return true
	}
	if !removeSecretYAMLPath(child, path[1:]) {
		return false
	}
	if child.Kind == yaml.MappingNode && len(child.Content) == 0 {
		removeMappingEntry(mapping, index)
	}
	return true
}

func removeYAMLMappingKey(mapping *yaml.Node, key string) bool {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content = append(mapping.Content[:i], mapping.Content[i+2:]...)
			i -= 2
			changed = true
		}
	}
	return changed
}

func moveInlineSecretsFromFile(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return false, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return false, fmt.Errorf("root value must be a mapping")
	}
	root := document.Content[0]
	if !stripInlineSecrets(root) {
		return false, nil
	}
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return false, err
	}
	if err := writePrivateAtomic(path, encoded, ".secrets-move-*"); err != nil {
		return false, err
	}
	return true, nil
}

func stripInlineSecrets(root *yaml.Node) bool {
	changed := false
	for _, secret := range configuredSecretPaths() {
		if secret.source[0] == "server" && (secret.source[1] == "auth" || secret.source[1] == "contact") {
			continue
		}
		key := strings.Join(secret.source, ".")
		if key == "db.cache.url" || key == "db.url" {
			for _, match := range findYAMLPath(root, secret.source) {
				credentialed := urlHasCredential(nodeString(match))
				if key == "db.url" {
					credentialed = databaseStringHasCredential(nodeString(match))
				}
				if credentialed {
					changed = removeYAMLPath(root, secret.source) || changed
				}
			}
			continue
		}
		if key == "ssl.letsencrypt.dns.credentials" {
			changed = stripDNSCredentialSecrets(root, secret.source) || changed
			continue
		}
		changed = removeYAMLPath(root, secret.source) || changed
	}
	changed = stripProviderSecretFields(root, []string{"auth", "oidc", "providers"}, "client_secret") || changed
	changed = stripProviderSecretFields(root, []string{"auth", "ldap", "providers"}, "bind_password") || changed
	changed = stripProviderSecretFields(root, []string{"auth", "saml", "providers"}, "sp_private_key_pem") || changed
	for _, role := range []string{"admin", "security", "abuse", "support"} {
		changed = stripWebhookURLs(root, []string{"contact", role, "webhooks"}) || changed
	}
	return changed
}

func stripDNSCredentialSecrets(root *yaml.Node, path []string) bool {
	changed := false
	for _, mapping := range findYAMLPath(root, path) {
		if mapping.Kind != yaml.MappingNode {
			changed = removeYAMLPath(root, path) || changed
			continue
		}
		kept := make([]*yaml.Node, 0, 2)
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if mapping.Content[i].Value == "DNSUPDATE_TSIG_FILE" {
				kept = append(kept, mapping.Content[i], mapping.Content[i+1])
			} else {
				changed = true
			}
		}
		mapping.Content = kept
		if len(kept) == 0 {
			changed = removeYAMLPath(root, path) || changed
		}
	}
	return changed
}

func removeYAMLPath(root *yaml.Node, path []string) bool {
	if root == nil || root.Kind != yaml.MappingNode || len(path) == 0 {
		return false
	}
	changed := false
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			root.Content = append(root.Content[:index], root.Content[index+2:]...)
			index -= 2
			changed = true
			continue
		}
		changed = removeYAMLPath(root.Content[index+1], path[1:]) || changed
	}
	return changed
}

func stripProviderSecretFields(root *yaml.Node, path []string, field string) bool {
	changed := false
	for _, providers := range findYAMLPath(root, path) {
		if providers.Kind != yaml.SequenceNode {
			continue
		}
		for _, provider := range providers.Content {
			changed = removeYAMLMappingKey(provider, field) || changed
		}
	}
	return changed
}

func stripWebhookURLs(root *yaml.Node, path []string) bool {
	changed := false
	for _, hooks := range findYAMLPath(root, path) {
		if hooks.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(hooks.Content); index += 2 {
				changed = removeYAMLMappingKey(hooks, hooks.Content[index].Value) || changed
			}
			continue
		}
		if hooks.Kind == yaml.SequenceNode {
			for _, hook := range hooks.Content {
				changed = removeYAMLMappingKey(hook, "url") || changed
			}
		}
	}
	return changed
}

func writePrivateAtomic(path string, data []byte, pattern string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return fmt.Errorf("config: create temporary file for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: secure temporary file for %s: %w", path, err)
	}
	if err := paths.EnforcePrivateFileACL(tmpPath); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: secure private ACL for %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: write temporary file for %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: sync temporary file for %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config: close temporary file for %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("config: replace %s: %w", path, err)
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(filepath.Dir(path))
		if err != nil {
			return fmt.Errorf("config: open directory for %s: %w", path, err)
		}
		defer func() { _ = dir.Close() }()
		if err := dir.Sync(); err != nil {
			return fmt.Errorf("config: sync directory for %s: %w", path, err)
		}
	}
	return nil
}

func setYAMLPath(root *yaml.Node, path []string, value *yaml.Node) {
	if len(path) == 0 || root.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			root.Content[i+1] = value
			return
		}
		if root.Content[i+1].Kind != yaml.MappingNode {
			root.Content[i+1] = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		}
		setYAMLPath(root.Content[i+1], path[1:], value)
		return
	}
	key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[0]}
	if len(path) == 1 {
		root.Content = append(root.Content, key, value)
		return
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	root.Content = append(root.Content, key, child)
	setYAMLPath(child, path[1:], value)
}

func findYAMLPath(root *yaml.Node, path []string) []*yaml.Node {
	if len(path) == 0 || root.Kind != yaml.MappingNode {
		return nil
	}
	var matches []*yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			matches = append(matches, root.Content[i+1])
		} else {
			matches = append(matches, findYAMLPath(root.Content[i+1], path[1:])...)
		}
	}
	return matches
}

func cloneYAMLNode(node *yaml.Node) *yaml.Node {
	copy := *node
	copy.Content = make([]*yaml.Node, len(node.Content))
	for i, child := range node.Content {
		copy.Content[i] = cloneYAMLNode(child)
	}
	return &copy
}

func urlHasCredential(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return true
	}
	if parsed.User != nil {
		return true
	}
	for key := range parsed.Query() {
		switch strings.ToLower(key) {
		case "password", "passwd", "token", "access_token", "authtoken", "auth_token", "jwt", "api_key", "apikey", "secret", "client_secret", "credential":
			return true
		}
	}
	return false
}

func databaseStringHasCredential(raw string) bool {
	if members, isList := splitDatabaseURLList(raw); isList {
		for _, member := range members {
			if urlHasCredential(member) {
				return true
			}
			_, fields, ok := parseNativeDatabaseString(member)
			if ok {
				for key, value := range fields {
					if (key == "password" || key == "pwd") && value != "" {
						return true
					}
				}
			}
		}
		return false
	}
	if urlHasCredential(raw) {
		return true
	}
	_, fields, ok := parseNativeDatabaseString(raw)
	if !ok {
		return false
	}
	for key := range fields {
		if key == "password" || key == "pwd" {
			return fields[key] != ""
		}
	}
	return false
}

func nodeString(node *yaml.Node) string {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return ""
	}
	return node.Value
}

func warnNonSecretValues(node *yaml.Node, prefix, source string, warnings *[]string) {
	if node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		path := joinConfigPath(prefix, key.Value)
		if path == "ssl.letsencrypt.dns.credentials" {
			continue
		}
		if path == "auth.oidc.providers" || path == "auth.ldap.providers" || path == "auth.saml.providers" {
			secretField := "client_secret"
			switch path {
			case "auth.ldap.providers":
				secretField = "bind_password"
			case "auth.saml.providers":
				secretField = "sp_private_key_pem"
			}
			filterProviderSecretNode(value, secretField, source, warnings)
			continue
		}
		if secretPathAllowed(path) {
			if value.Kind == yaml.MappingNode {
				warnNonSecretValues(value, path, source, warnings)
			}
			continue
		}
		if hasAllowedSecretPrefix(path) && value.Kind == yaml.MappingNode {
			warnNonSecretValues(value, path, source, warnings)
			continue
		}
		*warnings = append(*warnings, fmt.Sprintf("non-secret key in %s at line %d key %s; ignored", source, key.Line, path))
	}
}

func filterProviderSecretNode(node *yaml.Node, secretField, source string, warnings *[]string) {
	if node.Kind != yaml.SequenceNode {
		*warnings = append(*warnings, fmt.Sprintf("invalid provider secret list in %s at line %d; ignored", source, node.Line))
		node.Kind = yaml.SequenceNode
		node.Tag = "!!seq"
		node.Content = nil
		return
	}
	for _, provider := range node.Content {
		if provider.Kind != yaml.MappingNode {
			*warnings = append(*warnings, fmt.Sprintf("invalid provider secret in %s at line %d; ignored", source, provider.Line))
			continue
		}
		for i := 0; i+1 < len(provider.Content); {
			key := provider.Content[i]
			if key.Value == "name" || key.Value == secretField {
				i += 2
				continue
			}
			*warnings = append(*warnings, fmt.Sprintf("non-secret provider key in %s at line %d; ignored", source, key.Line))
			provider.Content = append(provider.Content[:i], provider.Content[i+2:]...)
		}
	}
}

func filterSAMLPrivateKeyNode(node *yaml.Node, configured []map[string]any, source string, warnings *[]string) {
	filterProviderSecretNode(node, "sp_private_key_pem", source, warnings)
	if node.Kind != yaml.SequenceNode {
		return
	}
	for _, provider := range node.Content {
		if provider.Kind != yaml.MappingNode {
			continue
		}
		name := ""
		keyIndex := -1
		for i := 0; i+1 < len(provider.Content); i += 2 {
			switch provider.Content[i].Value {
			case "name":
				name = nodeString(provider.Content[i+1])
			case "sp_private_key_pem":
				keyIndex = i
			}
		}
		if keyIndex < 0 || samlProviderAutoGeneratesCert(configured, name) {
			continue
		}
		provider.Content = append(provider.Content[:keyIndex], provider.Content[keyIndex+2:]...)
		*warnings = append(*warnings, fmt.Sprintf("SAML private-key secret for provider %q in %s ignored because auto_generate_cert is false", name, source))
	}
}

func samlProviderAutoGeneratesCert(providers []map[string]any, name string) bool {
	for _, provider := range providers {
		if providerName(provider) != name {
			continue
		}
		value, exists := provider["auto_generate_cert"]
		if !exists {
			return true
		}
		enabled, ok := value.(bool)
		return ok && enabled
	}
	return true
}

func secretPathAllowed(path string) bool {
	for _, secret := range configuredSecretPaths() {
		if path == strings.Join(secret.source, ".") {
			return true
		}
	}
	if path == "server.operator_token" || path == "db.token" || path == "page.contact.captcha.secret_key" || path == "ssl.letsencrypt.dns.credentials" || path == "security.encryption_key" || path == "security.encryption_key_version" || path == "security.encryption_key_rotated_at" {
		return true
	}
	if strings.HasPrefix(path, "contact.") && strings.Contains(path, ".webhooks") {
		return true
	}
	if strings.HasPrefix(path, "db.cluster.") && (strings.HasSuffix(path, ".password") || strings.HasSuffix(path, ".token") || strings.HasSuffix(path, ".url")) {
		return true
	}
	if strings.HasPrefix(path, "auth.ldap.providers") || strings.HasPrefix(path, "auth.oidc.providers") || strings.HasPrefix(path, "auth.saml.providers") {
		return true
	}
	return strings.HasPrefix(path, "metric.prometheus.token") || strings.HasPrefix(path, "metric.grafana.token") || strings.HasPrefix(path, "metric.loki.") || path == "builds.egress_proxy_token" || path == "agent.signing_key" || strings.HasPrefix(path, "notify.email.smtp.password") || strings.HasPrefix(path, "backup.encryption.password")
}

func hasAllowedSecretPrefix(path string) bool {
	for _, secret := range configuredSecretPaths() {
		if strings.HasPrefix(strings.Join(secret.source, "."), path+".") {
			return true
		}
	}
	if path == "db" || path == "db.cluster" || strings.HasPrefix(path, "db.cluster.") {
		return true
	}
	return path == "server" || path == "data" || path == "contact" || path == "auth" || path == "metric" || path == "security" || path == "ssl" || path == "page" || path == "notify" || path == "backup" || path == "builds" || path == "agent"
}

func loadDatabaseClusterSecrets(root, selected *yaml.Node, source string, warnings *[]string) {
	dbNode, _, ok := mappingValue(root, "db")
	if !ok || dbNode.Kind != yaml.MappingNode {
		return
	}
	clusterNode, _, ok := mappingValue(dbNode, "cluster")
	if !ok || clusterNode.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(clusterNode.Content); index += 2 {
		key, memberNode := clusterNode.Content[index], clusterNode.Content[index+1]
		memberPath := []string{"db", "cluster", key.Value}
		if _, err := strconv.Atoi(key.Value); err == nil {
			if memberNode.Kind != yaml.MappingNode {
				continue
			}
			if len(memberNode.Content) != 2 {
				*warnings = append(*warnings, fmt.Sprintf("invalid database cluster member in %s at line %d", source, key.Line))
				continue
			}
			memberPath = append(memberPath, memberNode.Content[0].Value)
			memberNode = memberNode.Content[1]
		}
		if memberNode.Kind != yaml.MappingNode {
			continue
		}
		for propertyIndex := 0; propertyIndex+1 < len(memberNode.Content); propertyIndex += 2 {
			property, value := memberNode.Content[propertyIndex], memberNode.Content[propertyIndex+1]
			if property.Value != "password" && property.Value != "token" && property.Value != "url" {
				continue
			}
			if property.Value == "url" && !databaseStringHasCredential(nodeString(value)) {
				*warnings = append(*warnings, fmt.Sprintf("non-secret URL in %s at line %d key %s; ignored", source, property.Line, strings.Join(append(memberPath, "url"), ".")))
				continue
			}
			setYAMLPath(selected, append(append([]string(nil), memberPath...), property.Value), cloneYAMLNode(value))
		}
	}
}

func contactRoles(contact *Contact) []struct {
	name string
	role *ContactRole
} {
	return []struct {
		name string
		role *ContactRole
	}{
		{name: "admin", role: &contact.Admin},
		{name: "security", role: &contact.Security},
		{name: "abuse", role: &contact.Abuse},
	}
}

func loadContactWebhookSecrets(cfg *Config, root *yaml.Node, source string) {
	for _, role := range contactRoles(&cfg.Contact) {
		path := []string{"contact", role.name, "webhooks"}
		matches := findYAMLPath(root, path)
		if len(matches) == 0 {
			continue
		}
		if len(matches) > 1 {
			cfg.warnf("duplicate key in %s at line %d key %s; webhook credentials retained from earlier config", source, matches[0].Line, strings.Join(path, "."))
			continue
		}
		var values map[string]string
		if err := matches[0].Decode(&values); err != nil {
			cfg.warnf("invalid webhook credentials in %s at line %d key %s; ignored", source, matches[0].Line, strings.Join(path, "."))
			continue
		}
		for transport, value := range values {
			if strings.HasSuffix(transport, "_secret") {
				if role.role.WebhookSecrets == nil {
					role.role.WebhookSecrets = make(map[string]string)
				}
				role.role.WebhookSecrets[strings.TrimSuffix(transport, "_secret")] = value
				continue
			}
			if role.role.Webhooks == nil {
				role.role.Webhooks = make(map[string]string)
			}
			role.role.Webhooks[transport] = value
		}
	}
}
