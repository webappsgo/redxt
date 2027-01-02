package config

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ClusterBootstrap contains the values delivered to a node during cluster
// enrollment. Secret values are encrypted in transit and are written only to
// secrets.yml by this operation.
type ClusterBootstrap struct {
	Database      Database
	Cache         Cache
	EncryptionKey string
	Secrets       map[string]string
}

// ApplyClusterBootstrap replaces first-run connection settings and shared
// credentials with those supplied by the cluster. The caller must restart the
// server after success so every subsystem opens the shared state consistently.
func (c *Config) ApplyClusterBootstrap(input ClusterBootstrap) error {
	if c == nil || c.path == "" || c.secretsWriteBlocked {
		return errors.New("config: cluster bootstrap cannot update configuration")
	}
	if input.Database.URL != "" && input.Database.Type == "" {
		input.Database.Type = databaseDriverForURL(input.Database.URL)
	}
	if input.Cache.URL != "" && input.Cache.Type == "" {
		parsed, err := url.Parse(input.Cache.URL)
		if err != nil {
			return errors.New("config: invalid cluster cache URL")
		}
		switch strings.ToLower(parsed.Scheme) {
		case "redis":
			input.Cache.Type = "redis"
		case "valkey":
			input.Cache.Type = "valkey"
		default:
			return errors.New("config: invalid cluster cache URL")
		}
	}
	if (input.Database.URL == "" && input.Database.Type == "") || (input.Cache.URL == "" && input.Cache.Type == "") {
		return errors.New("config: incomplete cluster bootstrap connections")
	}
	previous := *c
	c.Server.Database = input.Database
	c.Server.Cache = input.Cache
	c.Server.Cluster.Enabled = true
	if value := clusterBootstrapSecret(input.Secrets, "security.encryption_key_version"); value != "" {
		version, err := strconv.Atoi(value)
		if err != nil || version < 1 {
			*c = previous
			return errors.New("config: invalid cluster encryption key version")
		}
		c.Server.Security.EncryptionKeyVersion = version
	}
	if value := clusterBootstrapSecret(input.Secrets, "server.operator_token"); value != "" {
		c.Server.Token = value
	}
	if value := clusterBootstrapSecret(input.Secrets, "agent.signing_key"); value != "" {
		c.Server.Agents.SigningKey = value
	}
	if value := clusterBootstrapSecret(input.Secrets, "metric.prometheus.token"); value != "" {
		c.Metrics.Prometheus.Token = value
	}
	if value := clusterBootstrapSecret(input.Secrets, "metric.grafana.token"); value != "" {
		c.Metrics.Grafana.Token = value
	}
	if value := clusterBootstrapSecret(input.Secrets, "metric.loki.status_token"); value != "" {
		c.Metrics.Loki.StatusToken = value
		c.Metrics.Loki.Token.Pull = value
	}
	c.Metrics.Auth.Tokens = MetricsTokens{Prometheus: c.Metrics.Prometheus.Token, Grafana: c.Metrics.Grafana.Token, Loki: c.Metrics.Loki.Token.Pull}
	c.Server.Metrics.Auth = c.Metrics.Auth
	c.Server.Security.EncryptionKey = input.EncryptionKey
	if c.Server.Security.EncryptionKey == "" {
		*c = previous
		return errors.New("config: cluster bootstrap has no encryption key")
	}
	remove := [][]string{
		{"db", "password"}, {"db", "token"}, {"db", "url"},
		{"db", "cache", "password"}, {"db", "cache", "url"},
	}
	values := make([]storedSecret, 0, len(input.Secrets))
	for key, value := range input.Secrets {
		if key == "security.encryption_key" || key == "security.encryption_key_version" || key == "server.operator_token" || key == "agent.signing_key" || strings.HasPrefix(key, "db.") {
			continue
		}
		parts := strings.Split(key, ".")
		if !validClusterSecretPath(parts) {
			*c = previous
			return fmt.Errorf("config: invalid cluster secret key %q", key)
		}
		decoded, err := decodeClusterBootstrapSecret(value)
		if err != nil {
			*c = previous
			return fmt.Errorf("config: invalid cluster secret value for %q", key)
		}
		values = append(values, storedSecret{path: parts, value: normalizeClusterSecretValue(key, decoded)})
	}
	if c.Server.Security.EncryptionKey != "" {
		values = append(values, storedSecret{path: []string{"security", "encryption_key"}, value: c.Server.Security.EncryptionKey})
	}
	if c.Server.Security.EncryptionKeyVersion > 0 {
		values = append(values, storedSecret{path: []string{"security", "encryption_key_version"}, value: c.Server.Security.EncryptionKeyVersion})
	}
	if c.Server.Token != "" {
		values = append(values, storedSecret{path: []string{"server", "operator_token"}, value: c.Server.Token})
	}
	if input.Database.URL != "" && databaseStringHasCredential(input.Database.URL) {
		values = append(values, storedSecret{path: []string{"db", "url"}, value: input.Database.URL})
	} else if input.Database.Password != "" {
		values = append(values, storedSecret{path: []string{"db", "password"}, value: input.Database.Password})
	}
	if input.Database.Token != "" {
		values = append(values, storedSecret{path: []string{"db", "token"}, value: input.Database.Token})
	}
	if input.Cache.URL != "" && urlHasCredential(input.Cache.URL) {
		values = append(values, storedSecret{path: []string{"db", "cache", "url"}, value: input.Cache.URL})
	} else if input.Cache.Password != "" {
		values = append(values, storedSecret{path: []string{"db", "cache", "password"}, value: input.Cache.Password})
	}
	present := make(map[string]struct{}, len(values))
	for _, value := range values {
		present[strings.Join(value.path, ".")] = struct{}{}
	}
	filteredRemove := remove[:0]
	for _, path := range remove {
		if _, exists := present[strings.Join(path, ".")]; !exists {
			filteredRemove = append(filteredRemove, path)
		}
	}
	remove = filteredRemove
	for _, protect := range []func(*Config, []storedSecret) error{
		protectDNSCredentialValues,
		protectBackupPasswordValue,
		protectSAMLPrivateKeyValues,
		protectAgentSigningKey,
	} {
		if err := protect(c, values); err != nil {
			*c = previous
			return err
		}
	}
	if err := c.Save(); err != nil {
		*c = previous
		return fmt.Errorf("config: save cluster bootstrap settings: %w", err)
	}
	if err := saveSecretValues(c.secretsFilePath(), values, remove...); err != nil {
		*c = previous
		return fmt.Errorf("config: save cluster bootstrap secrets: %w", err)
	}
	return nil
}

func (c *Config) secretsFilePath() string {
	if c.secretsPath != "" {
		return c.secretsPath
	}
	return filepath.Join(filepath.Dir(c.path), "secrets.yml")
}

func validClusterSecretPath(parts []string) bool {
	if len(parts) < 2 || parts[0] == "user" || parts[0] == "org" {
		return false
	}
	for _, part := range parts {
		if part == "" || strings.TrimSpace(part) != part {
			return false
		}
		for _, r := range part {
			if r < 0x21 || r > 0x7e || r == '/' || r == '\\' {
				return false
			}
		}
	}
	return true
}

func clusterBootstrapSecret(secrets map[string]string, keys ...string) string {
	for _, key := range keys {
		if value := secrets[key]; value != "" {
			decoded, err := decodeClusterBootstrapSecret(value)
			if err != nil {
				return ""
			}
			if text, ok := decoded.(string); ok {
				return text
			}
			return fmt.Sprint(decoded)
		}
	}
	return ""
}

func decodeClusterBootstrapSecret(value string) (any, error) {
	var decoded any
	if err := yaml.Unmarshal([]byte(value), &decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}
