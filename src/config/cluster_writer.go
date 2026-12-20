package config

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
)

// ClusterConfigWriter stores one shared setting using its observed revision.
type ClusterConfigWriter func(key, value, updatedBy string, observedRevision int64) (int64, error)

// ClusterSecretWriter publishes the complete persisted server-secret set.
type ClusterSecretWriter func(values map[string]string) error

// SetClusterSecretWriter enables database-first writes for persisted secrets.
func (c *Config) SetClusterSecretWriter(writer ClusterSecretWriter) {
	if c != nil {
		c.clusterSecretWriter = writer
	}
}

// PublishClusterSecretValuesFrom publishes a loaded configuration's secrets
// through this config's cluster writer, as used for hand-edited secrets.yml.
func (c *Config) PublishClusterSecretValuesFrom(source *Config) error {
	if c == nil || source == nil || c.clusterSecretWriter == nil {
		return nil
	}
	values, err := source.ClusterSecretValues()
	if err != nil {
		return err
	}
	return c.clusterSecretWriter(values)
}

// SetClusterConfigWriter enables database-first saves for shared settings.
// Revisions is copied so the config owns its compare-and-swap baseline.
func (c *Config) SetClusterConfigWriter(writer ClusterConfigWriter, revisions map[string]int64) {
	if c == nil {
		return
	}
	c.clusterConfigWriter = writer
	c.clusterRevisions = make(map[string]int64, len(revisions))
	for key, revision := range revisions {
		c.clusterRevisions[key] = revision
	}
	c.clusterWriteMu = &sync.Mutex{}
}

// ReplaceFrom updates loaded values while preserving this Config pointer for
// running services and preserving the lock used by concurrent Save calls.
func (c *Config) ReplaceFrom(replacement *Config) {
	if c == nil || replacement == nil {
		return
	}
	lock := c.clusterWriteMu
	if lock != nil {
		lock.Lock()
		defer lock.Unlock()
	}
	c.Server = replacement.Server
	c.DNS = replacement.DNS
	c.Data = replacement.Data
	c.Web = replacement.Web
	c.CLI = replacement.CLI
	c.path = replacement.path
	c.secretsPath = replacement.secretsPath
	c.secretsWriteBlocked = replacement.secretsWriteBlocked
	c.secretsUnavailable = replacement.secretsUnavailable
	c.secretsErrorLine = replacement.secretsErrorLine
	c.dnsSecretsMigrationDeferred = replacement.dnsSecretsMigrationDeferred
	c.backupSecretsMigrationDeferred = replacement.backupSecretsMigrationDeferred
	c.samlSecretsMigrationDeferred = replacement.samlSecretsMigrationDeferred
	c.dropInPaths = append([]string(nil), replacement.dropInPaths...)
	c.sources = cloneStringMap(replacement.sources)
	c.snapshot = replacement.snapshot
	c.firstRun = replacement.firstRun
	c.portFallback = replacement.portFallback
	c.clusterAPIKey = replacement.clusterAPIKey
	c.clusterAPIServer = replacement.clusterAPIServer
	c.startupErrors = append([]string(nil), replacement.startupErrors...)
	c.databaseEnvMissingDriver = replacement.databaseEnvMissingDriver
	c.warnings = append([]string(nil), replacement.warnings...)
	c.restartDeferral = replacement.restartDeferral
	c.clusterConfigWriter = replacement.clusterConfigWriter
	if replacement.clusterSecretWriter != nil || c.clusterSecretWriter == nil {
		c.clusterSecretWriter = replacement.clusterSecretWriter
	}
	c.clusterRevisions = cloneRevisionMap(replacement.clusterRevisions)
	if c.clusterWriteMu == nil {
		c.clusterWriteMu = replacement.clusterWriteMu
	}
	if c.pendingRestartMu == nil {
		c.pendingRestartMu = replacement.pendingRestartMu
	}
	if c.pendingRestartMu != nil {
		c.pendingRestartMu.Lock()
		c.pendingRestart = append([]string(nil), replacement.pendingRestart...)
		c.pendingRestartMu.Unlock()
	}
}

// PreserveRestartRequired keeps listener and database settings at their
// running values while retaining the new desired values in the saved source.
func (c *Config) PreserveRestartRequired(active *Config) ([]string, error) {
	if c == nil || active == nil {
		return nil, errors.New("config: restart comparison requires both configurations")
	}
	var changes []configValueChange
	configValueChanges(reflect.ValueOf(active).Elem(), reflect.ValueOf(c).Elem(), "", &changes)
	reasons := make([]string, 0)
	for _, change := range changes {
		if !restartRequiredSetting(change.path) {
			continue
		}
		current, currentOK := configValueAt(c, change.path)
		previous, previousOK := configValueAt(active, change.path)
		if !currentOK || !previousOK || !current.CanSet() || current.Type() != previous.Type() {
			return nil, fmt.Errorf("config: cannot preserve restart-required setting %s", change.path)
		}
		current.Set(previous)
		reasons = append(reasons, change.path)
	}
	sort.Strings(reasons)
	combined := make(map[string]struct{}, len(reasons))
	for _, setting := range c.PendingRestartSettings() {
		combined[setting] = struct{}{}
	}
	for _, setting := range reasons {
		combined[setting] = struct{}{}
	}
	pending := make([]string, 0, len(combined))
	for setting := range combined {
		pending = append(pending, setting)
	}
	sort.Strings(pending)
	c.setPendingRestart(pending)
	snapshot, err := cloneConfigSnapshot(c)
	if err != nil {
		return nil, fmt.Errorf("config: snapshot reload settings: %w", err)
	}
	c.snapshot = snapshot
	return reasons, nil
}

// PendingRestartSettings returns a copy of the settings deferred until restart.
func (c *Config) PendingRestartSettings() []string {
	if c == nil || c.pendingRestartMu == nil {
		return nil
	}
	c.pendingRestartMu.RLock()
	defer c.pendingRestartMu.RUnlock()
	return append([]string(nil), c.pendingRestart...)
}

// EnableRestartDeferral marks this configuration as live. Restart-required
// saves remain persisted but keep the current process on its active values.
func (c *Config) EnableRestartDeferral() {
	if c != nil {
		c.restartDeferral = true
	}
}

func (c *Config) setPendingRestart(settings []string) {
	if c.pendingRestartMu == nil {
		c.pendingRestartMu = &sync.RWMutex{}
	}
	c.pendingRestartMu.Lock()
	c.pendingRestart = append([]string(nil), settings...)
	c.pendingRestartMu.Unlock()
}

func restartRequiredSetting(path string) bool {
	switch path {
	case "server.port", "server.address", "server.daemonize", "server.pidfile",
		"config.dir", "data.dir", "cache.dir", "log.dir", "backup.dir":
		return true
	}
	if strings.HasPrefix(path, "server.database.") {
		return true
	}
	return strings.HasPrefix(path, "server.ssl.") && !strings.HasPrefix(path, "server.ssl.letsencrypt.")
}

func cloneRevisionMap(source map[string]int64) map[string]int64 {
	copy := make(map[string]int64, len(source))
	for key, value := range source {
		copy[key] = value
	}
	return copy
}

func (c *Config) saveClusterConfigChanges(before *Config) error {
	if c.clusterConfigWriter == nil {
		return nil
	}
	if before == nil {
		return errors.New("config: missing baseline for cluster settings")
	}
	previous, err := before.SharedValues()
	if err != nil {
		return fmt.Errorf("config: compare prior cluster settings: %w", err)
	}
	current, err := c.SharedValues()
	if err != nil {
		return fmt.Errorf("config: compare current cluster settings: %w", err)
	}
	keys := make(map[string]struct{}, len(previous)+len(current))
	for key := range previous {
		keys[key] = struct{}{}
	}
	for key := range current {
		keys[key] = struct{}{}
	}
	ordered := make([]string, 0, len(keys))
	for key := range keys {
		if previous[key] != current[key] {
			ordered = append(ordered, key)
		}
	}
	sort.Strings(ordered)
	for _, key := range ordered {
		value := current[key]
		if value == "" {
			value = "null"
		}
		revision, err := c.clusterConfigWriter(key, value, "admin", c.clusterRevisions[key])
		if err != nil {
			return fmt.Errorf("config: save shared setting %s: %w", key, err)
		}
		c.clusterRevisions[key] = revision
	}
	return nil
}
