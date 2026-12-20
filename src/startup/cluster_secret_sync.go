package startup

import (
	"context"
	"fmt"
	"sort"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
)

func (s *Server) syncClusterSecretSnapshot(ctx context.Context) error {
	snapshot, err := database.ReadClusterSecrets(ctx, s.ServerDB)
	if err != nil {
		return fmt.Errorf("startup: read shared secrets: %w", err)
	}
	return s.applyClusterSecretSnapshot(snapshot)
}

func (s *Server) publishClusterSecretValues(values map[string]string) error {
	if s.ServerDB == nil || s.clusterNodeID == "" {
		return fmt.Errorf("startup: cluster secret writer is unavailable")
	}
	ctx := context.Background()
	snapshot, err := database.ReadClusterSecrets(ctx, s.ServerDB)
	if err != nil {
		return fmt.Errorf("startup: read current cluster secrets: %w", err)
	}
	cipher, err := clusterSecretCipher(s.Config)
	if err != nil {
		return err
	}
	current := make(map[string]string, len(snapshot.Entries))
	rowVersions := snapshot.Revisions
	if rowVersions == nil {
		rowVersions = make(map[string]int64, len(snapshot.Entries))
	}
	for _, entry := range snapshot.Entries {
		value, err := decryptClusterSecret(cipher, entry.ValueEnc)
		if err != nil {
			return fmt.Errorf("startup: decrypt current cluster secret %s: %w", entry.Key, err)
		}
		current[entry.Key] = value
		if rowVersions[entry.Key] == 0 {
			rowVersions[entry.Key] = entry.Version
		}
	}
	s.clusterSecretStateMu.Lock()
	observed := make(map[string]int64, len(s.clusterSecretRevisions))
	for key, version := range s.clusterSecretRevisions {
		observed[key] = version
	}
	s.clusterSecretStateMu.Unlock()
	changed := make(map[string]string)
	changedKeys := make([]string, 0)
	for key, value := range values {
		if current[key] == value {
			continue
		}
		if clusterSecretChangedAfterObservation(key, rowVersions, observed) {
			s.auditClusterSecretConflict(key)
			return fmt.Errorf("startup: cluster secret %s changed at a newer version", key)
		}
		sealed, err := cipher.EncryptString(value)
		if err != nil {
			return fmt.Errorf("startup: encrypt cluster secret %s: %w", key, err)
		}
		changed[key] = "enc:" + sealed
		changedKeys = append(changedKeys, key)
	}
	removed := make([]string, 0)
	for key := range current {
		if _, ok := values[key]; !ok {
			if clusterSecretChangedAfterObservation(key, rowVersions, observed) {
				s.auditClusterSecretConflict(key)
				return fmt.Errorf("startup: cluster secret %s changed at a newer version", key)
			}
			removed = append(removed, key)
			changedKeys = append(changedKeys, key)
		}
	}
	if len(changedKeys) == 0 {
		return nil
	}
	oldSigningKey, oldSigningKeyPresent := current["server.agents.signing_key"]
	newSigningKey, newSigningKeyPresent := values["server.agents.signing_key"]
	if oldSigningKeyPresent != newSigningKeyPresent || oldSigningKey != newSigningKey {
		if oldSigningKeyPresent && (!s.agentSigningKeyGenerated || !newSigningKeyPresent || newSigningKey == "") {
			return fmt.Errorf("startup: agent signing key changes require the operator signing-key action")
		}
	}
	version, err := database.UpdateClusterSecretsWithAgentInstructions(ctx, s.ServerDB, changed, removed, "node:"+s.clusterNodeID, nil)
	if err != nil {
		return fmt.Errorf("startup: publish cluster secret changes: %w", err)
	}
	s.clusterSecretStateMu.Lock()
	if s.clusterSecretRevisions == nil {
		s.clusterSecretRevisions = make(map[string]int64)
	}
	for key := range changed {
		s.clusterSecretRevisions[key] = version
	}
	for _, key := range removed {
		s.clusterSecretRevisions[key] = version
	}
	s.clusterSecretStateMu.Unlock()
	sort.Strings(changedKeys)
	for _, key := range changedKeys {
		if s.Log != nil {
			s.Log.Audit(logging.AuditEntry{
				Event: "config.secret_changed", Category: logging.CategoryConfiguration,
				Severity: "info", Actor: logging.AuditActor{Type: logging.ActorSystem, ID: s.clusterNodeID},
				Details: map[string]any{"key": key, "node": s.clusterNodeID}, Result: logging.ResultSuccess,
			})
		}
	}
	return nil
}

func clusterSecretChangedAfterObservation(key string, current, observed map[string]int64) bool {
	version, seen := observed[key]
	return seen && current[key] > version
}

func (s *Server) applyClusterSecretSnapshot(snapshot database.ClusterSecretsSnapshot) error {
	s.clusterSecretsMu.Lock()
	defer s.clusterSecretsMu.Unlock()
	s.clusterSecretStateMu.Lock()
	lastVersion := s.clusterSecretVersion
	knownKeys := append([]string(nil), s.clusterSecretKeys...)
	s.clusterSecretStateMu.Unlock()
	if snapshot.Version <= lastVersion {
		return nil
	}
	cipher, err := clusterSecretCipher(s.Config)
	if err != nil {
		return err
	}
	current, err := s.Config.ClusterSecretValues()
	if err != nil {
		return fmt.Errorf("startup: collect local cluster secrets: %w", err)
	}
	values := make(map[string]string, len(snapshot.Entries))
	revisions := make(map[string]int64, len(snapshot.Revisions)+len(snapshot.Entries))
	for key, version := range snapshot.Revisions {
		revisions[key] = version
	}
	for _, entry := range snapshot.Entries {
		value, err := decryptClusterSecret(cipher, entry.ValueEnc)
		if err != nil {
			return fmt.Errorf("startup: decrypt shared secret %s: %w", entry.Key, err)
		}
		values[entry.Key] = value
		if revisions[entry.Key] == 0 {
			revisions[entry.Key] = entry.Version
		}
	}
	previous := make(map[string]struct{}, len(knownKeys)+len(current))
	for _, key := range knownKeys {
		previous[key] = struct{}{}
	}
	for key := range current {
		previous[key] = struct{}{}
	}
	previousKeys := make([]string, 0, len(previous))
	for key := range previous {
		previousKeys = append(previousKeys, key)
	}
	sort.Strings(previousKeys)
	s.configReloadMu.Lock()
	defer s.configReloadMu.Unlock()
	if err := s.Config.ApplyClusterSecretValues(values, previousKeys); err != nil {
		return fmt.Errorf("startup: apply shared secrets: %w", err)
	}
	loaded, err := config.Load(s.Paths)
	if err != nil {
		return fmt.Errorf("startup: reload shared secrets: %w", err)
	}
	if loaded.SecretsUnavailable() {
		return fmt.Errorf("startup: reloaded secrets file is unavailable")
	}
	s.Config.ReplaceFrom(loaded)
	if s.URLVars != nil {
		s.URLVars.SetURLSettings(s.Config.Server.PublicOrigin, s.Config.Server.URLDetection)
	}
	changed := make([]string, 0)
	for key, value := range values {
		if current[key] != value {
			changed = append(changed, key)
		}
	}
	for key := range current {
		if _, ok := values[key]; !ok {
			changed = append(changed, key)
		}
	}
	sort.Strings(changed)
	for _, key := range changed {
		if s.Log != nil {
			s.Log.Audit(logging.AuditEntry{
				Event: "config.secret_changed", Category: logging.CategoryConfiguration,
				Severity: "info", Actor: logging.AuditActor{Type: logging.ActorSystem, ID: s.clusterNodeID},
				Details: map[string]any{"key": key, "node": s.clusterNodeID}, Result: logging.ResultSuccess,
			})
		}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	s.clusterSecretStateMu.Lock()
	s.clusterSecretVersion = snapshot.Version
	s.clusterSecretKeys = keys
	s.clusterSecretRevisions = revisions
	s.clusterSecretStateMu.Unlock()
	return nil
}

func (s *Server) auditClusterSecretConflict(key string) {
	if s.Log == nil {
		return
	}
	s.Log.Audit(logging.AuditEntry{
		Event: "config.secret_changed", Category: logging.CategoryConfiguration,
		Severity: "warning", Actor: logging.AuditActor{Type: logging.ActorSystem, ID: s.clusterNodeID},
		Details: map[string]any{"key": key, "node": s.clusterNodeID, "conflict": true}, Result: logging.ResultFailure,
	})
}
