package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

func loadAreaDropIns(cfg *Config, configDir string, shadowed ...map[string]struct{}) {
	var layerShadows map[string]struct{}
	if len(shadowed) > 0 {
		layerShadows = shadowed[0]
	}
	dir, err := resolveDropInDirectory(cfg, configDir, cfg.readOnlyLoad)
	if err != nil || dir == "" {
		return
	}
	info, err := os.Lstat(dir)
	if err != nil {
		cfg.warnf("ignoring config drop-in directory %s: %v", dir, err)
		return
	}
	if !info.IsDir() {
		cfg.warnf("ignoring config drop-in path %s: not a directory", dir)
		return
	}
	if !cfg.readOnlyLoad && info.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			cfg.warnf("ignoring config drop-in directory %s: cannot set mode 0700: %v", dir, err)
			return
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		cfg.warnf("ignoring config drop-ins in %s: %v", dir, err)
		return
	}
	var clusterEntry *os.DirEntry
	for index := range entries {
		if entries[index].Name() == "cluster.yml" {
			entry := entries[index]
			clusterEntry = &entry
			entries = append(entries[:index], entries[index+1:]...)
			break
		}
	}
	if clusterEntry != nil {
		entries = append(entries, *clusterEntry)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dir, name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			cfg.warnf("ignoring config drop-in %s: %v", path, err)
			continue
		}
		relative, err := filepath.Rel(dir, resolved)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			cfg.warnf("ignoring config drop-in %s: symlink target is outside %s", path, dir)
			continue
		}
		fileInfo, err := os.Stat(resolved)
		if err != nil {
			cfg.warnf("ignoring config drop-in %s: %v", path, err)
			continue
		}
		if !fileInfo.Mode().IsRegular() {
			continue
		}
		if !cfg.readOnlyLoad && fileInfo.Mode().Perm() != 0o600 {
			if err := os.Chmod(resolved, 0o600); err != nil {
				cfg.warnf("ignoring config drop-in %s: cannot set mode 0600: %v", path, err)
				continue
			}
		}
		data, err := os.ReadFile(resolved)
		if err != nil {
			cfg.warnf("ignoring config drop-in %s: %v", path, err)
			continue
		}
		original := append([]byte(nil), data...)
		var conflicts []legacyAliasConflict
		if migrated, runtime, changed, found, migrationErr := migrateLegacyConfigYAMLForLoad(data); migrationErr == nil {
			data = runtime
			conflicts = found
			if changed {
				if !cfg.readOnlyLoad {
					cfg.persistLegacyKeyMigration(resolved, original, migrated)
				}
			}
		}
		overlayChanged := false
		for _, migrateOverlay := range []func([]byte) ([]byte, bool, error){migrateLegacyTorYAML, migrateLegacyI2PYAML} {
			migrated, changed, migrationErr := migrateOverlay(data)
			if migrationErr != nil {
				cfg.warnf("ignoring config drop-in %s: overlay migration failed: %v", path, migrationErr)
				data = nil
				break
			}
			data = migrated
			overlayChanged = overlayChanged || changed
		}
		if data == nil {
			continue
		}
		if overlayChanged && !cfg.readOnlyLoad {
			cfg.persistLegacyKeyMigration(resolved, original, data)
		}
		lowerLayer := cloneConfigForLayer(cfg)
		candidate := *cfg
		if err := unmarshalConfigYAML(data, &candidate, *lowerLayer, resolved); err != nil {
			cfg.warnf("ignoring unparseable config drop-in %s: %v", path, err)
			continue
		}
		defaults := DefaultConfig()
		for _, conflict := range conflicts {
			resetConfigPath(reflect.ValueOf(&candidate).Elem(), reflect.ValueOf(defaults).Elem(), conflict.Target)
		}
		candidate.recordLegacyAliasConflicts(resolved, conflicts)
		validateConfigLayer(&candidate, lowerLayer, resolved, data, layerShadows)
		if yamlContainsMigratableSecret(data) {
			candidate.dropInPaths = append(candidate.dropInPaths, resolved)
		}
		*cfg = candidate
	}
}

func resolveDropInDirectory(cfg *Config, configDir string, readOnly ...bool) (string, error) {
	noWrites := len(readOnly) > 0 && readOnly[0]
	serverDir := filepath.Join(configDir, "server.d")
	legacyDir := filepath.Join(configDir, "yaml.d")
	_, serverErr := os.Lstat(serverDir)
	_, legacyErr := os.Lstat(legacyDir)
	serverExists := serverErr == nil
	legacyExists := legacyErr == nil
	if serverErr != nil && !os.IsNotExist(serverErr) {
		return "", serverErr
	}
	if legacyErr != nil && !os.IsNotExist(legacyErr) {
		return "", legacyErr
	}
	if serverExists {
		if legacyExists {
			cfg.warnf("ignoring legacy config directory %s because %s exists", legacyDir, serverDir)
		}
		return serverDir, nil
	}
	if !legacyExists {
		return "", nil
	}
	if noWrites {
		return legacyDir, nil
	}
	if err := os.Rename(legacyDir, serverDir); err == nil {
		return serverDir, nil
	} else {
		cfg.warnf("cannot rename legacy config directory %s to %s; reading it as server.d: %v", legacyDir, serverDir, err)
		return legacyDir, nil
	}
}
