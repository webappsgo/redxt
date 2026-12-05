package config

import (
	"os"
	"path/filepath"
	"strings"
)

func loadAreaDropIns(cfg *Config, configDir string) {
	dir, err := resolveDropInDirectory(cfg, configDir)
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
	if info.Mode().Perm() != 0o700 {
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
		if fileInfo.Mode().Perm() != 0o600 {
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
		if migrated, _, migrationErr := migrateLegacyConfigYAML(data); migrationErr == nil {
			data = migrated
		}
		candidate := *cfg
		if err := unmarshalConfigYAML(data, &candidate, *DefaultConfig(), resolved); err != nil {
			cfg.warnf("ignoring unparseable config drop-in %s: %v", path, err)
			continue
		}
		if yamlContainsMigratableSecret(data) {
			candidate.dropInPaths = append(candidate.dropInPaths, resolved)
		}
		*cfg = candidate
	}
}

func resolveDropInDirectory(cfg *Config, configDir string) (string, error) {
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
	if err := os.Rename(legacyDir, serverDir); err == nil {
		return serverDir, nil
	} else {
		cfg.warnf("cannot rename legacy config directory %s to %s; reading it as server.d: %v", legacyDir, serverDir, err)
		return legacyDir, nil
	}
}
