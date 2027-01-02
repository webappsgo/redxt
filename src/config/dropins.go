package config

import (
	"os"
	"path/filepath"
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
		lowerLayer := cloneConfigForLayer(cfg)
		candidate := *cfg
		if err := unmarshalConfigYAML(data, &candidate, *lowerLayer, resolved); err != nil {
			cfg.warnf("ignoring unparseable config drop-in %s: %v", path, err)
			continue
		}
		validateConfigLayer(&candidate, lowerLayer, resolved, data, layerShadows)
		candidate.dropInPaths = append(candidate.dropInPaths, resolved)
		*cfg = candidate
	}
}

func resolveDropInDirectory(_ *Config, configDir string, _ ...bool) (string, error) {
	serverDir := filepath.Join(configDir, "server.d")
	info, err := os.Lstat(serverDir)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return serverDir, nil
	}
	return serverDir, nil
}
