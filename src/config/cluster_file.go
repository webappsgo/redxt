package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const clusterConfigHeader = "# Generated from the cluster database. Do not edit: change shared settings in the admin panel, the CLI or the API.\n"

// WriteClusterSettings atomically writes the generated shared-settings drop-in.
func WriteClusterSettings(configDir string, values map[string]string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("config: empty cluster config directory")
	}
	directory := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("config: create cluster config directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("config: cluster config path is not a regular directory")
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("config: secure cluster config directory: %w", err)
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	root := emptyYAMLMap()
	for _, key := range keys {
		if !isSharedConfigPath(key) {
			return fmt.Errorf("config: refusing to sync node-local or secret key %s", key)
		}
		parts := strings.Split(key, ".")
		for _, part := range parts {
			if part == "" || strings.TrimSpace(part) != part {
				return fmt.Errorf("config: invalid shared config key %q", key)
			}
		}
		if !json.Valid([]byte(values[key])) {
			return fmt.Errorf("config: shared config key %s is not valid JSON", key)
		}
		var document yaml.Node
		if err := yaml.Unmarshal([]byte(values[key]), &document); err != nil || len(document.Content) == 0 {
			return fmt.Errorf("config: decode shared config key %s", key)
		}
		setYAMLPath(root, parts, cloneYAMLNode(document.Content[0]))
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("config: encode cluster config: %w", err)
	}
	content := append([]byte(clusterConfigHeader), data...)
	target := filepath.Join(directory, "cluster.yml")
	if err := writePrivateAtomic(target, content, ".cluster-*.tmp"); err != nil {
		return fmt.Errorf("config: write generated cluster config: %w", err)
	}
	return nil
}
