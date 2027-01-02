package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// SharedValues returns every non-secret, non-node-local setting as one JSON
// value per dotted key, ready for storage in the cluster config table.
func (c *Config) SharedValues() (map[string]string, error) {
	if c == nil {
		return nil, errors.New("config: shared values require a configuration")
	}
	values := make(map[string]string)
	sanitized := serverConfigWithoutSecrets(c)
	if err := flattenSharedValues(reflect.ValueOf(sanitized), "", values); err != nil {
		return nil, err
	}
	return values, nil
}

func flattenSharedValues(value reflect.Value, path string, values map[string]string) error {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return nil
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return nil
	}
	if value.Kind() == reflect.Struct && !hasYAMLUnmarshaler(value.Type()) && !typeImplements(value.Type(), yamlMarshalerType) {
		for index := 0; index < value.NumField(); index++ {
			fieldType := value.Type().Field(index)
			if fieldType.PkgPath != "" {
				continue
			}
			parts := strings.Split(fieldType.Tag.Get("yaml"), ",")
			name := parts[0]
			if len(parts) > 1 && strings.Contains(parts[1], "inline") {
				if err := flattenSharedValues(value.Field(index), path, values); err != nil {
					return err
				}
				continue
			}
			if name == "-" {
				continue
			}
			if name == "" {
				name = fieldType.Name
			}
			childPath := joinConfigPath(path, name)
			if !isSharedConfigPath(childPath) {
				continue
			}
			if err := flattenSharedValues(value.Field(index), childPath, values); err != nil {
				return err
			}
		}
		return nil
	}
	if !isSharedConfigPath(path) {
		return nil
	}
	encodedYAML, err := yaml.Marshal(value.Interface())
	if err != nil {
		return fmt.Errorf("config: encode shared setting %s: %w", path, err)
	}
	var normalized any
	if err := yaml.Unmarshal(encodedYAML, &normalized); err != nil {
		return fmt.Errorf("config: normalize shared setting %s: %w", path, err)
	}
	encodedJSON, err := json.Marshal(normalized)
	if err != nil {
		return fmt.Errorf("config: encode shared JSON setting %s: %w", path, err)
	}
	values[path] = string(encodedJSON)
	return nil
}

func isSharedConfigPath(path string) bool {
	if path == "" || isSecretConfigPath(path) {
		return false
	}
	switch path {
	case "data.dir", "cache.dir", "logging.dir", "backup.dir":
		return false
	case "server.port", "server.address", "server.mode", "server.api_version",
		"server.base_path", "server.pid_file", "server.daemonize", "server.spec_version",
		"ssl", "proxy", "db.cache", "cluster.node_id", "cluster.display_name", "cluster.public_url":
		return false
	}
	if path == "db" || strings.HasPrefix(path, "db.") {
		return strings.HasPrefix(path, "db.cluster.")
	}
	if path == "cluster.prune_after" {
		return true
	}
	if strings.HasPrefix(path, "cluster.") || strings.HasPrefix(path, "ssl.") || strings.HasPrefix(path, "proxy.") {
		return false
	}
	if strings.HasPrefix(path, "cache.") {
		return false
	}
	return true
}
