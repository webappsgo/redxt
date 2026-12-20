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
	case "config.dir", "data.dir", "cache.dir", "log.dir", "backup.dir":
		return false
	case "server.port", "server.address", "server.fqdn", "server.mode",
		"server.api_version", "server.baseurl", "server.pidfile", "server.daemonize",
		"server.database", "server.cache", "server.ssl", "server.trusted_proxies":
		return false
	case "server.cluster":
		return true
	}
	if strings.HasPrefix(path, "server.cluster.") {
		return path == "server.cluster.prune_after"
	}
	for _, prefix := range []string{"server.database", "server.cache", "server.ssl", "server.trusted_proxies"} {
		if strings.HasPrefix(path, prefix+".") {
			return false
		}
	}
	return !strings.HasPrefix(path, "server.debug.") && path != "server.debug"
}
