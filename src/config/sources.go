package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

type configValueChange struct {
	path  string
	value reflect.Value
}

var yamlMarshalerType = reflect.TypeOf((*yaml.Marshaler)(nil)).Elem()

func cloneConfigSnapshot(cfg *Config) (*Config, error) {
	data, err := yaml.Marshal(serverConfigWithoutSecrets(cfg))
	if err != nil {
		return nil, err
	}
	clone := DefaultConfig()
	if err := yaml.Unmarshal(data, clone); err != nil {
		return nil, err
	}
	return clone, nil
}

func registerConfigSources(cfg *Config, node *yaml.Node, source string, warnings []string) {
	if cfg.sources == nil {
		cfg.sources = make(map[string]string)
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	registerSourceNode(cfg, node, reflect.ValueOf(cfg).Elem(), "", source, warnings)
}

func registerSourceNode(cfg *Config, node *yaml.Node, value reflect.Value, prefix, source string, warnings []string) {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return
		}
		value = value.Elem()
	}
	if node == nil || !value.IsValid() || node.Tag == "!!null" || sourceWarning(warnings, prefix) {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	if isNamedProviderPath(prefix) && node.Kind == yaml.SequenceNode {
		cfg.sources[prefix] = source
		return
	}
	if value.Kind() == reflect.Struct && node.Kind == yaml.MappingNode && !hasYAMLUnmarshaler(value.Type()) {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index].Value
			field, _, ok := configField(value, reflect.Value{}, key)
			if !ok {
				continue
			}
			registerSourceNode(cfg, node.Content[index+1], field, joinConfigPath(prefix, key), source, warnings)
		}
		return
	}
	if value.Kind() == reflect.Map && node.Kind == yaml.MappingNode {
		candidate := reflect.New(value.Type())
		if node.Decode(candidate.Interface()) == nil {
			cfg.sources[prefix] = source
		}
		return
	}
	decoded := reflect.New(value.Type())
	if node.Decode(decoded.Interface()) == nil {
		cfg.sources[prefix] = source
	}
}

func sourceWarning(warnings []string, path string) bool {
	if path == "" {
		return false
	}
	needle := "key " + path + ";"
	for _, warning := range warnings {
		if strings.Contains(warning, needle) && (strings.Contains(warning, "invalid") || strings.Contains(warning, "duplicate") || strings.Contains(warning, "unknown")) {
			return true
		}
	}
	return false
}

func configValueChanges(before, after reflect.Value, prefix string, changes *[]configValueChange) {
	for before.IsValid() && (before.Kind() == reflect.Pointer || before.Kind() == reflect.Interface) {
		if before.IsNil() {
			break
		}
		before = before.Elem()
	}
	for after.IsValid() && (after.Kind() == reflect.Pointer || after.Kind() == reflect.Interface) {
		if after.IsNil() {
			break
		}
		after = after.Elem()
	}
	if !before.IsValid() || !after.IsValid() || before.Type() != after.Type() {
		if !reflect.DeepEqual(valueInterface(before), valueInterface(after)) {
			*changes = append(*changes, configValueChange{path: prefix, value: after})
		}
		return
	}
	typeOfValue := before.Type()
	if before.Kind() == reflect.Struct && after.Kind() == reflect.Struct && !hasYAMLUnmarshaler(typeOfValue) && !typeImplements(typeOfValue, yamlMarshalerType) {
		for index := 0; index < before.NumField(); index++ {
			fieldType := typeOfValue.Field(index)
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
			configValueChanges(before.Field(index), after.Field(index), joinConfigPath(prefix, name), changes)
		}
		return
	}
	if !reflect.DeepEqual(before.Interface(), after.Interface()) {
		*changes = append(*changes, configValueChange{path: prefix, value: after})
	}
}

func typeImplements(value reflect.Type, interfaceType reflect.Type) bool {
	return value.Implements(interfaceType) || reflect.PointerTo(value).Implements(interfaceType)
}

func valueInterface(value reflect.Value) any {
	if !value.IsValid() {
		return nil
	}
	if !value.CanInterface() {
		return nil
	}
	return value.Interface()
}

func configValueAt(cfg *Config, dottedPath string) (reflect.Value, bool) {
	value := reflect.ValueOf(cfg).Elem()
	for _, key := range strings.Split(dottedPath, ".") {
		for value.IsValid() && value.Kind() == reflect.Pointer {
			if value.IsNil() {
				return reflect.Value{}, false
			}
			value = value.Elem()
		}
		if value.Kind() == reflect.Struct {
			found := false
			for index := 0; index < value.NumField(); index++ {
				field := value.Type().Field(index)
				if field.PkgPath != "" {
					continue
				}
				parts := strings.Split(field.Tag.Get("yaml"), ",")
				name := parts[0]
				if name == "" {
					name = field.Name
				}
				if name == key {
					value = value.Field(index)
					found = true
					break
				}
			}
			if !found {
				return reflect.Value{}, false
			}
			continue
		}
		if value.Kind() == reflect.Map {
			mapKey := reflect.ValueOf(key).Convert(value.Type().Key())
			value = value.MapIndex(mapKey)
			if !value.IsValid() {
				return reflect.Value{}, false
			}
			continue
		}
		return reflect.Value{}, false
	}
	return value, value.IsValid() && value.CanInterface()
}

func (c *Config) saveConfigChanges() error {
	if c.path == "" {
		return fmt.Errorf("config: no save path is configured")
	}
	before := c.snapshot
	if c.firstRun || before == nil {
		before = DefaultConfig()
	}
	current, err := cloneConfigSnapshot(c)
	if err != nil {
		return fmt.Errorf("config: serialize settings: %w", err)
	}
	var changes []configValueChange
	configValueChanges(reflect.ValueOf(before).Elem(), reflect.ValueOf(current).Elem(), "", &changes)
	if c.firstRun {
		groups := make(map[string][]configValueChange)
		for _, change := range changes {
			if !firstRunConfigValue(change.path) {
				continue
			}
			groups[c.path] = append(groups[c.path], change)
		}
		if len(groups[c.path]) == 0 {
			groups[c.path] = []configValueChange{{path: "server.port", value: reflect.ValueOf(c.Server.Port)}}
		}
		return c.writeConfigChanges(groups)
	}
	groups := make(map[string][]configValueChange)
	for _, change := range changes {
		if change.path == "" {
			continue
		}
		path := c.sources[change.path]
		if path == "" {
			path = c.path
		}
		if filepath.Clean(path) == filepath.Clean(c.secretsPath) || isSecretConfigPath(change.path) {
			continue
		}
		if filepath.Base(path) == "cluster.yml" && filepath.Base(filepath.Dir(path)) == "server.d" {
			return fmt.Errorf("config: %s is generated; shared settings must be changed through cluster configuration", path)
		}
		groups[path] = append(groups[path], change)
	}
	if err := c.writeConfigChanges(groups); err != nil {
		return err
	}
	for _, path := range append([]string{c.path}, c.dropInPaths...) {
		if _, err := migrateDropInSecrets(path); err != nil {
			return fmt.Errorf("config: move credentials from %s: %w", path, err)
		}
	}
	return nil
}

func firstRunConfigValue(path string) bool {
	switch path {
	case "server.port", "server.application_name", "server.application_tagline",
		"server.database.driver", "server.database.url", "server.cache.url",
		"server.cache.type", "server.cache.host", "server.cache.port",
		"server.cache.db", "server.cache.username",
		"server.i2p.enabled", "server.notifications.email.smtp.host",
		"server.notifications.email.smtp.port", "server.notifications.email.smtp.username",
		"server.notifications.email.smtp.tls", "server.notifications.email.from.name",
		"server.notifications.email.from.email":
		return true
	default:
		return false
	}
}

func isSecretConfigPath(path string) bool {
	for _, secret := range configuredSecretPaths() {
		if strings.Join(secret.source, ".") == path || strings.Join(secret.target, ".") == path {
			return true
		}
	}
	return strings.HasSuffix(path, ".client_secret") || strings.HasSuffix(path, ".bind_password")
}

func (c *Config) writeConfigChanges(groups map[string][]configValueChange) error {
	for path, changes := range groups {
		var root *yaml.Node
		data, err := os.ReadFile(path)
		if err == nil {
			var document yaml.Node
			if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
				return fmt.Errorf("config: cannot update unparseable file %s", path)
			}
			root = cloneYAMLNode(document.Content[0])
		} else if os.IsNotExist(err) {
			root = emptyYAMLMap()
		} else {
			return fmt.Errorf("config: read %s: %w", path, err)
		}
		for _, change := range changes {
			value, ok := configValueAt(c, change.path)
			if !ok {
				return fmt.Errorf("config: cannot locate setting %s", change.path)
			}
			encoded, err := yaml.Marshal(value.Interface())
			if err != nil {
				return fmt.Errorf("config: encode setting %s", change.path)
			}
			var document yaml.Node
			if err := yaml.Unmarshal(encoded, &document); err != nil || len(document.Content) == 0 {
				return fmt.Errorf("config: encode setting %s", change.path)
			}
			newValue := cloneYAMLNode(document.Content[0])
			setYAMLPathPreserving(root, strings.Split(change.path, "."), newValue)
		}
		encoded, err := yaml.Marshal(root)
		if err != nil {
			return fmt.Errorf("config: marshal %s: %w", path, err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("config: create directory for %s: %w", path, err)
		}
		if err := writePrivateAtomic(path, encoded, ".server-config-*"); err != nil {
			return fmt.Errorf("config: write %s: %w", path, err)
		}
	}
	return nil
}

func setYAMLPathPreserving(root *yaml.Node, path []string, value *yaml.Node) {
	if len(path) == 0 || root.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			old := root.Content[index+1]
			value.HeadComment = old.HeadComment
			value.LineComment = old.LineComment
			value.FootComment = old.FootComment
			if old.Style != 0 {
				value.Style = old.Style
			}
			root.Content[index+1] = value
			return
		}
		if root.Content[index+1].Kind != yaml.MappingNode {
			root.Content[index+1] = emptyYAMLMap()
		}
		setYAMLPathPreserving(root.Content[index+1], path[1:], value)
		return
	}
	setYAMLPath(root, path, value)
}
