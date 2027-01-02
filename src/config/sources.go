package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type configValueChange struct {
	path  string
	value reflect.Value
}

// SetSource records the effective source for a setting override.
func (c *Config) SetSource(path, source string) {
	if c.sources == nil {
		c.sources = make(map[string]string)
	}
	if source == "" {
		delete(c.sources, path)
		return
	}
	c.sources[path] = source
	if !readOnlyConfigSource(source) || c.snapshot == nil {
		return
	}
	current, currentOK := configValueAt(c, path)
	snapshot, snapshotOK := configValueAt(c.snapshot, path)
	if currentOK && snapshotOK && snapshot.CanSet() && current.Type() == snapshot.Type() {
		snapshot.Set(current)
	}
}

// Source returns the file path or named override that currently supplies a setting.
func (c *Config) Source(path string) string {
	if c == nil {
		return ""
	}
	source := c.sources[path]
	if filepath.Base(source) == "cluster.yml" && filepath.Base(filepath.Dir(source)) == "server.d" {
		return "cluster database"
	}
	return source
}

// SourceReadOnly reports whether the effective source of a setting is an
// every-start environment variable or command-line flag.
func (c *Config) SourceReadOnly(path string) bool {
	return c != nil && readOnlyConfigSource(c.Source(path))
}

func readOnlyConfigSource(source string) bool {
	return strings.HasPrefix(source, "environment variable ") || strings.HasPrefix(source, "command-line flag ")
}

func (c *Config) validateConfigChangesWritable() error {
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
	for _, change := range changes {
		if source := c.sources[change.path]; readOnlyConfigSource(source) && !c.firstRun {
			return fmt.Errorf("config: %s is read-only because it is supplied by %s", change.path, source)
		}
	}
	return nil
}

var yamlMarshalerType = reflect.TypeOf((*yaml.Marshaler)(nil)).Elem()

func cloneConfigSnapshot(cfg *Config) (*Config, error) {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	clone := DefaultConfig()
	clone.snapshot = nil
	clone.ConfigPath = cfg.ConfigPath
	if err := yaml.Unmarshal(data, clone); err != nil {
		return nil, err
	}
	clone.syncConfigRootsToServer()
	clone.syncDatabaseFromCanonical()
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
	if prefix == "db.cluster" && value.Type() == reflect.TypeOf(DBClusterSettings{}) && node.Kind == yaml.MappingNode {
		cfg.sources[prefix] = source
		registerDatabaseClusterSources(cfg, node, source)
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

func registerDatabaseClusterSources(cfg *Config, node *yaml.Node, source string) {
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, memberNode := node.Content[index].Value, node.Content[index+1]
		memberPath := []string{"db", "cluster"}
		if _, err := strconv.Atoi(key); err == nil {
			if memberNode.Kind != yaml.MappingNode {
				continue
			}
			for memberIndex := 0; memberIndex+1 < len(memberNode.Content); memberIndex += 2 {
				typeKey, values := memberNode.Content[memberIndex].Value, memberNode.Content[memberIndex+1]
				registerDatabaseClusterMemberSources(cfg, append(memberPath, key, typeKey), values, source)
			}
			continue
		}
		registerDatabaseClusterMemberSources(cfg, append(memberPath, key), memberNode, source)
	}
}

func registerDatabaseClusterMemberSources(cfg *Config, memberPath []string, node *yaml.Node, source string) {
	if node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		path := append(append([]string(nil), memberPath...), key)
		if key == "tls" && value.Kind == yaml.MappingNode {
			for tlsIndex := 0; tlsIndex+1 < len(value.Content); tlsIndex += 2 {
				cfg.sources[strings.Join(append(path, value.Content[tlsIndex].Value), ".")] = source
			}
			continue
		}
		cfg.sources[strings.Join(path, ".")] = source
	}
}

func sourceWarning(warnings []string, path string) bool {
	if path == "" {
		return false
	}
	for _, warning := range warnings {
		if warningNamesConfigPath(warning, path) && (strings.Contains(warning, "invalid") || strings.Contains(warning, "duplicate") || strings.Contains(warning, "unknown")) {
			return true
		}
	}
	return false
}

func warningNamesConfigPath(warning, path string) bool {
	parts := strings.Split(path, ".")
	if len(parts) < 2 {
		return false
	}
	for start := range parts[:len(parts)-1] {
		candidate := strings.Join(parts[start:], ".")
		for offset := 0; offset < len(warning); {
			index := strings.Index(warning[offset:], candidate)
			if index < 0 {
				break
			}
			index += offset
			end := index + len(candidate)
			leftOK := index == 0 || !isConfigPathChar(warning[index-1]) || warning[index-1] == '.'
			rightOK := end == len(warning) || !isConfigPathChar(warning[end]) || warning[end] == '.' || warning[end] == '['
			if leftOK && rightOK {
				return true
			}
			offset = index + 1
		}
	}
	return false
}

func isConfigPathChar(value byte) bool {
	return value == '_' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9'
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
	if before.IsValid() && after.IsValid() && before.Type() == after.Type() &&
		before.Kind() == reflect.Map && prefix == "scheduler" {
		keys := make(map[reflect.Value]struct{}, before.Len()+after.Len())
		for _, key := range before.MapKeys() {
			keys[key] = struct{}{}
		}
		for _, key := range after.MapKeys() {
			keys[key] = struct{}{}
		}
		ordered := make([]reflect.Value, 0, len(keys))
		for key := range keys {
			ordered = append(ordered, key)
		}
		sort.Slice(ordered, func(i, j int) bool { return ordered[i].String() < ordered[j].String() })
		for _, key := range ordered {
			oldValue, newValue := before.MapIndex(key), after.MapIndex(key)
			if !oldValue.IsValid() || !newValue.IsValid() {
				if !reflect.DeepEqual(valueInterface(oldValue), valueInterface(newValue)) {
					*changes = append(*changes, configValueChange{path: joinConfigPath(prefix, key.String()), value: newValue})
				}
				continue
			}
			configValueChanges(oldValue, newValue, joinConfigPath(prefix, key.String()), changes)
		}
		return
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
			if len(parts) > 1 && strings.Contains(parts[1], "inline") {
				configValueChanges(before.Field(index), after.Field(index), prefix, changes)
				continue
			}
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

func cloneConfigForLayer(cfg *Config) *Config {
	clone := *cfg
	value := reflect.ValueOf(&clone).Elem()
	original := reflect.ValueOf(cfg).Elem()
	for index := 0; index < value.NumField(); index++ {
		field := value.Type().Field(index)
		if field.PkgPath != "" || field.Name == "sources" || field.Name == "warnings" || field.Name == "snapshot" {
			continue
		}
		value.Field(index).Set(cloneConfigValue(original.Field(index)))
	}
	clone.sources = make(map[string]string, len(cfg.sources))
	for path, source := range cfg.sources {
		clone.sources[path] = source
	}
	clone.warnings = append([]string(nil), cfg.warnings...)
	return &clone
}

func cloneConfigValue(value reflect.Value) reflect.Value {
	if !value.IsValid() {
		return value
	}
	switch value.Kind() {
	case reflect.Interface:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.New(value.Type()).Elem()
		copy.Set(cloneConfigValue(value.Elem()))
		return copy
	case reflect.Pointer:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.New(value.Type().Elem())
		copy.Elem().Set(cloneConfigValue(value.Elem()))
		return copy
	case reflect.Map:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.MakeMapWithSize(value.Type(), value.Len())
		iter := value.MapRange()
		for iter.Next() {
			copy.SetMapIndex(iter.Key(), cloneConfigValue(iter.Value()))
		}
		return copy
	case reflect.Slice:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
		for index := 0; index < value.Len(); index++ {
			copy.Index(index).Set(cloneConfigValue(value.Index(index)))
		}
		return copy
	case reflect.Array:
		copy := reflect.New(value.Type()).Elem()
		for index := 0; index < value.Len(); index++ {
			copy.Index(index).Set(cloneConfigValue(value.Index(index)))
		}
		return copy
	case reflect.Struct:
		copy := reflect.New(value.Type()).Elem()
		copy.Set(value)
		for index := 0; index < value.NumField(); index++ {
			if copy.Field(index).CanSet() && value.Field(index).CanInterface() {
				copy.Field(index).Set(cloneConfigValue(value.Field(index)))
			}
		}
		return copy
	default:
		return value
	}
}

func validateConfigLayer(cfg, lower *Config, source string, data []byte, shadowed map[string]struct{}) {
	warningStart := len(cfg.warnings)
	before := cloneConfigForLayer(cfg)
	cfg.Validate()
	cfg.syncCanonicalFromDatabase()
	var changes []configValueChange
	configValueChanges(reflect.ValueOf(before).Elem(), reflect.ValueOf(cfg).Elem(), "", &changes)
	invalidPaths := make([]string, 0, len(changes))
	shadowedPaths := make([]string, 0, len(changes))
	for _, warning := range cfg.warnings[warningStart:] {
		for _, change := range changes {
			if warningNamesConfigPath(warning, change.path) && cfg.sources[change.path] == source {
				if _, isShadowed := shadowed[change.path]; isShadowed {
					shadowedPaths = append(shadowedPaths, change.path)
				} else {
					invalidPaths = append(invalidPaths, change.path)
				}
			}
		}
	}
	invalidPaths = uniqueStrings(invalidPaths)
	shadowedPaths = uniqueStrings(shadowedPaths)
	for _, change := range changes {
		if containsString(shadowedPaths, change.path) {
			restoreConfigValue(cfg, before, change.path)
			continue
		}
		if !containsString(invalidPaths, change.path) {
			continue
		}
		if restoreConfigValue(cfg, lower, change.path) {
			cfg.sources[change.path] = lower.sources[change.path]
		}
	}
	if len(invalidPaths) == 0 && len(shadowedPaths) == 0 {
		return
	}
	kept := cfg.warnings[:warningStart]
	for _, warning := range cfg.warnings[warningStart:] {
		matched := false
		for _, path := range append(invalidPaths, shadowedPaths...) {
			if strings.Contains(warning, path) {
				matched = true
				break
			}
		}
		if !matched {
			kept = append(kept, warning)
		}
	}
	cfg.warnings = kept
	for _, path := range invalidPaths {
		line := configYAMLLine(data, path)
		cfg.warnf("invalid value in %s at line %d key %s; using the next lower value", source, line, path)
	}
}

func startupConfigShadows(settings *StartupSettings) map[string]struct{} {
	shadowed := make(map[string]struct{})
	if settings != nil {
		for path, source := range map[string]string{
			"server.port":    settings.PortSource,
			"ssl.port":       settings.SSLPortSource,
			"server.address": settings.ListenSource,
			"server.mode":    settings.ModeSource,
		} {
			if readOnlyConfigSource(source) {
				shadowed[path] = struct{}{}
			}
		}
	}
	if value := strings.TrimSpace(os.Getenv("REDXT_OUTPUT_COLOR")); value != "" {
		if _, err := ParseBool(value, false); err == nil || strings.EqualFold(value, "auto") {
			shadowed["terminal.color"] = struct{}{}
		}
	}
	if value, exists := os.LookupEnv("REDXT_OUTPUT_EMOJI"); exists {
		if _, err := ParseBool(value, false); err == nil {
			shadowed["terminal.emoji"] = struct{}{}
		}
	}
	return shadowed
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}
	return unique
}

func containsString(values []string, sought string) bool {
	for _, value := range values {
		if value == sought {
			return true
		}
	}
	return false
}

func restoreConfigValue(target, source *Config, path string) bool {
	destination, destinationOK := configValueAt(target, path)
	original, originalOK := configValueAt(source, path)
	if !destinationOK || !originalOK || !destination.CanSet() || destination.Type() != original.Type() {
		return false
	}
	destination.Set(cloneConfigValue(original))
	return true
}

func configYAMLLine(data []byte, path string) int {
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
		return 0
	}
	node := document.Content[0]
	for _, part := range strings.Split(path, ".") {
		if node.Kind == yaml.AliasNode && node.Alias != nil {
			node = node.Alias
		}
		name := part
		index := -1
		if open := strings.IndexByte(part, '['); open >= 0 && strings.HasSuffix(part, "]") {
			name = part[:open]
			parsed, err := strconv.Atoi(part[open+1 : len(part)-1])
			if err != nil {
				return node.Line
			}
			index = parsed
		}
		if name != "" {
			if node.Kind != yaml.MappingNode {
				return node.Line
			}
			found := false
			for pair := 0; pair+1 < len(node.Content); pair += 2 {
				if node.Content[pair].Value == name {
					node = node.Content[pair+1]
					found = true
					break
				}
			}
			if !found {
				return 0
			}
		}
		if index >= 0 {
			if node.Kind != yaml.SequenceNode || index >= len(node.Content) {
				return node.Line
			}
			node = node.Content[index]
		}
	}
	return node.Line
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
	if !c.firstRun && c.Source("server.spec_version") == "" {
		changes = append(changes, configValueChange{path: "server.spec_version", value: reflect.ValueOf(c.Server.SpecVersion)})
	}
	if err := c.saveClusterConfigChanges(before); err != nil {
		return err
	}
	if c.firstRun {
		groups := make(map[string][]configValueChange)
		for _, change := range changes {
			if !firstRunConfigValue(change.path) || readOnlyConfigSource(c.sources[change.path]) || c.clusterConfigWriter != nil && isSharedConfigPath(change.path) {
				continue
			}
			groups[c.path] = append(groups[c.path], change)
		}
		if readOnlyConfigSource(c.sources["server.port"]) {
			groups[c.path] = append(groups[c.path], configValueChange{path: "server.port", value: reflect.ValueOf(firstRunPersistedPort())})
		} else if len(groups[c.path]) == 0 {
			groups[c.path] = []configValueChange{{path: "server.port", value: reflect.ValueOf(c.Server.Port)}}
		}
		groups[c.path] = append(groups[c.path], configValueChange{path: "server.spec_version", value: reflect.ValueOf(InstallSpecVersion())})
		if err := c.writeConfigChanges(groups); err != nil {
			return err
		}
		c.SetSource("server.spec_version", c.path)
		return nil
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
		if c.clusterConfigWriter != nil && isSharedConfigPath(change.path) {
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
	if c.Source("server.spec_version") == "" {
		c.SetSource("server.spec_version", c.path)
	}
	if c.restartDeferral {
		if _, err := c.PreserveRestartRequired(before); err != nil {
			return err
		}
	}
	return nil
}

func firstRunConfigValue(path string) bool {
	switch path {
	case "server.port", "server.mode", "server.spec_version", "ssl.enabled",
		"branding.title", "branding.tagline",
		"db.driver", "db.url", "db.cluster", "db.cache.url",
		"db.cache.type", "db.cache.host", "db.cache.port",
		"db.cache.db", "db.cache.user", "i2p.enabled",
		"notify.email.smtp.host", "notify.email.smtp.port", "notify.email.smtp.user",
		"notify.email.smtp.tls.mode", "notify.email.from.name", "notify.email.from.address":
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
	if strings.HasPrefix(path, "db.cluster.") && (strings.HasSuffix(path, ".password") || strings.HasSuffix(path, ".token") || strings.HasSuffix(path, ".url")) {
		return true
	}
	return strings.HasSuffix(path, ".client_secret") || strings.HasSuffix(path, ".bind_password") || strings.HasSuffix(path, ".sp_private_key_pem")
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
			value := change.value
			if !value.IsValid() || !value.CanInterface() {
				var ok bool
				value, ok = configValueAt(c, change.path)
				if !ok {
					return fmt.Errorf("config: cannot locate setting %s", change.path)
				}
			}
			if change.path == "db.url" && value.Kind() == reflect.String && strings.TrimSpace(value.String()) == "" {
				removeYAMLPath(root, strings.Split(change.path, "."))
				continue
			}
			if change.path == "db.cluster" {
				value = reflect.ValueOf(publicDatabaseCluster(c.DB.Cluster))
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
