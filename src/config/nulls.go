package config

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var yamlUnmarshalerType = reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()

func unmarshalConfigYAML(data []byte, cfg *Config, defaults Config, source string) error {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 {
		return nil
	}
	var warnings []string
	unknownRemoved := false
	if document.Content[0].Kind != yaml.MappingNode {
		warnings = append(warnings, fmt.Sprintf("invalid root value in %s at line %d key <root>; ignored", source, document.Content[0].Line))
	} else {
		applyConfigNode(document.Content[0], reflect.ValueOf(cfg).Elem(), reflect.ValueOf(defaults), "", source, &warnings, &unknownRemoved)
		if cfg.SSL.Port == 0 && cfg.Server.SSL.Port > 0 {
			cfg.SSL.Port = cfg.Server.SSL.Port
		}
		if unknownRemoved {
			if server, _, ok := mappingValue(document.Content[0], "server"); ok {
				if scheduler, _, ok := mappingValue(server, "scheduler"); ok {
					pruneDefaultSchedulerTasks(scheduler)
				}
			}
		}
		registerConfigSources(cfg, document.Content[0], source, warnings)
	}
	for _, warning := range warnings {
		cfg.warnf("%s", warning)
	}
	cfg.syncConfigRootsToServer()
	cfg.syncDatabaseFromCanonical()
	cfg.syncTerminalToServer()
	if unknownRemoved && !cfg.readOnlyLoad {
		if encoded, err := yaml.Marshal(&document); err == nil {
			if writePrivateAtomic(source+".bak", data, ".config-backup-*") == nil {
				_ = writePrivateAtomic(source, encoded, ".config-unknown-*")
			}
		}
	}
	return nil
}

func applyConfigNode(node *yaml.Node, value, defaults reflect.Value, prefix, source string, warnings *[]string, removed ...*bool) {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	if value.IsValid() && value.Kind() == reflect.Pointer && value.Type().Elem().Kind() == reflect.Bool && node.Kind == yaml.ScalarNode {
		if node.Tag == "!!null" || strings.TrimSpace(node.Value) == "" {
			return
		}
		fallback := false
		if !value.IsNil() {
			fallback = value.Elem().Bool()
		}
		parsed, err := ParseBool(node.Value, fallback)
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("invalid value in %s at line %d key %s; using the next lower value", source, node.Line, prefix))
			return
		}
		parsed = ParseBoolOrDefault(prefix, node.Value, fallback)
		value.Set(reflect.ValueOf(&parsed))
		return
	}
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return
		}
		value = value.Elem()
	}
	for defaults.IsValid() && (defaults.Kind() == reflect.Pointer || defaults.Kind() == reflect.Interface) {
		if defaults.IsNil() {
			break
		}
		defaults = defaults.Elem()
	}
	if prefix == "db.cluster" && value.Type() == reflect.TypeOf(DBClusterSettings{}) && node.Kind == yaml.MappingNode {
		incoming := make(DBClusterSettings, 0)
		if err := node.Decode(&incoming); err != nil {
			*warnings = append(*warnings, fmt.Sprintf("invalid value in %s at line %d key %s; using the next lower value: %v", source, node.Line, prefix, err))
			return
		}
		value.Set(reflect.ValueOf(mergeDatabaseClusterSettings(value.Interface().(DBClusterSettings), incoming, node)))
		return
	}
	if isNamedProviderPath(prefix) && value.Kind() == reflect.Slice && node.Kind == yaml.SequenceNode {
		applyNamedProviderList(node, value, defaults, prefix, source, warnings)
		return
	}

	if value.Kind() == reflect.Struct && node.Kind == yaml.MappingNode && !hasYAMLUnmarshaler(value.Type()) {
		applyStructMapping(node, value, defaults, prefix, source, warnings, removed...)
		return
	}
	if value.Kind() == reflect.Map && node.Kind == yaml.MappingNode {
		applyMapMapping(node, value, defaults, prefix, source, warnings, removed...)
		return
	}
	if node.Tag == "!!null" {
		if value.Kind() == reflect.Bool {
			*warnings = append(*warnings, fmt.Sprintf("invalid null in %s at line %d key %s; using the next lower value", source, node.Line, prefix))
			return
		}
		setDefault(value, defaults)
		*warnings = append(*warnings, fmt.Sprintf("invalid null in %s at line %d key %s; using the next lower value", source, node.Line, prefix))
		return
	}
	if value.Kind() == reflect.Bool && node.Kind == yaml.ScalarNode {
		fallback := value.Bool()
		parsed, err := ParseBool(node.Value, fallback)
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("invalid value in %s at line %d key %s; using the next lower value", source, node.Line, prefix))
			return
		}
		value.SetBool(ParseBoolOrDefault(prefix, node.Value, parsed))
		return
	}

	target := reflect.New(value.Type())
	if err := node.Decode(target.Interface()); err != nil {
		setDefault(value, defaults)
		*warnings = append(*warnings, fmt.Sprintf("invalid value in %s at line %d key %s; using the next lower value: %v", source, node.Line, prefix, err))
		return
	}
	if err := validateConfigValue(prefix, target.Elem()); err != nil {
		*warnings = append(*warnings, fmt.Sprintf("invalid value in %s at line %d key %s; using the next lower value: %v", source, node.Line, prefix, err))
		return
	}
	value.Set(target.Elem())
}

func isNamedProviderPath(path string) bool {
	return path == "auth.ldap.providers" || path == "auth.oidc.providers" || path == "auth.saml.providers"
}

func applyNamedProviderList(node *yaml.Node, value, defaults reflect.Value, path, source string, warnings *[]string) {
	var incoming []map[string]any
	if err := node.Decode(&incoming); err != nil {
		setDefault(value, defaults)
		*warnings = append(*warnings, fmt.Sprintf("invalid value in %s at line %d key %s; using the next lower value: %v", source, node.Line, path, err))
		return
	}
	if len(incoming) == 0 {
		value.Set(reflect.MakeSlice(value.Type(), 0, 0))
		return
	}
	providers := make([]map[string]any, 0, value.Len()+len(incoming))
	indexes := make(map[string]int, value.Len()+len(incoming))
	for i := 0; i < value.Len(); i++ {
		provider, ok := value.Index(i).Interface().(map[string]any)
		if !ok {
			continue
		}
		name := providerName(provider)
		if name == "" {
			*warnings = append(*warnings, fmt.Sprintf("provider without a name in %s at line %d key %s[%d]; ignored", source, node.Line, path, i))
			continue
		}
		if index, exists := indexes[name]; exists {
			providers[index] = mergeProviderMaps(providers[index], provider)
			continue
		}
		indexes[name] = len(providers)
		providers = append(providers, cloneProviderMap(provider))
	}
	for i, provider := range incoming {
		name := providerName(provider)
		if name == "" {
			*warnings = append(*warnings, fmt.Sprintf("provider without a name in %s at line %d key %s[%d]; ignored", source, node.Content[i].Line, path, i))
			continue
		}
		if index, exists := indexes[name]; exists {
			providers[index] = mergeProviderMaps(providers[index], provider)
			continue
		}
		indexes[name] = len(providers)
		providers = append(providers, cloneProviderMap(provider))
	}
	value.Set(reflect.ValueOf(providers))
}

func providerName(provider map[string]any) string {
	name, _ := provider["name"].(string)
	return strings.TrimSpace(name)
}

func cloneProviderMap(provider map[string]any) map[string]any {
	copy := make(map[string]any, len(provider))
	for key, value := range provider {
		copy[key] = value
	}
	return copy
}

func mergeProviderMaps(current, later map[string]any) map[string]any {
	merged := cloneProviderMap(current)
	for key, value := range later {
		currentMap, currentOK := merged[key].(map[string]any)
		laterMap, laterOK := value.(map[string]any)
		if currentOK && laterOK {
			merged[key] = mergeProviderMaps(currentMap, laterMap)
		} else {
			merged[key] = value
		}
	}
	return merged
}

func applyStructMapping(node *yaml.Node, value, defaults reflect.Value, prefix, source string, warnings *[]string, removed ...*bool) {
	seen := make(map[string]int)
	warned := make(map[string]bool)
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode, valueNode := node.Content[i], node.Content[i+1]
		key := keyNode.Value
		path := joinConfigPath(prefix, key)
		if _, duplicate := seen[key]; duplicate {
			field, defaultField, ok := configField(value, defaults, key)
			if ok && !warned[key] {
				setDefault(field, defaultField)
				*warnings = append(*warnings, fmt.Sprintf("duplicate key in %s at line %d key %s; using the next lower value", source, keyNode.Line, path))
				warned[key] = true
			}
			continue
		}
		seen[key] = i + 1
		if prefix == "server" && key == "port" && valueNode.Kind == yaml.ScalarNode && valueNode.Tag == "!!str" && strings.ContainsAny(valueNode.Value, ",:") {
			if applyDualPortValue(value, defaults, valueNode, source, warnings) {
				continue
			}
		}
		field, defaultField, ok := configField(value, defaults, key)
		if !ok {
			if field, defaultField, found := inlineMapField(value, defaults); found {
				entry := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{keyNode, valueNode}}
				entryRemoved := false
				applyMapMapping(entry, field, defaultField, prefix, source, warnings, &entryRemoved)
				if entryRemoved {
					if len(removed) > 0 && removed[0] != nil {
						*removed[0] = true
					}
					node.Content = append(node.Content[:i], node.Content[i+2:]...)
					i -= 2
				}
				continue
			}
			node.Content = append(node.Content[:i], node.Content[i+2:]...)
			if len(removed) > 0 && removed[0] != nil {
				*removed[0] = true
			}
			i -= 2
			continue
		}
		applyConfigNode(valueNode, field, defaultField, path, source, warnings, removed...)
	}
}

func inlineMapField(value, defaults reflect.Value) (reflect.Value, reflect.Value, bool) {
	for value.IsValid() && value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return reflect.Value{}, reflect.Value{}, false
		}
		value = value.Elem()
	}
	for defaults.IsValid() && defaults.Kind() == reflect.Pointer {
		if defaults.IsNil() {
			break
		}
		defaults = defaults.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return reflect.Value{}, reflect.Value{}, false
	}
	for index := 0; index < value.NumField(); index++ {
		fieldType := value.Type().Field(index)
		if fieldType.PkgPath != "" || !strings.Contains(strings.Join(strings.Split(fieldType.Tag.Get("yaml"), ",")[1:], ","), "inline") {
			continue
		}
		field := value.Field(index)
		var defaultField reflect.Value
		if defaults.IsValid() && defaults.Kind() == reflect.Struct && index < defaults.NumField() {
			defaultField = defaults.Field(index)
		}
		for field.IsValid() && field.Kind() == reflect.Pointer {
			if field.IsNil() {
				break
			}
			field = field.Elem()
		}
		if field.IsValid() && field.Kind() == reflect.Map {
			return field, defaultField, field.CanSet()
		}
		if field.IsValid() && field.Kind() == reflect.Struct {
			if inlineField, inlineDefaults, ok := inlineMapField(field, defaultField); ok {
				return inlineField, inlineDefaults, ok
			}
		}
	}
	return reflect.Value{}, reflect.Value{}, false
}

func applyDualPortValue(server, defaults reflect.Value, node *yaml.Node, source string, warnings *[]string) bool {
	raw := strings.TrimSpace(node.Value)
	separator := ","
	if strings.Contains(raw, ":") {
		separator = ":"
	}
	parts := strings.Split(raw, separator)
	if len(parts) != 2 {
		return false
	}
	parsePort := func(value string, allowZero bool) (int, bool) {
		value = strings.TrimSpace(value)
		if strings.EqualFold(value, "none") || value == "0" {
			return 0, allowZero
		}
		port, err := strconv.Atoi(value)
		return port, err == nil && port >= 1 && port <= 65535
	}
	httpPort, httpOK := parsePort(parts[0], true)
	httpsPort, httpsOK := parsePort(parts[1], false)
	if !httpOK || !httpsOK {
		*warnings = append(*warnings, fmt.Sprintf("invalid server.port %q, using the configured default", raw))
		return true
	}
	port, _, ok := configField(server, defaults, "port")
	if !ok {
		return false
	}
	port.SetInt(int64(httpPort))
	ssl := server.FieldByName("SSL")
	if !ssl.IsValid() || !ssl.CanSet() || ssl.Kind() != reflect.Struct {
		return false
	}
	sslPort := ssl.FieldByName("Port")
	if !sslPort.IsValid() || !sslPort.CanSet() || sslPort.Kind() != reflect.Int {
		return false
	}
	sslPort.SetInt(int64(httpsPort))
	return true
}

func applyMapMapping(node *yaml.Node, value, defaults reflect.Value, prefix, source string, warnings *[]string, removed ...*bool) {
	if value.IsNil() {
		value.Set(reflect.MakeMap(value.Type()))
	}
	seen := make(map[string]bool)
	warned := make(map[string]bool)
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode, valueNode := node.Content[i], node.Content[i+1]
		keyText := keyNode.Value
		path := joinConfigPath(prefix, keyText)
		if prefix == "scheduler" && !isSchedulerConfigurableTask(keyText) {
			node.Content = append(node.Content[:i], node.Content[i+2:]...)
			if len(removed) > 0 && removed[0] != nil {
				*removed[0] = true
			}
			i -= 2
			continue
		}
		key := decodeMapKey(keyNode, value.Type().Key())
		if !key.IsValid() {
			*warnings = append(*warnings, fmt.Sprintf("invalid map key in %s at line %d key %s; ignored", source, keyNode.Line, path))
			continue
		}
		if seen[keyText] {
			defaultItem := reflect.Value{}
			foundDefault := false
			if defaults.IsValid() && defaults.Kind() == reflect.Map {
				defaultItem = defaults.MapIndex(key)
				foundDefault = defaultItem.IsValid()
			}
			if foundDefault {
				item := reflect.New(value.Type().Elem()).Elem()
				setDefault(item, defaultItem)
				value.SetMapIndex(key, item)
			} else {
				value.SetMapIndex(key, reflect.Value{})
			}
			if !warned[keyText] {
				*warnings = append(*warnings, fmt.Sprintf("duplicate key in %s at line %d key %s; using the next lower value", source, keyNode.Line, path))
				warned[keyText] = true
			}
			continue
		}
		seen[keyText] = true
		item := reflect.New(value.Type().Elem()).Elem()
		if existing := value.MapIndex(key); existing.IsValid() {
			item.Set(existing)
		}
		defaultItem := reflect.Value{}
		if defaults.IsValid() && defaults.Kind() == reflect.Map {
			defaultItem = defaults.MapIndex(key)
		}
		itemRemoved := false
		applyConfigNode(valueNode, item, defaultItem, path, source, warnings, &itemRemoved)
		if itemRemoved && len(removed) > 0 && removed[0] != nil {
			*removed[0] = true
		}
		if itemRemoved && reflect.DeepEqual(item.Interface(), reflect.Zero(item.Type()).Interface()) {
			node.Content = append(node.Content[:i], node.Content[i+2:]...)
			i -= 2
			continue
		}
		value.SetMapIndex(key, item)
	}
}

func isSchedulerConfigurableTask(name string) bool {
	switch name {
	case "geoip_update", "blocklist_update", "cve_update", "update_check",
		"public_ip_refresh", "backup_daily", "backup_hourly":
		return true
	default:
		return false
	}
}

func decodeMapKey(node *yaml.Node, keyType reflect.Type) reflect.Value {
	key := reflect.New(keyType).Elem()
	if err := node.Decode(key.Addr().Interface()); err != nil {
		return reflect.Value{}
	}
	return key
}

func setDefault(value, defaults reflect.Value) {
	if !value.IsValid() || !value.CanSet() {
		return
	}
	if defaults.IsValid() && defaults.Type().AssignableTo(value.Type()) {
		value.Set(defaults)
		return
	}
	value.Set(reflect.Zero(value.Type()))
}

func hasYAMLUnmarshaler(valueType reflect.Type) bool {
	return reflect.PointerTo(valueType).Implements(yamlUnmarshalerType)
}

func joinConfigPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func configField(value, defaults reflect.Value, key string) (reflect.Value, reflect.Value, bool) {
	for value.IsValid() && value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return reflect.Value{}, reflect.Value{}, false
		}
		value = value.Elem()
	}
	for defaults.IsValid() && defaults.Kind() == reflect.Pointer {
		if defaults.IsNil() {
			break
		}
		defaults = defaults.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return reflect.Value{}, reflect.Value{}, false
	}
	for i := 0; i < value.NumField(); i++ {
		fieldType := value.Type().Field(i)
		if fieldType.PkgPath != "" {
			continue
		}
		tagParts := strings.Split(fieldType.Tag.Get("yaml"), ",")
		tag := tagParts[0]
		if len(tagParts) > 1 && strings.Contains(tagParts[1], "inline") {
			var defaultField reflect.Value
			if defaults.IsValid() && defaults.Kind() == reflect.Struct && i < defaults.NumField() {
				defaultField = defaults.Field(i)
			}
			if field, defaultValue, ok := configField(value.Field(i), defaultField, key); ok {
				return field, defaultValue, true
			}
			continue
		}
		if tag == "-" {
			continue
		}
		if tag == "" {
			tag = strings.ToLower(fieldType.Name)
		}
		if tag != key {
			continue
		}
		field := value.Field(i)
		var defaultField reflect.Value
		if defaults.IsValid() && defaults.Kind() == reflect.Struct && i < defaults.NumField() {
			defaultField = defaults.Field(i)
		}
		return field, defaultField, field.CanSet()
	}
	return reflect.Value{}, reflect.Value{}, false
}
