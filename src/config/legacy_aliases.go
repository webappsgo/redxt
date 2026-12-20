package config

import (
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

type legacyAliasConflict struct {
	LeftKey    string
	RightKey   string
	LeftPath   []string
	RightPath  []string
	LeftValue  *yaml.Node
	RightValue *yaml.Node
	Target     []string
}

func migrateLegacyConfigYAML(data []byte) ([]byte, bool, error) {
	persisted, _, changed, _, err := migrateLegacyConfigYAMLForLoad(data)
	return persisted, changed, err
}

func migrateLegacyConfigYAMLForLoad(data []byte) ([]byte, []byte, bool, []legacyAliasConflict, error) {
	clean, conflicts, aliasesChanged, err := prepareLegacyAliases(data)
	if err != nil {
		return data, data, false, nil, err
	}
	runtime, coreChanged, err := migrateLegacyConfigYAMLCore(clean)
	if err != nil {
		return data, data, false, nil, err
	}
	changed := aliasesChanged || coreChanged || len(conflicts) > 0
	if len(conflicts) == 0 {
		return runtime, runtime, changed, nil, nil
	}
	persisted, err := restoreLegacyAliasConflicts(runtime, conflicts)
	if err != nil {
		return data, data, false, nil, err
	}
	return persisted, runtime, changed, conflicts, nil
}

func prepareLegacyAliases(data []byte) ([]byte, []legacyAliasConflict, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return data, nil, false, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return data, nil, false, nil
	}
	root := document.Content[0]
	server, _, hasServer := mappingValue(root, "server")
	if !hasServer || server.Kind != yaml.MappingNode {
		return data, nil, false, nil
	}
	var conflicts []legacyAliasConflict
	changed := false
	if rate, _, hasRate := mappingValue(server, "rate_limit"); hasRate && rate.Kind == yaml.MappingNode {
		if limits, _, hasLimits := mappingValue(server, "limits"); hasLimits && limits.Kind == yaml.MappingNode {
			rateValues := flattenYAMLLeaves(normalizeLegacyRateLimit(rate))
			limitValues := flattenYAMLLeaves(normalizeLegacyRequestLimits(limits))
			for target, leftValue := range rateValues {
				rightValue, exists := limitValues[target]
				if !exists || equalYAMLPath(root, append([]string{"limit"}, strings.Split(target, ".")...)) || semanticYAMLEqual(leftValue, rightValue) {
					continue
				}
				parts := strings.Split(target, ".")
				leftRelative := rateAliasSourcePath(rate, parts)
				leftPath := append([]string{"server", "rate_limit"}, leftRelative...)
				rightPath := append([]string{"server", "limits"}, parts...)
				rightValue, _ = nodeAtPath(root, rightPath)
				leftValue, _ = nodeAtPath(root, leftPath)
				conflicts = append(conflicts, legacyAliasConflict{
					LeftKey: strings.Join(leftPath, "."), RightKey: strings.Join(rightPath, "."),
					LeftPath: leftPath, RightPath: rightPath,
					LeftValue: cloneYAMLNode(leftValue), RightValue: cloneYAMLNode(rightValue),
					Target: append([]string{"limit"}, parts...),
				})
				changed = removeYAMLPathPruning(root, leftPath) || changed
				changed = removeYAMLPathPruning(root, rightPath) || changed
			}
		}
	}
	dnsConflicts, dnsChanged := prepareLegacyDNSProviderAliases(root)
	conflicts = append(conflicts, dnsConflicts...)
	changed = changed || dnsChanged
	if !changed {
		return data, conflicts, false, nil
	}
	clean, err := yaml.Marshal(&document)
	if err != nil {
		return data, nil, false, err
	}
	return clean, conflicts, true, nil
}

func prepareLegacyDNSProviderAliases(root *yaml.Node) ([]legacyAliasConflict, bool) {
	canonical := []string{"server", "ssl", "letsencrypt", "dns_provider"}
	primary := []string{"server", "ssl", "dns01", "provider"}
	secondary := []string{"server", "ssl", "letsencrypt", "provider"}
	_, hasCanonical := nodeAtPath(root, canonical)
	primaryNode, hasPrimary := nodeAtPath(root, primary)
	secondaryNode, hasSecondary := nodeAtPath(root, secondary)
	if !hasPrimary && !hasSecondary {
		return nil, false
	}
	if hasCanonical {
		changed := removeYAMLPathPruning(root, primary)
		changed = removeYAMLPathPruning(root, secondary) || changed
		return nil, changed
	}
	if hasPrimary && hasSecondary && !semanticYAMLEqual(primaryNode, secondaryNode) {
		conflict := legacyAliasConflict{
			LeftKey: strings.Join(primary, "."), RightKey: strings.Join(secondary, "."),
			LeftPath: primary, RightPath: secondary,
			LeftValue: cloneYAMLNode(primaryNode), RightValue: cloneYAMLNode(secondaryNode),
			Target: canonical,
		}
		changed := removeYAMLPathPruning(root, primary)
		changed = removeYAMLPathPruning(root, secondary) || changed
		return []legacyAliasConflict{conflict}, changed
	}
	value := primaryNode
	if !hasPrimary {
		value = secondaryNode
	}
	setYAMLPath(root, canonical, cloneYAMLNode(value))
	removeYAMLPathPruning(root, primary)
	removeYAMLPathPruning(root, secondary)
	return nil, true
}

func normalizeLegacyRateLimit(node *yaml.Node) *yaml.Node {
	legacy := cloneYAMLNode(node)
	normalizeLegacyLimitWindows(legacy)
	if auth, _, exists := mappingValue(legacy, "auth"); exists && auth.Kind == yaml.MappingNode {
		if login, loginIndex, hasLogin := mappingValue(auth, "login"); hasLogin {
			removeMappingEntry(auth, loginIndex)
			if login.Kind == yaml.MappingNode {
				if window, _, hasWindow := mappingValue(login, "window"); hasWindow {
					normalizeLimitWindow(window)
				}
				setMappingValue(legacy, "auth_failures", login)
			}
			if len(auth.Content) == 0 {
				_, authIndex, _ := mappingValue(legacy, "auth")
				removeMappingEntry(legacy, authIndex)
			}
		}
	}
	for _, key := range []string{"enabled", "requests", "window"} {
		if _, fieldIndex, exists := mappingValue(legacy, key); exists {
			removeMappingEntry(legacy, fieldIndex)
		}
	}
	return legacy
}

func normalizeLegacyRequestLimits(node *yaml.Node) *yaml.Node {
	legacy := cloneYAMLNode(node)
	normalizeLegacyLimitWindows(legacy)
	for _, key := range []string{"read_timeout", "write_timeout", "idle_timeout"} {
		if value, _, exists := mappingValue(legacy, key); exists && value.Kind == yaml.ScalarNode && value.Tag == "!!int" {
			value.Value += "s"
			value.Tag = "!!str"
		}
	}
	return legacy
}

func normalizeLegacyLimitWindows(node *yaml.Node) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == "window" {
			normalizeLimitWindow(node.Content[index+1])
			continue
		}
		normalizeLegacyLimitWindows(node.Content[index+1])
	}
}

func rateAliasSourcePath(rate *yaml.Node, target []string) []string {
	if len(target) > 0 && target[0] == "auth_failures" {
		if _, ok := nodeAtPath(rate, []string{"auth", "login"}); ok {
			return append([]string{"auth", "login"}, target[1:]...)
		}
	}
	return target
}

func flattenYAMLLeaves(node *yaml.Node) map[string]*yaml.Node {
	result := make(map[string]*yaml.Node)
	var visit func(*yaml.Node, []string)
	visit = func(current *yaml.Node, path []string) {
		if current.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(current.Content); index += 2 {
				visit(current.Content[index+1], append(append([]string(nil), path...), current.Content[index].Value))
			}
			return
		}
		result[strings.Join(path, ".")] = current
	}
	visit(node, nil)
	return result
}

func semanticYAMLEqual(left, right *yaml.Node) bool {
	if left == nil || right == nil || left.Kind != right.Kind || left.Tag != right.Tag {
		return left == right
	}
	if left.Kind == yaml.MappingNode {
		if len(left.Content) != len(right.Content) {
			return false
		}
		for index := 0; index+1 < len(left.Content); index += 2 {
			value, _, ok := mappingValue(right, left.Content[index].Value)
			if !ok || !semanticYAMLEqual(left.Content[index+1], value) {
				return false
			}
		}
		return true
	}
	if left.Kind == yaml.SequenceNode {
		if len(left.Content) != len(right.Content) {
			return false
		}
		for index := range left.Content {
			if !semanticYAMLEqual(left.Content[index], right.Content[index]) {
				return false
			}
		}
		return true
	}
	return left.Value == right.Value
}

func equalYAMLPath(root *yaml.Node, path []string) bool {
	_, ok := nodeAtPath(root, path)
	return ok
}

func nodeAtPath(root *yaml.Node, path []string) (*yaml.Node, bool) {
	current := root
	for _, key := range path {
		var ok bool
		current, _, ok = mappingValue(current, key)
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func removeYAMLPathPruning(root *yaml.Node, path []string) bool {
	if root == nil || root.Kind != yaml.MappingNode || len(path) == 0 {
		return false
	}
	value, index, ok := mappingValue(root, path[0])
	if !ok {
		return false
	}
	if len(path) == 1 {
		removeMappingEntry(root, index)
		return true
	}
	changed := removeYAMLPathPruning(value, path[1:])
	if changed && value.Kind == yaml.MappingNode && len(value.Content) == 0 {
		removeMappingEntry(root, index)
	}
	return changed
}

func restoreLegacyAliasConflicts(data []byte, conflicts []legacyAliasConflict) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return data, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return data, nil
	}
	root := document.Content[0]
	for _, conflict := range conflicts {
		setYAMLPath(root, conflict.LeftPath, cloneYAMLNode(conflict.LeftValue))
		setYAMLPath(root, conflict.RightPath, cloneYAMLNode(conflict.RightValue))
	}
	return yaml.Marshal(&document)
}

func resetConfigPath(value, defaults reflect.Value, path []string) bool {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return false
		}
		value = value.Elem()
	}
	for defaults.IsValid() && (defaults.Kind() == reflect.Pointer || defaults.Kind() == reflect.Interface) {
		if defaults.IsNil() {
			return false
		}
		defaults = defaults.Elem()
	}
	if len(path) == 0 {
		if !value.IsValid() || !defaults.IsValid() || !value.CanSet() || value.Type() != defaults.Type() {
			return false
		}
		value.Set(defaults)
		return true
	}
	if !value.IsValid() || !defaults.IsValid() || value.Kind() != reflect.Struct || defaults.Kind() != reflect.Struct {
		return false
	}
	for index := 0; index < value.NumField(); index++ {
		field := value.Type().Field(index)
		tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
		if tag == path[0] {
			return resetConfigPath(value.Field(index), defaults.Field(index), path[1:])
		}
	}
	return false
}
