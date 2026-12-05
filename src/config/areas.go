package config

import (
	"reflect"

	"gopkg.in/yaml.v3"
)

func pruneDefaultSchedulerTasks(scheduler *yaml.Node) bool {
	tasks, tasksIndex, ok := mappingValue(scheduler, "tasks")
	if !ok || tasks.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	defaults := DefaultConfig().Server.Scheduler.Tasks
	for index := 0; index+1 < len(tasks.Content); {
		name := tasks.Content[index].Value
		defaultTask, isBuiltIn := defaults[name]
		if !isBuiltIn || tasks.Content[index+1].Kind != yaml.MappingNode {
			index += 2
			continue
		}
		configured := defaultTask
		if err := tasks.Content[index+1].Decode(&configured); err != nil {
			index += 2
			continue
		}
		if reflect.DeepEqual(configured, defaultTask) {
			removeMappingEntry(tasks, index)
			changed = true
			continue
		}
		index += 2
	}
	if len(tasks.Content) == 0 {
		removeMappingEntry(scheduler, tasksIndex)
		changed = true
	}
	return changed
}

func emptyYAMLMap() *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
}

func ensureYAMLMap(mapping *yaml.Node, key string) *yaml.Node {
	value, _, ok := mappingValue(mapping, key)
	if ok && value.Kind == yaml.MappingNode {
		return value
	}
	value = emptyYAMLMap()
	setMappingValue(mapping, key, value)
	return value
}

func setMappingValue(mapping *yaml.Node, key string, value *yaml.Node) {
	if _, index, ok := mappingValue(mapping, key); ok {
		mapping.Content[index+1] = value
		return
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func mergeYAMLMaps(base, overlay *yaml.Node) *yaml.Node {
	if base == nil {
		return cloneYAMLNode(overlay)
	}
	if overlay == nil || base.Kind != yaml.MappingNode || overlay.Kind != yaml.MappingNode {
		return cloneYAMLNode(overlay)
	}
	result := cloneYAMLNode(base)
	for index := 0; index+1 < len(overlay.Content); index += 2 {
		key, value := overlay.Content[index], overlay.Content[index+1]
		if old, oldIndex, ok := mappingValue(result, key.Value); ok {
			if old.Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
				result.Content[oldIndex+1] = mergeYAMLMaps(old, value)
			} else {
				result.Content[oldIndex+1] = cloneYAMLNode(value)
			}
		} else {
			result.Content = append(result.Content, cloneYAMLNode(key), cloneYAMLNode(value))
		}
	}
	return result
}

func mappingValue(mapping *yaml.Node, key string) (*yaml.Node, int, bool) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil, -1, false
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1], index, true
		}
	}
	return nil, -1, false
}

func removeMappingEntry(mapping *yaml.Node, keyIndex int) {
	mapping.Content = append(mapping.Content[:keyIndex], mapping.Content[keyIndex+2:]...)
}
