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

func yamlPathValue(root *yaml.Node, path []string) (*yaml.Node, bool) {
	current := root
	for _, part := range path {
		if current == nil || current.Kind != yaml.MappingNode {
			return nil, false
		}
		value, _, ok := mappingValue(current, part)
		if !ok {
			return nil, false
		}
		current = value
	}
	return current, true
}

func removeMappingEntry(mapping *yaml.Node, keyIndex int) {
	mapping.Content = append(mapping.Content[:keyIndex], mapping.Content[keyIndex+2:]...)
}
