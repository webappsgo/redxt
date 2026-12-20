package paths

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

type directorySettings struct {
	data   string
	cache  string
	log    string
	backup string
}

// SafeDirPath validates a configured filesystem directory and returns its
// cleaned form. Relative paths are resolved by ResolveWith against the process
// working directory.
func SafeDirPath(input string) (string, error) {
	if input == "" {
		return "", errors.New("empty path")
	}
	for _, r := range input {
		if unicode.IsControl(r) {
			return "", errors.New("invalid characters")
		}
	}
	for _, segment := range strings.Split(filepath.ToSlash(input), "/") {
		if segment == ".." {
			return "", errors.New("path traversal")
		}
	}
	return filepath.Clean(input), nil
}

func resolvedDirectory(input string) (string, bool) {
	clean, err := SafeDirPath(input)
	if err != nil {
		return "", false
	}
	resolved, err := filepath.Abs(clean)
	if err != nil {
		return "", false
	}
	return resolved, true
}

func readDirectorySettings(configDir string) directorySettings {
	settings := directorySettings{}
	files := []string{filepath.Join(configDir, "server.yml")}
	dropInDir := filepath.Join(configDir, "server.d")
	if _, err := os.Lstat(dropInDir); os.IsNotExist(err) {
		legacyDir := filepath.Join(configDir, "yaml.d")
		if info, legacyErr := os.Lstat(legacyDir); legacyErr == nil && info.IsDir() {
			dropInDir = legacyDir
		}
	}
	if info, err := os.Lstat(dropInDir); err == nil && info.IsDir() {
		if entries, readErr := os.ReadDir(dropInDir); readErr == nil {
			for _, entry := range entries {
				name := entry.Name()
				if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
					continue
				}
				path := filepath.Join(dropInDir, name)
				resolved, resolveErr := filepath.EvalSymlinks(path)
				if resolveErr != nil {
					continue
				}
				relative, relErr := filepath.Rel(dropInDir, resolved)
				if relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
					continue
				}
				fileInfo, statErr := os.Stat(resolved)
				if statErr != nil || !fileInfo.Mode().IsRegular() {
					continue
				}
				files = append(files, resolved)
			}
		}
	}
	for _, path := range files {
		data, err := readRegularConfigFile(path)
		if err != nil {
			continue
		}
		applyDirectorySettings(data, &settings)
	}
	return settings
}

func readRegularConfigFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("configuration file is not regular")
	}
	return os.ReadFile(path)
}

func applyDirectorySettings(data []byte, settings *directorySettings) {
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return
	}
	root := document.Content[0]
	for _, section := range []struct {
		name string
		dest *string
	}{
		{name: "data", dest: &settings.data},
		{name: "cache", dest: &settings.cache},
		{name: "log", dest: &settings.log},
		{name: "backup", dest: &settings.backup},
	} {
		sectionNode, ok := directoryMappingValue(root, section.name)
		if !ok || sectionNode.Kind != yaml.MappingNode {
			continue
		}
		dirNode, ok := directoryMappingValue(sectionNode, "dir")
		if !ok {
			continue
		}
		if dirNode.Tag == "!!null" {
			*section.dest = ""
			continue
		}
		if dirNode.Kind != yaml.ScalarNode || dirNode.Tag != "!!str" {
			*section.dest = ""
			continue
		}
		if clean, ok := resolvedDirectory(dirNode.Value); ok {
			*section.dest = clean
		} else {
			*section.dest = ""
		}
	}
}

func directoryMappingValue(mapping *yaml.Node, key string) (*yaml.Node, bool) {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1], true
		}
	}
	return nil, false
}
