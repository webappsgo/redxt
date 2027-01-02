package config

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const maskedDisplayValue = "********"

// DisplaySetting is one effective configuration value and its provenance.
// Environment-only deployment values use Group "environment" and Key equal
// to the environment variable name.
type DisplaySetting struct {
	Key    string
	Value  any
	Source string
	Group  string
}

// DisplaySettings returns a side-effect-free snapshot of the effective
// configuration. Secret values are replaced before they leave this package.
func (c *Config) DisplaySettings() []DisplaySetting {
	if c == nil {
		return nil
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return nil
	}
	var values map[string]any
	if yaml.Unmarshal(data, &values) != nil {
		return nil
	}
	var result []DisplaySetting
	flattenDisplay(values, "", "", c, &result)
	configSource := c.Source("config.dir")
	if configSource == "" {
		configSource = "default"
	}
	result = append(result, DisplaySetting{Key: "config.dir", Value: c.ConfigPath.Dir, Source: displaySource(configSource, c), Group: "configuration"})
	appendEnvironmentDisplay(c, &result)
	sort.Slice(result, func(i, j int) bool {
		if result[i].Group != result[j].Group {
			return result[i].Group < result[j].Group
		}
		return result[i].Key < result[j].Key
	})
	return result
}

func flattenDisplay(value any, path, inherited string, cfg *Config, result *[]DisplaySetting) {
	if source := cfg.Source(path); source != "" {
		inherited = displaySource(source, cfg)
	}
	switch item := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(item))
		for key := range item {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			child := key
			if path != "" {
				child = path + "." + key
			}
			flattenDisplay(item[key], child, inherited, cfg, result)
		}
	default:
		if path == "" {
			return
		}
		value = maskDisplayValue(value, path)
		if inherited == "" {
			inherited = "default"
		}
		*result = append(*result, DisplaySetting{Key: path, Value: value, Source: inherited, Group: "configuration"})
	}
}

func isDisplaySecretPath(path string) bool {
	for _, secret := range configuredSecretPaths() {
		base := strings.Join(secret.target, ".")
		if path == base && strings.HasSuffix(base, ".providers") {
			return false
		}
	}
	return isSecretConfigPath(path)
}

func maskDisplayValue(value any, path string) any {
	if isDisplaySecretPath(path) {
		return maskedDisplayValue
	}
	switch item := value.(type) {
	case map[string]any:
		masked := make(map[string]any, len(item))
		for key, child := range item {
			masked[key] = maskDisplayValue(child, path+"."+key)
		}
		return masked
	case []any:
		masked := make([]any, len(item))
		for index, child := range item {
			masked[index] = maskDisplayValue(child, fmt.Sprintf("%s.%d", path, index))
		}
		return masked
	default:
		return value
	}
}

func displaySource(source string, cfg *Config) string {
	if source == "cluster database" || strings.HasPrefix(source, "environment variable ") || strings.HasPrefix(source, "command-line flag ") {
		return source
	}
	if source == cfg.path {
		return "server.yml"
	}
	if source == cfg.secretsPath {
		return "secrets.yml"
	}
	return source
}

var displayEnvironmentKeys = map[string]string{
	"PORT": "server.port", "LISTEN": "server.address", "MODE": "server.mode",
	"REDXT_OUTPUT_COLOR": "terminal.color", "REDXT_OUTPUT_EMOJI": "terminal.emoji",
	"DATA_DIR": "data.dir", "LOG_DIR": "logging.dir", "CACHE_DIR": "cache.dir", "BACKUP_DIR": "backup.dir",
	"CONFIG_DIR": "config.dir",
}

var excludedDisplayEnvironment = map[string]bool{
	"DEBUG": true, "PID_FILE": true, "DISPLAY": true, "WAYLAND_DISPLAY": true,
	"container": true, "KUBERNETES_SERVICE_HOST": true, "INVOCATION_ID": true,
	"RC_SVCNAME": true, "SVDIR": true, "S6_LOGGING": true, "LANG": true, "LC_ALL": true,
}

func appendEnvironmentDisplay(_ *Config, result *[]DisplaySetting) {
	vars := append(append([]string(nil), EveryStartVars...), "HOSTNAME")
	seen := make(map[string]bool, len(vars))
	for _, name := range vars {
		if seen[name] || excludedDisplayEnvironment[name] {
			continue
		}
		seen[name] = true
		value, present := os.LookupEnv(name)
		if !present || value == "" {
			continue
		}
		if _, hasConfigKey := displayEnvironmentKeys[name]; hasConfigKey {
			continue
		}
		*result = append(*result, DisplaySetting{Key: name, Value: value, Source: "environment variable " + name, Group: "environment"})
	}
}

// displayValueAtPath is retained as a small internal helper for tests and
// callers that need to inspect a display snapshot without modifying it.
func displayValueAtPath(settings []DisplaySetting, key string) (DisplaySetting, bool) {
	for _, setting := range settings {
		if setting.Key == key {
			return setting, true
		}
	}
	return DisplaySetting{}, false
}
