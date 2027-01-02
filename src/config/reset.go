package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// AppReset is the build-time SPEC.md app_reset value.
const AppReset = true

// AppResetCutoff is the latest AI.md reset cutoff embedded in this build.
const AppResetCutoff = "202701020839"

// AppSpecVersion is the AI.md version recorded for a new installation.
const AppSpecVersion = "0.0.202701010244"

// InstallSpecVersion returns the later of the template version and the
// enabled project reset cutoff for persisted installation records.
func InstallSpecVersion() string {
	if !AppReset || len(AppResetCutoff) != 12 {
		return AppSpecVersion
	}
	separator := strings.LastIndexByte(AppSpecVersion, '.')
	if separator < 0 || len(AppSpecVersion)-separator-1 != len(AppResetCutoff) {
		return AppSpecVersion
	}
	if AppResetCutoff <= AppSpecVersion[separator+1:] || AppResetCutoff > time.Now().UTC().Format("200601021504") {
		return AppSpecVersion
	}
	return AppSpecVersion[:separator+1] + AppResetCutoff
}

// WriteResetFiles keeps only current database connections while the reset
// clears other application settings and secrets.
func (c *Config) WriteResetFiles() error {
	if c == nil || c.path == "" {
		return fmt.Errorf("config: reset requires a configuration path")
	}
	c.syncCanonicalFromDatabase()
	db := c.DB
	db.Cluster = append(DBClusterSettings(nil), c.DB.Cluster...)
	for index := range db.Cluster {
		if databaseStringHasCredential(db.Cluster[index].Database.URL) {
			db.Cluster[index].Database.URL = ""
		}
		db.Cluster[index].Database.Password = ""
		db.Cluster[index].Database.Token = ""
	}
	db.Database.Password = ""
	db.Database.Token = ""
	if databaseStringHasCredential(db.Database.URL) {
		db.Database.URL = ""
	}
	db.Cache.Cache.Password = ""
	if urlHasCredential(db.Cache.Cache.URL) {
		db.Cache.Cache.URL = ""
	}
	resetDocument := struct {
		Server struct {
			SpecVersion string `yaml:"spec_version"`
		} `yaml:"server"`
		DB DBSettings `yaml:"db"`
	}{DB: db}
	resetDocument.Server.SpecVersion = "0"
	encoded, err := yaml.Marshal(resetDocument)
	if err != nil {
		return fmt.Errorf("config: encode reset configuration: %w", err)
	}
	var configDocument yaml.Node
	if err := yaml.Unmarshal(encoded, &configDocument); err != nil || len(configDocument.Content) == 0 {
		return fmt.Errorf("config: parse reset configuration")
	}
	if c.readOnlyLoad {
		root := emptyYAMLMap()
		versionDoc := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "0"}
		setYAMLPath(root, []string{"server", "spec_version"}, versionDoc)
		configDocument.Content[0] = root
	}
	for key, source := range c.sources {
		if !strings.HasPrefix(key, "db.") || key == "db.cluster" || source == "" || strings.HasPrefix(source, "environment variable ") || strings.HasPrefix(source, "command-line flag ") || filepath.Clean(source) == filepath.Clean(c.secretsPath) {
			continue
		}
		path := strings.Split(key, ".")
		if resetSecretDatabaseKey(key, c) {
			continue
		}
		if raw := rawYAMLPath(source, path); raw != nil {
			setYAMLPath(configDocument.Content[0], path, raw)
		}
	}
	encoded, err = yaml.Marshal(configDocument.Content[0])
	if err != nil {
		return fmt.Errorf("config: encode reset configuration: %w", err)
	}

	root := emptyYAMLMap()
	for _, secret := range persistableSecretValues(c) {
		key := strings.Join(secret.path, ".")
		if !strings.HasPrefix(key, "db.") {
			continue
		}
		valueNode := (*yaml.Node)(nil)
		if source := c.sources[key]; source != "" && !strings.HasPrefix(source, "environment variable ") && !strings.HasPrefix(source, "command-line flag ") {
			valueNode = rawYAMLPath(source, secret.path)
		}
		if valueNode != nil {
			setYAMLPath(root, secret.path, valueNode)
			continue
		}
		valueYAML, err := yaml.Marshal(secret.value)
		if err != nil {
			return fmt.Errorf("config: encode reset secret %s", key)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(valueYAML, &document); err != nil || len(document.Content) == 0 {
			return fmt.Errorf("config: parse reset secret %s", key)
		}
		setYAMLPath(root, secret.path, cloneYAMLNode(document.Content[0]))
	}
	for _, member := range c.DB.Cluster {
		memberPath := append([]string{"db", "cluster"}, strings.Split(member.Key, ".")...)
		for key, value := range map[string]string{
			"password": member.Database.Password,
			"token":    member.Database.Token,
			"url":      member.Database.URL,
		} {
			if value == "" || key == "url" && !databaseStringHasCredential(value) {
				continue
			}
			secretPath := append(append([]string(nil), memberPath...), key)
			keyPath := strings.Join(secretPath, ".")
			node := rawYAMLPath(c.sources[keyPath], secretPath)
			if node == nil {
				node = rawYAMLPath(c.secretsPath, secretPath)
			}
			if node == nil {
				node = rawYAMLPath(c.sources["db.cluster"], secretPath)
			}
			if node == nil {
				encodedValue, marshalErr := yaml.Marshal(value)
				if marshalErr != nil {
					return fmt.Errorf("config: encode reset secret %s", strings.Join(secretPath, "."))
				}
				var valueDocument yaml.Node
				if err := yaml.Unmarshal(encodedValue, &valueDocument); err != nil || len(valueDocument.Content) == 0 {
					return fmt.Errorf("config: parse reset secret %s", strings.Join(secretPath, "."))
				}
				node = cloneYAMLNode(valueDocument.Content[0])
			}
			setYAMLPath(root, secretPath, node)
		}
	}
	secretYAML, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("config: encode reset secrets: %w", err)
	}
	secretPath := c.secretsPath
	if secretPath == "" {
		secretPath = c.SecretsFile()
	}
	secretPath, err = resetWriteTarget(secretPath)
	if err != nil {
		return err
	}
	configPath, err := resetWriteTarget(c.path)
	if err != nil {
		return err
	}
	if err := writePrivateAtomic(secretPath, secretYAML, ".app-reset-secrets-*"); err != nil {
		return err
	}
	if err := writePrivateAtomic(configPath, encoded, ".app-reset-config-*"); err != nil {
		return err
	}
	return nil
}

func rawYAMLPath(source string, path []string) *yaml.Node {
	data, err := os.ReadFile(source)
	if err != nil {
		return nil
	}
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
		return nil
	}
	current := document.Content[0]
	for _, part := range path {
		if current.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for index := 0; index+1 < len(current.Content); index += 2 {
			if current.Content[index].Value == part {
				next = current.Content[index+1]
				break
			}
		}
		if next == nil {
			return nil
		}
		current = next
	}
	return cloneYAMLNode(current)
}

func resetSecretDatabaseKey(key string, cfg *Config) bool {
	if strings.HasSuffix(key, ".password") || strings.HasSuffix(key, ".token") {
		return true
	}
	if strings.HasSuffix(key, ".url") {
		if strings.HasPrefix(key, "db.cluster.") {
			parts := strings.Split(key, ".")
			memberKey := strings.Join(parts[2:len(parts)-1], ".")
			for _, member := range cfg.DB.Cluster {
				if member.Key == memberKey {
					return databaseStringHasCredential(member.Database.URL)
				}
			}
			return false
		}
		return databaseStringHasCredential(cfg.DB.Database.URL) || urlHasCredential(cfg.DB.Cache.Cache.URL)
	}
	return false
}

// WriteResetSpecVersion replaces the interrupted-wipe marker after all reset
// work has completed.
func (c *Config) WriteResetSpecVersion(version string) error {
	if c == nil || c.path == "" || version == "" {
		return fmt.Errorf("config: reset requires a configuration path and version")
	}
	target, err := resetWriteTarget(c.path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return fmt.Errorf("config: read reset configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
		return fmt.Errorf("config: parse reset configuration")
	}
	setYAMLPath(document.Content[0], []string{"server", "spec_version"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: version})
	encoded, err := yaml.Marshal(document.Content[0])
	if err != nil {
		return fmt.Errorf("config: encode reset configuration: %w", err)
	}
	return writePrivateAtomic(target, encoded, ".app-reset-config-final-*")
}

func resetWriteTarget(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return path, nil
		}
		return "", fmt.Errorf("config: inspect reset file %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("config: resolve reset file %s: %w", path, err)
	}
	return target, nil
}
