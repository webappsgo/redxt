package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/redxt/src/common/credfile"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/retry"
	"gopkg.in/yaml.v3"
)

// Config is the on-disk shape of cli.yml, AI.md PART 33 "cli.yml
// Configuration". Only the fields this pass implements are modeled;
// unimplemented sections (per-command defaults beyond color/lang) are
// intentionally absent rather than stubbed, per TODO.AI.md.
type Config struct {
	// Lang is the default --lang value: "auto" or a language code.
	Lang string `yaml:"lang"`

	Server ServerConfig `yaml:"server"`
	Auth   AuthConfig   `yaml:"auth"`
	Update UpdateConfig `yaml:"update"`
	Output OutputConfig `yaml:"output"`
	TUI    TUIConfig    `yaml:"tui"`
	Debug  bool         `yaml:"debug"`

	Defaults DefaultsConfig `yaml:"defaults"`
}

// UpdateConfig holds client-side update consent and check behavior.
type UpdateConfig struct {
	Auto bool `yaml:"auto"`
}

// ServerConfig holds the redxt-cli server connection settings.
type ServerConfig struct {
	// URL is the server this CLI talks to.
	URL string `yaml:"primary"`
	// Cluster contains failover nodes learned from the server health API.
	Cluster    []string `yaml:"cluster,omitempty"`
	Timeout    string   `yaml:"timeout"`
	Retry      int      `yaml:"retry"`
	RetryDelay string   `yaml:"retry_delay"`
}

func (server ServerConfig) retryPolicy() retry.Policy {
	policy := retry.DefaultPolicy()
	if server.Retry >= 0 {
		policy.Retries = server.Retry
	}
	if delay, err := time.ParseDuration(server.RetryDelay); err == nil && delay > 0 {
		policy.Delay = delay
	}
	return policy
}

// OutputConfig contains the client's terminal output preferences.
type OutputConfig struct {
	Format string `yaml:"format"`
	Color  string `yaml:"color"`
	Emoji  *bool  `yaml:"emoji,omitempty"`
}

// TUIConfig holds the interactive terminal preferences from PART 33.
type TUIConfig struct {
	Enabled bool   `yaml:"enabled"`
	Theme   string `yaml:"theme"`
	Mouse   bool   `yaml:"mouse"`
	Unicode bool   `yaml:"unicode"`
}

// AuthConfig holds the redxt-cli authentication settings.
type AuthConfig struct {
	// Token is the API token, stored only when the user did not
	// already provide one via --token or the environment.
	Token string `yaml:"token"`
}

// DefaultsConfig holds default flag values sourced from the config
// file, per AI.md PART 33 "Flag Defaults from Config".
type DefaultsConfig struct {
	// Color is the default --color value.
	Color string `yaml:"color"`
}

// DefaultConfig returns the sane, zero-config defaults cli.yml is
// created with on first run.
func DefaultConfig() *Config {
	return &Config{
		Lang:     "auto",
		Server:   ServerConfig{Retry: 3, RetryDelay: "1s"},
		Defaults: DefaultsConfig{Color: "auto"},
		Output:   OutputConfig{Format: "table", Color: "auto"},
		TUI:      TUIConfig{Enabled: true, Theme: "dark", Mouse: true, Unicode: true},
	}
}

// ConfigPath returns the path to cli.yml, honoring the --config
// profile-name flag when set.
func ConfigPath(profile string) string {
	name := "cli.yml"
	if profile != "" {
		name = profile
	}
	return filepath.Join(paths.Resolve().Config, name)
}

// LoadConfig reads cli.yml from path, returning DefaultConfig() when the
// file does not exist yet.
func LoadConfig(path string) (*Config, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		cfg := DefaultConfig()
		applyClientEnvironment(cfg)
		return cfg, nil
	}
	if err := credfile.CheckPerms(path); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if err := validateClientConfig(cfg); err != nil {
		return nil, err
	}
	applyClientEnvironment(cfg)
	return cfg, nil
}

func validateClientConfig(cfg *Config) error {
	switch cfg.TUI.Theme {
	case "dark", "light", "system":
		return nil
	default:
		return fmt.Errorf("invalid cli.yml tui.theme %q (want dark, light, or system)", cfg.TUI.Theme)
	}
}

func applyClientEnvironment(cfg *Config) {
	if value := os.Getenv("REDXT_SERVER_PRIMARY"); value != "" {
		cfg.Server.URL = value
	}
	if value := os.Getenv("REDXT_SERVER_TIMEOUT"); value != "" {
		cfg.Server.Timeout = value
	}
	if value := os.Getenv("REDXT_OUTPUT_FORMAT"); value != "" {
		cfg.Output.Format = value
	}
	if value := os.Getenv("REDXT_OUTPUT_COLOR"); value != "" {
		cfg.Output.Color = value
	}
	if value, ok := os.LookupEnv("REDXT_OUTPUT_EMOJI"); ok {
		fallback := cfg.Output.Emoji != nil && *cfg.Output.Emoji
		if _, err := config.ParseBool(value, fallback); err != nil {
			config.ParseBoolOrDefault("REDXT_OUTPUT_EMOJI", value, fallback)
		} else {
			parsed := config.ParseBoolOrDefault("REDXT_OUTPUT_EMOJI", value, fallback)
			cfg.Output.Emoji = &parsed
		}
	}
	if value, ok := os.LookupEnv("REDXT_DEBUG"); ok {
		cfg.Debug = config.ParseBoolOrDefault("REDXT_DEBUG", value, cfg.Debug)
	}
}

// SaveConfig writes cfg to path as YAML, creating parent directories as
// needed.
func SaveConfig(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// ResolveToken applies the AI.md PART 33 "Authentication" priority:
// --token flag, then {PROJECT_NAME}_TOKEN environment variable, then
// auth.token in cli.yml.
func ResolveToken(flagToken, envToken string, cfg *Config) string {
	if flagToken != "" {
		return flagToken
	}
	if envToken != "" {
		return envToken
	}
	return cfg.Auth.Token
}

// ResolveTokenFile reads a token from a file when tokenFile is set,
// trimming trailing whitespace/newlines.
func ResolveTokenFile(tokenFile string) (string, error) {
	if tokenFile == "" {
		return "", nil
	}
	if err := credfile.CheckPerms(tokenFile); err != nil {
		return "", err
	}
	data, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", err
	}
	return trimNewline(string(data)), nil
}

// trimNewline strips a single trailing newline sequence, the common
// shape of a token written by "echo TOKEN > file".
func trimNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

// DeleteCachedToken clears auth.token in cli.yml at path, per AI.md PART 33
// "CLI Token Revocation Handling": on 401 TOKEN_REVOKED the cached token
// MUST be dropped so the next invocation prompts for fresh credentials
// instead of replaying the dead token. It is a no-op if the file does not
// exist or already carries no token.
func DeleteCachedToken(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return err
	}
	if cfg.Auth.Token == "" {
		return nil
	}
	cfg.Auth.Token = ""
	return SaveConfig(path, cfg)
}
