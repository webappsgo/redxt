package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/common/credfile"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
	"gopkg.in/yaml.v3"
)

// Config is the on-disk shape of agent.yml, AI.md PART 33 "agent.yml
// Configuration". The full documented schema is modeled here (it is a
// pure data contract with sane defaults, consumed by the foreground
// runtime in runtime.go).
type Config struct {
	// Lang is the default --lang value: "auto" or a language code.
	Lang string `yaml:"lang"`

	Server             ServerConfig             `yaml:"server"`
	Auth               AuthConfig               `yaml:"auth"`
	Identity           IdentityConfig           `yaml:"identity"`
	Collection         CollectionConfig         `yaml:"collection"`
	Logging            LoggingConfig            `yaml:"logging"`
	Health             HealthConfig             `yaml:"health"`
	DNS                DNSListenerConfig        `yaml:"dns"`
	HTTP               HTTPListenerConfig       `yaml:"http"`
	Update             UpdateConfig             `yaml:"update"`
	DHCPRelay          []DHCPRelayAssignment    `yaml:"dhcp_relay,omitempty"`
	DNSZones           []AgentDNSZoneAssignment `yaml:"dns_zones,omitempty"`
	Output             OutputConfig             `yaml:"output"`
	LastPolicySequence uint64                   `yaml:"last_policy_sequence,omitempty"`

	// Debug enables debug mode, same as --debug.
	Debug bool `yaml:"debug"`
	// Mode overrides auto-detection: production, development, debug.
	// Empty means auto-detect.
	Mode string `yaml:"mode"`
}

// DHCPRelayAssignment is one server-authorized relay binding for this agent.
type DHCPRelayAssignment struct {
	ScopeID       int64  `yaml:"scope_id" json:"scope_id"`
	Family        string `yaml:"family" json:"family"`
	Subnet        string `yaml:"subnet" json:"subnet"`
	SiteID        string `yaml:"site_id" json:"site_id"`
	InterfaceName string `yaml:"interface_name" json:"interface_name"`
}

// AgentDNSZoneAssignment is a signed secondary-zone assignment. The transfer
// secret remains recipient-encrypted in agent.yml and is opened only in memory.
type AgentDNSZoneAssignment struct {
	ZoneID        int64                   `yaml:"zone_id" json:"zone_id"`
	ZoneName      string                  `yaml:"zone_name" json:"zone_name"`
	Primaries     []string                `yaml:"primaries" json:"primaries"`
	RefreshSecond uint32                  `yaml:"refresh_seconds" json:"refresh_seconds"`
	RetrySecond   uint32                  `yaml:"retry_seconds" json:"retry_seconds"`
	ExpireSecond  uint32                  `yaml:"expire_seconds" json:"expire_seconds"`
	TransferKey   AgentDNSZoneTransferKey `yaml:"transfer_key" json:"transfer_key"`
}

// AgentDNSZoneTransferKey carries TSIG metadata and its encrypted secret.
type AgentDNSZoneTransferKey struct {
	Name      string                       `yaml:"name" json:"name"`
	Algorithm string                       `yaml:"algorithm" json:"algorithm"`
	Secret    security.AgentSecretEnvelope `yaml:"secret" json:"secret"`
}

// OutputConfig controls foreground terminal color and emoji output.
type OutputConfig struct {
	Color string `yaml:"color,omitempty"`
	Emoji *bool  `yaml:"emoji,omitempty"`
}

// ServerConfig holds the redxt-agent server connection settings.
type ServerConfig struct {
	// Primary is the server URL, set during registration.
	Primary string `yaml:"primary"`
	// Cluster is the auto-discovered cluster node list.
	Cluster []string `yaml:"cluster"`
	// APIVersion is the API version prefix; must match the server.
	APIVersion string `yaml:"api_version"`
	// AdminPath must match the server's configured admin path.
	AdminPath string `yaml:"admin_path"`
	// Timeout is the per-request timeout, e.g. "30s".
	Timeout string `yaml:"timeout"`
	// Retry is the number of retry attempts on failure.
	Retry int `yaml:"retry"`
	// RetryDelay is the delay between retries, e.g. "5s".
	RetryDelay string `yaml:"retry_delay"`
	// ReconnectDelay is the delay before a reconnect attempt, e.g. "10s".
	ReconnectDelay string `yaml:"reconnect_delay"`
}

// AuthConfig holds the redxt-agent authentication settings.
type AuthConfig struct {
	// Token is an owner-prefixed API token whose database scope is agent.
	Token string `yaml:"token"`
	// TokenFile reads the token from a file instead.
	TokenFile string `yaml:"token_file"`
	// Org identifies the organization for org-scoped agent tokens.
	Org                   string            `yaml:"org"`
	TrustedSigningKeys    map[string]string `yaml:"trusted_signing_keys,omitempty"`
	InstructionPrivateKey string            `yaml:"instruction_private_key,omitempty"`
}

// IdentityConfig holds how this agent identifies itself to the server.
type IdentityConfig struct {
	AgentID string `yaml:"agent_id,omitempty"`
	// Hostname is auto-detected when empty.
	Hostname string `yaml:"hostname"`
	// DisplayName defaults to Hostname when empty.
	DisplayName string `yaml:"display_name"`
	// Tags groups agents, e.g. ["production", "web-tier"].
	Tags []string `yaml:"tags"`
	// Labels are free-form key-value metadata.
	Labels map[string]string `yaml:"labels"`
}

// CollectionConfig controls the data collection loop's parameters.
type CollectionConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Interval   string `yaml:"interval"`
	BatchSize  int    `yaml:"batch_size"`
	BufferSize int    `yaml:"buffer_size"`
}

// LoggingConfig controls agent log output.
type LoggingConfig struct {
	Level    string `yaml:"level"`
	File     string `yaml:"file"`
	MaxSize  string `yaml:"max_size"`
	MaxFiles int    `yaml:"max_files"`
}

// HealthConfig controls periodic health reports to the server.
type HealthConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Interval string `yaml:"interval"`
}

// DNSListenerConfig controls the agent's authoritative DNS transports.
type DNSListenerConfig struct {
	Enabled bool                      `yaml:"enabled"`
	Address string                    `yaml:"address"`
	Port    int                       `yaml:"port"`
	DoT     DNSProtocolListenerConfig `yaml:"dot"`
	DoQ     DNSProtocolListenerConfig `yaml:"doq"`
	TLS     DNSTLSConfig              `yaml:"tls"`
}

// DNSProtocolListenerConfig controls an optional encrypted DNS transport.
type DNSProtocolListenerConfig struct {
	Enabled bool   `yaml:"enabled"`
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

// DNSTLSConfig identifies the local certificate pair used by DoT and DoQ.
type DNSTLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type agentConfigDiagnostic struct {
	key     string
	message string
	values  map[string]string
}

func (diagnostic *agentConfigDiagnostic) Error() string {
	return diagnostic.message
}

// HTTPListenerConfig controls the agent's public-safe health endpoints.
type HTTPListenerConfig struct {
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

// UpdateConfig controls agent self-update checks and automatic installation.
type UpdateConfig struct {
	Auto          bool   `yaml:"auto"`
	CheckInterval string `yaml:"check_interval"`
}

// DefaultConfig returns the sane, zero-config defaults agent.yml is
// created with on first run, matching AI.md PART 33's documented
// defaults exactly.
func DefaultConfig() *Config {
	return &Config{
		Lang: "auto",
		Server: ServerConfig{
			APIVersion:     "v1",
			AdminPath:      "administration",
			Timeout:        "30s",
			Retry:          3,
			RetryDelay:     "5s",
			ReconnectDelay: "10s",
		},
		Collection: CollectionConfig{
			Enabled:    true,
			Interval:   "60s",
			BatchSize:  100,
			BufferSize: 1000,
		},
		Logging: LoggingConfig{
			Level:    "info",
			MaxSize:  "10MB",
			MaxFiles: 5,
		},
		Health: HealthConfig{
			Enabled:  true,
			Interval: "30s",
		},
		DNS: DNSListenerConfig{
			Enabled: true, Address: "[::]", Port: 53,
			DoT: DNSProtocolListenerConfig{Address: "[::]", Port: 853},
			DoQ: DNSProtocolListenerConfig{Address: "[::]", Port: 853},
		},
		HTTP:   HTTPListenerConfig{Address: "[::]", Port: 80},
		Update: UpdateConfig{CheckInterval: "6h"},
	}
}

// ConfigPath returns the path to agent.yml, honoring the --config
// directory override when set (unlike redxt-cli's --config, this
// names a directory, not a profile file).
func ConfigPath(configDir string) string {
	dir := configDir
	if dir == "" {
		dir = paths.Resolve().Config
	}
	return filepath.Join(dir, "agent.yml")
}

func peekAgentDNSListenerConfig(path string) (DNSListenerConfig, error) {
	listener := DefaultConfig().DNS
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if value := os.Getenv("DNS_PORT"); value != "" {
			port, parseErr := strconv.Atoi(value)
			if parseErr != nil || port < 1 || port > 65535 {
				return DNSListenerConfig{}, &agentConfigDiagnostic{
					key: "agent_status.config_dns_port_env_invalid", message: "invalid DNS_PORT",
				}
			}
			listener.Port = port
		}
		return listener, nil
	} else if err != nil {
		return DNSListenerConfig{}, err
	}
	if err := credfile.CheckPerms(path); err != nil {
		return DNSListenerConfig{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return DNSListenerConfig{}, err
	}
	var early struct {
		DNS DNSListenerConfig `yaml:"dns"`
	}
	early.DNS = listener
	if err := yaml.Unmarshal(data, &early); err != nil {
		return DNSListenerConfig{}, err
	}
	listener = early.DNS
	if value := os.Getenv("DNS_PORT"); value != "" {
		port, parseErr := strconv.Atoi(value)
		if parseErr != nil || port < 1 || port > 65535 {
			return DNSListenerConfig{}, &agentConfigDiagnostic{
				key: "agent_status.config_dns_port_env_invalid", message: "invalid DNS_PORT",
			}
		}
		listener.Port = port
	}
	if err := validateAgentDNSProtocolListener(listener.Address, listener.Port, "DNS"); err != nil {
		return DNSListenerConfig{}, err
	}
	if err := validateAgentDNSProtocolListener(listener.DoT.Address, listener.DoT.Port, "DoT"); err != nil {
		return DNSListenerConfig{}, err
	}
	if err := validateAgentDNSProtocolListener(listener.DoQ.Address, listener.DoQ.Port, "DoQ"); err != nil {
		return DNSListenerConfig{}, err
	}
	return listener, nil
}

func validateAgentDNSProtocolListener(address string, port int, protocol string) error {
	if port < 1 || port > 65535 {
		return &agentConfigDiagnostic{
			key:     "agent_status.config_dns_listener_port_invalid",
			message: fmt.Sprintf("agent %s port must be between 1 and 65535", protocol),
			values:  map[string]string{"protocol": protocol},
		}
	}
	address = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(address), "]"), "[")
	if net.ParseIP(address) == nil {
		return &agentConfigDiagnostic{
			key:     "agent_status.config_dns_listener_address_invalid",
			message: fmt.Sprintf("agent %s address must be an IP address", protocol),
			values:  map[string]string{"protocol": protocol},
		}
	}
	return nil
}

func peekAgentHTTPListenerConfig(path string) (HTTPListenerConfig, error) {
	listener := HTTPListenerConfig{Address: "[::]", Port: 80}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return listener, nil
	} else if err != nil {
		return HTTPListenerConfig{}, err
	}
	if err := credfile.CheckPerms(path); err != nil {
		return HTTPListenerConfig{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return HTTPListenerConfig{}, err
	}
	var early struct {
		HTTP *struct {
			Address *string `yaml:"address"`
			Port    *int    `yaml:"port"`
		} `yaml:"http"`
	}
	if err := yaml.Unmarshal(data, &early); err != nil {
		return HTTPListenerConfig{}, err
	}
	if early.HTTP != nil {
		if early.HTTP.Address != nil {
			listener.Address = strings.TrimSpace(*early.HTTP.Address)
			if listener.Address == "" {
				listener.Address = "[::]"
			}
		}
		if early.HTTP.Port != nil {
			listener.Port = *early.HTTP.Port
		}
	}
	if listener.Port < 1 || listener.Port > 65535 {
		return HTTPListenerConfig{}, errors.New("agent HTTP port must be between 1 and 65535")
	}
	address := strings.TrimPrefix(strings.TrimSuffix(listener.Address, "]"), "[")
	if net.ParseIP(address) == nil {
		return HTTPListenerConfig{}, errors.New("agent HTTP address must be an IP address")
	}
	return listener, nil
}

// LoadConfig reads agent.yml from path, returning DefaultConfig() when
// the file does not exist yet.
func LoadConfig(path string) (*Config, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		cfg := DefaultConfig()
		applyAgentEnvironment(cfg)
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
	applyAgentEnvironment(cfg)
	return cfg, nil
}

func applyAgentEnvironment(cfg *Config) {
	if value, ok := os.LookupEnv("REDXT_AGENT_ORG"); ok && value != "" {
		cfg.Auth.Org = value
	}
	if value, ok := os.LookupEnv("REDXT_AGENT_SERVER_PRIMARY"); ok && value != "" {
		cfg.Server.Primary = value
	}
	if value, ok := os.LookupEnv("REDXT_AGENT_HOSTNAME"); ok && value != "" {
		cfg.Identity.Hostname = value
	}
	if value, ok := os.LookupEnv("REDXT_AGENT_COLLECTION_INTERVAL"); ok && value != "" {
		cfg.Collection.Interval = value
	}
	if value, ok := os.LookupEnv("DNS_PORT"); ok && value != "" {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			cfg.DNS.Port = port
		}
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

// ResolveToken applies the agent token precedence without accepting a
// credential as a process argument: token-file flag, environment, saved
// config token, then configured token file.
func ResolveToken(tokenFile, envToken string, stdin io.Reader, cfg *Config) (string, error) {
	if tokenFile != "" {
		if tokenFile == "-" {
			return readAgentTokenLine(stdin)
		}
		return readAgentTokenFile(tokenFile)
	}
	if envToken != "" {
		return envToken, nil
	}
	if cfg.Auth.Token != "" {
		return cfg.Auth.Token, nil
	}
	if cfg.Auth.TokenFile != "" {
		if cfg.Auth.TokenFile == "-" {
			return readAgentTokenLine(stdin)
		}
		return readAgentTokenFile(cfg.Auth.TokenFile)
	}
	return "", nil
}

func readAgentTokenFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	if err := credfile.CheckFile(path, file); err != nil {
		return "", err
	}
	return readAgentTokenLine(file)
}

func readAgentTokenLine(input io.Reader) (string, error) {
	if input == nil {
		return "", errors.New("token input is unavailable")
	}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 256), 4096)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", errors.New("read token input: line exceeds 4096 bytes or could not be read")
		}
		return "", errors.New("token input is empty")
	}
	token := scanner.Text()
	if token == "" || strings.TrimSpace(token) != token {
		return "", errors.New("token input must contain one non-empty token line")
	}
	return token, nil
}
