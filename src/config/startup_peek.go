package config

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/paths"
	"gopkg.in/yaml.v3"
)

// StartupSettings contains only the values needed before full configuration
// loading to select and bind listeners.
type StartupSettings struct {
	HTTPPort     int
	HTTPSPort    int
	PortOverride bool
	Listen       string
	Daemonize    bool
	PIDFile      bool
	DNS          DNS
}

// PeekStartupSettings reads only the startup and raw-listener keys permitted
// by AI.md PART 8. Malformed YAML files are skipped; full config loading later
// reports their errors.
func PeekStartupSettings(p paths.Paths, cliPorts []int, cliAddress string) StartupSettings {
	defaults := DefaultConfig()
	settings := StartupSettings{
		Listen:  defaults.Server.Listen,
		PIDFile: defaults.Server.PIDFile,
		DNS:     defaults.DNS,
	}
	for _, path := range earlyConfigFiles(p) {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
			continue
		}
		applyStartupPeekNode(document.Content[0], &settings, defaults)
	}
	if value := strings.TrimSpace(os.Getenv("PORT")); value != "" {
		if httpPort, httpsPort, ok := parseStartupPorts(value); ok {
			settings.HTTPPort, settings.HTTPSPort = httpPort, httpsPort
			settings.PortOverride = true
		}
	}
	if value := strings.TrimSpace(os.Getenv("LISTEN")); value != "" {
		settings.Listen = value
	}
	if len(cliPorts) > 0 {
		settings.HTTPPort = cliPorts[0]
		settings.HTTPSPort = 0
		settings.PortOverride = true
		if len(cliPorts) > 1 {
			settings.HTTPSPort = cliPorts[1]
		}
	}
	if strings.TrimSpace(cliAddress) != "" {
		settings.Listen = strings.TrimSpace(cliAddress)
	}
	settings.Listen = normalizeStartupAddress(settings.Listen, "::")
	if settings.HTTPPort < 1 || settings.HTTPPort > 65535 {
		if paths.IsApplicationContainer() {
			settings.HTTPPort = 80
		} else {
			settings.HTTPPort = RandomUnusedPort()
		}
	}
	return settings
}

// Apply updates only the values read by the early peek after full config
// loading has validated and warned about the rest of the document.
func (s StartupSettings) Apply(cfg *Config) {
	cfg.Server.Listen = s.Listen
	cfg.Server.Port = s.HTTPPort
	cfg.Server.Daemonize = s.Daemonize
	cfg.Server.PIDFile = s.PIDFile
	if s.PortOverride || s.HTTPSPort > 0 {
		cfg.Server.SSL.Port = s.HTTPSPort
	}
	cfg.DNS = s.DNS
}

// ListenerConfig builds the minimal config view used to bind sockets before
// the full configuration is loaded.
func (s StartupSettings) ListenerConfig() *Config {
	cfg := DefaultConfig()
	s.Apply(cfg)
	return cfg
}

func applyStartupPeekNode(root *yaml.Node, settings *StartupSettings, defaults *Config) {
	server, _, hasServer := mappingValue(root, "server")
	if hasServer {
		if server.Kind != yaml.MappingNode {
			settings.Listen = defaults.Server.Listen
			settings.HTTPPort = 0
			settings.HTTPSPort = 0
			settings.Daemonize = false
			settings.PIDFile = defaults.Server.PIDFile
		} else {
			applyPeekString(server, "address", &settings.Listen, defaults.Server.Listen)
			applyPeekString(server, "listen", &settings.Listen, defaults.Server.Listen)
			applyPeekBool(server, "daemonize", &settings.Daemonize, false)
			applyPeekBool(server, "pidfile", &settings.PIDFile, defaults.Server.PIDFile)
			if port, _, ok := mappingValue(server, "port"); ok {
				httpPort, httpsPort, valid := startupPortsFromNode(port)
				if valid {
					settings.HTTPPort, settings.HTTPSPort = httpPort, httpsPort
				} else {
					settings.HTTPPort, settings.HTTPSPort = 0, 0
				}
			}
		}
	}

	dnsNode, _, hasDNS := mappingValue(root, "dns")
	if !hasDNS {
		return
	}
	if dnsNode.Kind != yaml.MappingNode {
		settings.DNS = defaults.DNS
		return
	}
	applyPeekBool(dnsNode, "enabled", &settings.DNS.Enabled, defaults.DNS.Enabled)
	applyPeekString(dnsNode, "address", &settings.DNS.Address, defaults.DNS.Address)
	applyPeekInt(dnsNode, "port", &settings.DNS.Port, defaults.DNS.Port)
	if dot, _, ok := mappingValue(dnsNode, "dot"); ok {
		if dot.Kind != yaml.MappingNode {
			settings.DNS.DoT = defaults.DNS.DoT
		} else {
			applyPeekBool(dot, "enabled", &settings.DNS.DoT.Enabled, defaults.DNS.DoT.Enabled)
			applyPeekString(dot, "address", &settings.DNS.DoT.Address, defaults.DNS.DoT.Address)
			applyPeekInt(dot, "port", &settings.DNS.DoT.Port, defaults.DNS.DoT.Port)
		}
	}
	if doq, _, ok := mappingValue(dnsNode, "doq"); ok {
		if doq.Kind != yaml.MappingNode {
			settings.DNS.DoQ = defaults.DNS.DoQ
		} else {
			applyPeekBool(doq, "enabled", &settings.DNS.DoQ.Enabled, defaults.DNS.DoQ.Enabled)
			applyPeekString(doq, "address", &settings.DNS.DoQ.Address, defaults.DNS.DoQ.Address)
			applyPeekInt(doq, "port", &settings.DNS.DoQ.Port, defaults.DNS.DoQ.Port)
		}
	}
}

func applyPeekString(mapping *yaml.Node, key string, target *string, fallback string) {
	node, _, ok := mappingValue(mapping, key)
	if !ok {
		return
	}
	var value string
	if node.Decode(&value) != nil {
		*target = fallback
		return
	}
	*target = value
}

func applyPeekBool(mapping *yaml.Node, key string, target *bool, fallback bool) {
	node, _, ok := mappingValue(mapping, key)
	if !ok {
		return
	}
	var value bool
	if node.Decode(&value) != nil {
		*target = fallback
		return
	}
	*target = value
}

func applyPeekInt(mapping *yaml.Node, key string, target *int, fallback int) {
	node, _, ok := mappingValue(mapping, key)
	if !ok {
		return
	}
	var value int
	if node.Decode(&value) != nil || value < 1 || value > 65535 {
		*target = fallback
		return
	}
	*target = value
}

func startupPortsFromNode(node *yaml.Node) (int, int, bool) {
	if node.Kind != yaml.ScalarNode {
		return 0, 0, false
	}
	return parseStartupPorts(node.Value)
}

func parseStartupPorts(value string) (int, int, bool) {
	parts := strings.Split(strings.TrimSpace(value), ",")
	if len(parts) < 1 || len(parts) > 2 {
		return 0, 0, false
	}
	httpPort, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || httpPort < 1 || httpPort > 65535 {
		return 0, 0, false
	}
	if len(parts) == 1 {
		return httpPort, 0, true
	}
	httpsPort, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || httpsPort < 1 || httpsPort > 65535 {
		return 0, 0, false
	}
	return httpPort, httpsPort, true
}

func normalizeStartupAddress(value, fallback string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = value[1 : len(value)-1]
	}
	if value == "localhost" || net.ParseIP(value) != nil {
		return value
	}
	return fallback
}

func earlyConfigFiles(p paths.Paths) []string {
	files := []string{p.ConfigFile}
	if p.ConfigFile != "" {
		if info, err := os.Lstat(p.ConfigFile); err == nil && info.Mode().IsRegular() && info.Mode().Perm() != 0o600 {
			if os.Chmod(p.ConfigFile, 0o600) != nil {
				files = nil
			}
		} else if err == nil && !info.Mode().IsRegular() {
			files = nil
		}
	}
	dir, _ := resolveDropInDirectory(DefaultConfig(), filepath.Dir(p.ConfigFile))
	if dir == "" {
		return files
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return files
	}
	if info.Mode().Perm() != 0o700 && os.Chmod(dir, 0o700) != nil {
		return files
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return files
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dir, name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(dir, resolved)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		fileInfo, err := os.Stat(resolved)
		if err != nil || !fileInfo.Mode().IsRegular() {
			continue
		}
		if fileInfo.Mode().Perm() != 0o600 && os.Chmod(resolved, 0o600) != nil {
			continue
		}
		files = append(files, resolved)
	}
	return files
}
