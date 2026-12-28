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

// AuditPermissions contains the only logging values permitted in the
// system-mode pre-drop configuration read.
type AuditPermissions struct {
	Group    string
	Filename string
}

// PeekAuditPermissions reads only log.audit.group and filename.
// Later files in the normal ordered config view override earlier files.
func PeekAuditPermissions(p paths.Paths) AuditPermissions {
	permissions := AuditPermissions{Filename: DefaultConfig().Logs.Audit.Filename}
	for _, path := range earlyConfigFiles(p) {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
			continue
		}
		server, _, ok := mappingValue(document.Content[0], "server")
		if !ok || server.Kind != yaml.MappingNode {
			continue
		}
		logs, _, ok := mappingValue(server, "logs")
		if !ok || logs.Kind != yaml.MappingNode {
			continue
		}
		audit, _, ok := mappingValue(logs, "audit")
		if !ok || audit.Kind != yaml.MappingNode {
			continue
		}
		if node, _, ok := mappingValue(audit, "group"); ok && node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
			value := strings.TrimSpace(node.Value)
			permissions.Group = value
		}
		if node, _, ok := mappingValue(audit, "filename"); ok && node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
			if validAuditFilename(node.Value) {
				permissions.Filename = node.Value
			}
		}
	}
	return permissions
}

func validAuditFilename(name string) bool {
	if len(name) < 1 || len(name) > 64 || !asciiAlphaNumeric(name[0]) {
		return false
	}
	for _, char := range name {
		if char > 0x7f || (!asciiAlphaNumeric(byte(char)) && !strings.ContainsRune("._-", char)) {
			return false
		}
	}
	return true
}

func asciiAlphaNumeric(char byte) bool {
	return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9')
}

// StartupSettings contains only the values needed before full configuration
// loading to select and bind listeners.
type StartupSettings struct {
	UpdateBranch      string
	HTTPPort          int
	HTTPSPort         int
	PortOverride      bool
	PortSource        string
	SSLPortSource     string
	Listen            string
	ListenSource      string
	Mode              string
	ModeSource        string
	Daemonize         bool
	PIDFile           bool
	DNS               DNS
	DHCPv4            DHCP
	DHCPv6            DHCP
	TFTP              TFTP
	DNSUpdateTSIGFile string
	DNSPortSource     string
	DOTPortSource     string
	DOQPortSource     string
	TFTPPortSource    string
	DHCPv4PortSource  string
	DHCPv6PortSource  string
}

// PeekStartupSettings reads only the startup and raw-listener keys permitted
// by AI.md PART 8. Malformed YAML files are skipped; full config loading later
// reports their errors.
func PeekStartupSettings(p paths.Paths, cliPorts []int, cliAddress string) StartupSettings {
	defaults := DefaultConfig()
	settings := StartupSettings{
		UpdateBranch: defaults.Server.Update.Branch,
		Listen:       defaults.Server.Listen,
		PIDFile:      defaults.Server.PIDFile,
		DNS:          defaults.DNS,
		DHCPv4:       defaults.DHCPv4,
		DHCPv6:       defaults.DHCPv6,
		TFTP:         defaults.TFTP,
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
	settings.DNSPortSource = applyRawPortEnvironment("DNS_PORT", &settings.DNS.Port)
	settings.DOTPortSource = applyRawPortEnvironment("DOT_PORT", &settings.DNS.DoT.Port)
	settings.DOQPortSource = applyRawPortEnvironment("DOQ_PORT", &settings.DNS.DoQ.Port)
	settings.TFTPPortSource = applyRawPortEnvironment("TFTP_PORT", &settings.TFTP.Port)
	settings.DHCPv4PortSource = applyRawPortEnvironment("DHCPV4_PORT", &settings.DHCPv4.Port)
	settings.DHCPv6PortSource = applyRawPortEnvironment("DHCPV6_PORT", &settings.DHCPv6.Port)
	if value := strings.TrimSpace(os.Getenv("PORT")); value != "" {
		if httpPort, httpsPort, ok := parseStartupPorts(value); ok {
			settings.HTTPPort, settings.HTTPSPort = httpPort, httpsPort
			settings.PortOverride = true
			settings.PortSource = "environment variable PORT"
			if httpsPort > 0 {
				settings.SSLPortSource = settings.PortSource
			}
		}
	}
	if value := strings.TrimSpace(os.Getenv("LISTEN")); value != "" {
		settings.Listen = value
		settings.ListenSource = "environment variable LISTEN"
	}
	if len(cliPorts) > 0 {
		settings.HTTPPort = cliPorts[0]
		settings.HTTPSPort = 0
		settings.PortOverride = true
		settings.PortSource = "command-line flag --port"
		settings.SSLPortSource = ""
		if len(cliPorts) > 1 {
			settings.HTTPSPort = cliPorts[1]
			settings.SSLPortSource = settings.PortSource
		}
	}
	if strings.TrimSpace(cliAddress) != "" {
		settings.Listen = strings.TrimSpace(cliAddress)
		settings.ListenSource = "command-line flag --address"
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
	if s.ListenSource != "" {
		cfg.SetSource("server.listen", s.ListenSource)
	}
	if s.PortSource != "" {
		cfg.SetSource("server.port", s.PortSource)
	}
	if s.SSLPortSource != "" {
		cfg.SetSource("server.ssl.port", s.SSLPortSource)
	}
	if readOnlyConfigSource(s.ModeSource) {
		cfg.Server.Mode = s.Mode
		cfg.SetSource("server.mode", s.ModeSource)
	}
	cfg.DNS = s.DNS
	cfg.DHCPv4.Enabled = s.DHCPv4.Enabled
	cfg.DHCPv4.Address = s.DHCPv4.Address
	cfg.DHCPv4.Port = s.DHCPv4.Port
	cfg.DHCPv6.Enabled = s.DHCPv6.Enabled
	cfg.DHCPv6.Address = s.DHCPv6.Address
	cfg.DHCPv6.Port = s.DHCPv6.Port
	cfg.TFTP.Enabled = s.TFTP.Enabled
	cfg.TFTP.Address = s.TFTP.Address
	cfg.TFTP.Port = s.TFTP.Port
	if s.DNSPortSource != "" {
		cfg.SetSource("dns.port", s.DNSPortSource)
	}
	if s.DOTPortSource != "" {
		cfg.SetSource("dns.dot.port", s.DOTPortSource)
	}
	if s.DOQPortSource != "" {
		cfg.SetSource("dns.doq.port", s.DOQPortSource)
	}
	if s.TFTPPortSource != "" {
		cfg.SetSource("tftp.port", s.TFTPPortSource)
	}
	if s.DHCPv4PortSource != "" {
		cfg.SetSource("dhcpv4.port", s.DHCPv4PortSource)
	}
	if s.DHCPv6PortSource != "" {
		cfg.SetSource("dhcpv6.port", s.DHCPv6PortSource)
	}
}

// ListenerConfig builds the minimal config view used to bind sockets before
// the full configuration is loaded.
func (s StartupSettings) ListenerConfig() *Config {
	cfg := DefaultConfig()
	s.Apply(cfg)
	return cfg
}

func applyStartupPeekNode(root *yaml.Node, settings *StartupSettings, defaults *Config) {
	update, _, hasUpdate := mappingValue(root, "update")
	if hasUpdate && update.Kind == yaml.MappingNode {
		if branch, _, ok := mappingValue(update, "branch"); ok && branch.Kind == yaml.ScalarNode && branch.Tag == "!!str" {
			if canonical, valid := NormalizeUpdateBranch(branch.Value); valid {
				settings.UpdateBranch = canonical
			}
		}
	}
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
			sslNode, _, hasSSL := mappingValue(server, "ssl")
			if hasSSL && sslNode.Kind == yaml.MappingNode {
				letsencryptNode, _, hasLetsEncrypt := mappingValue(sslNode, "letsencrypt")
				if hasLetsEncrypt && letsencryptNode.Kind == yaml.MappingNode {
					credentialsNode, _, hasCredentials := mappingValue(letsencryptNode, "dns_credentials")
					if hasCredentials && credentialsNode.Kind == yaml.MappingNode {
						if value, _, ok := mappingValue(credentialsNode, "DNSUPDATE_TSIG_FILE"); ok && value.Kind == yaml.ScalarNode && value.Tag == "!!str" {
							settings.DNSUpdateTSIGFile = strings.TrimSpace(value.Value)
						}
					}
				}
			}
		}
	}

	dnsNode, _, hasDNS := mappingValue(root, "dns")
	if hasDNS {
		if dnsNode.Kind != yaml.MappingNode {
			settings.DNS = defaults.DNS
		} else {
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
	}
	tftpNode, _, hasTFTP := mappingValue(root, "tftp")
	if hasTFTP {
		if tftpNode.Kind != yaml.MappingNode {
			settings.TFTP = defaults.TFTP
		} else {
			applyPeekBool(tftpNode, "enabled", &settings.TFTP.Enabled, defaults.TFTP.Enabled)
			applyPeekString(tftpNode, "address", &settings.TFTP.Address, defaults.TFTP.Address)
			applyPeekInt(tftpNode, "port", &settings.TFTP.Port, defaults.TFTP.Port)
		}
	}
	for _, item := range []struct {
		key      string
		settings *DHCP
		defaults DHCP
	}{{"dhcpv4", &settings.DHCPv4, defaults.DHCPv4}, {"dhcpv6", &settings.DHCPv6, defaults.DHCPv6}} {
		node, _, ok := mappingValue(root, item.key)
		if !ok {
			continue
		}
		if node.Kind != yaml.MappingNode {
			*item.settings = item.defaults
			continue
		}
		applyPeekBool(node, "enabled", &item.settings.Enabled, item.defaults.Enabled)
		applyPeekString(node, "address", &item.settings.Address, item.defaults.Address)
		applyPeekInt(node, "port", &item.settings.Port, item.defaults.Port)
	}
}

func applyRawPortEnvironment(name string, target *int) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return ""
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return ""
	}
	*target = port
	return "environment variable " + name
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
