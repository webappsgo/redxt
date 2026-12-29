package config

import (
	"slices"
	"strings"
)

var protocolLogDefinitions = map[string]map[string]ProtocolLogFile{
	"dns": {
		"queries":      {Filename: "dns-queries.log", Format: "json"},
		"query-errors": {Filename: "dns-query-errors.log", Format: "json"},
		"xfer-in":      {Filename: "dns-xfer-in.log", Format: "json"},
		"xfer-out":     {Filename: "dns-xfer-out.log", Format: "json"},
		"update":       {Filename: "dns-update.log", Format: "json"},
		"notify":       {Filename: "dns-notify.log", Format: "json"},
		"security":     {Filename: "dns-security.log", Format: "json"},
		"dnssec":       {Filename: "dns-dnssec.log", Format: "json"},
		"resolver":     {Filename: "dns-resolver.log", Format: "json"},
	},
	"dhcp": {
		"transactions": {Filename: "dhcp.log", Format: "json"},
		"errors":       {Filename: "dhcp-errors.log", Format: "json"},
	},
	"tftp": {
		"access": {Filename: "tftp.log", Format: "json"},
		"errors": {Filename: "tftp-errors.log", Format: "json"},
	},
}

// DefaultProtocolLogs returns the declared non-HTTP log streams and their
// conventional filenames, formats, and shared rotation policy.
func DefaultProtocolLogs() map[string]map[string]ProtocolLogFile {
	defaults := make(map[string]map[string]ProtocolLogFile, len(protocolLogDefinitions))
	for serviceID, streams := range protocolLogDefinitions {
		defaults[serviceID] = make(map[string]ProtocolLogFile, len(streams))
		for logID, file := range streams {
			file.Rotate = "weekly,50MB"
			file.Keep = "none"
			defaults[serviceID][logID] = file
		}
	}
	return defaults
}

// ProtocolLogFormats returns the formats accepted by one declared stream.
func ProtocolLogFormats(serviceID, logID string) []string {
	if _, ok := protocolLogDefinitions[serviceID][logID]; !ok {
		return nil
	}
	return slices.Clone([]string{"text", "json"})
}

func validProtocolLogSlug(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

func validProtocolLogFilename(value string) bool {
	if value == "" || value == "." || value == ".." || len(value) > 255 || value != strings.TrimSpace(value) {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}
