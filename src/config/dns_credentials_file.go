package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

// DNSCredentialFile contains the RFC 2136 values imported from an operator file.
type DNSCredentialFile struct {
	Name       string
	Secret     string
	Algorithm  string
	Nameserver string
	WarnMode   bool
}

var bindTSIGKeyPattern = regexp.MustCompile(`(?is)^\s*key\s+"([^"]+)"\s*\{\s*algorithm\s+([a-z0-9.-]+)\s*;\s*secret\s+"([^"]+)"\s*;\s*\}\s*;?\s*$`)

// ReadDNSCredentialFile reads and validates a BIND TSIG or certbot RFC 2136 file.
func ReadDNSCredentialFile(configDir, configuredPath string) (DNSCredentialFile, error) {
	name := strings.TrimSpace(configuredPath)
	if name == "" {
		return DNSCredentialFile{}, errors.New("empty path")
	}
	if !filepath.IsAbs(name) {
		root := filepath.Join(configDir, "ssl")
		name = filepath.Join(root, name)
		relative, err := filepath.Rel(root, name)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return DNSCredentialFile{}, errors.New("relative path escapes config ssl directory")
		}
	}
	info, err := os.Lstat(name)
	if err != nil {
		return DNSCredentialFile{}, fmt.Errorf("stat failed: %w", err)
	}
	if !info.Mode().IsRegular() {
		return DNSCredentialFile{}, errors.New("not a regular file")
	}
	if info.Size() > 64*1024 {
		return DNSCredentialFile{}, errors.New("file exceeds size limit")
	}
	contents, err := os.ReadFile(name)
	if err != nil {
		return DNSCredentialFile{}, fmt.Errorf("read failed: %w", err)
	}
	result, err := parseDNSCredentialFile(string(contents))
	if err != nil {
		return DNSCredentialFile{}, err
	}
	result.WarnMode = info.Mode().Perm()&0o077 != 0
	return result, nil
}

func parseDNSCredentialFile(contents string) (DNSCredentialFile, error) {
	if match := bindTSIGKeyPattern.FindStringSubmatch(contents); match != nil {
		return validateDNSCredentialFile(DNSCredentialFile{Name: match[1], Algorithm: match[2], Secret: match[3]})
	}
	values := make(map[string]string)
	for _, line := range strings.Split(contents, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		if !strings.HasPrefix(key, "dns_rfc2136_") {
			continue
		}
		values[key] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	name, secret, host := values["dns_rfc2136_name"], values["dns_rfc2136_secret"], values["dns_rfc2136_server"]
	if name == "" || secret == "" || host == "" {
		return DNSCredentialFile{}, errors.New("invalid certbot credentials")
	}
	port := 53
	if value := values["dns_rfc2136_port"]; value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 65535 {
			return DNSCredentialFile{}, errors.New("invalid certbot port")
		}
		port = parsed
	}
	if serverHost, serverPort, err := net.SplitHostPort(host); err == nil {
		parsed, portErr := strconv.Atoi(serverPort)
		if !validDNSUpdateServerHost(serverHost) || portErr != nil || parsed < 1 || parsed > 65535 {
			return DNSCredentialFile{}, errors.New("invalid certbot server")
		}
		return validateDNSCredentialFile(DNSCredentialFile{Name: name, Secret: secret, Algorithm: values["dns_rfc2136_algorithm"], Nameserver: net.JoinHostPort(serverHost, strconv.Itoa(parsed))})
	}
	serverHost := strings.Trim(host, "[]")
	if net.ParseIP(serverHost) != nil || !strings.Contains(serverHost, ":") {
		if !validDNSUpdateServerHost(serverHost) {
			return DNSCredentialFile{}, errors.New("invalid certbot server")
		}
		host = net.JoinHostPort(serverHost, strconv.Itoa(port))
	} else {
		return DNSCredentialFile{}, errors.New("invalid certbot server")
	}
	return validateDNSCredentialFile(DNSCredentialFile{Name: name, Secret: secret, Algorithm: values["dns_rfc2136_algorithm"], Nameserver: host})
}

func validDNSUpdateServerHost(host string) bool {
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	canonical, err := idna.Lookup.ToASCII(host)
	if err != nil || len(canonical) == 0 || len(canonical) > 253 {
		return false
	}
	for _, label := range strings.Split(canonical, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' {
				continue
			}
			return false
		}
	}
	_, valid := dns.IsDomainName(dns.Fqdn(canonical))
	return valid
}

func validateDNSCredentialFile(value DNSCredentialFile) (DNSCredentialFile, error) {
	value.Name = dns.CanonicalName(strings.TrimSpace(value.Name))
	value.Algorithm = normalizeDNSUpdateAlgorithm(value.Algorithm)
	if value.Algorithm == "" || value.Algorithm == "hmac-md5.sig-alg.reg.int." {
		return DNSCredentialFile{}, errors.New("unsupported TSIG algorithm")
	}
	switch value.Algorithm {
	case "hmac-sha1.", "hmac-sha224.", "hmac-sha256.", "hmac-sha384.", "hmac-sha512.":
	default:
		return DNSCredentialFile{}, errors.New("unsupported TSIG algorithm")
	}
	if _, err := base64.StdEncoding.DecodeString(value.Secret); err != nil {
		return DNSCredentialFile{}, errors.New("invalid TSIG secret")
	}
	if value.Name == "." {
		return DNSCredentialFile{}, errors.New("invalid TSIG key name")
	}
	return value, nil
}

func normalizeDNSUpdateAlgorithm(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimSuffix(value, ".")
	if strings.HasPrefix(value, "hmac-") {
		return value + "."
	}
	return "hmac-" + value + "."
}
