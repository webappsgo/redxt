package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/common/credfile"
	reddns "github.com/webappsgo/redxt/src/dns"
)

type agentEncryptedDNS struct {
	dot *reddns.DoTService
	doq *reddns.DoQService
}

func startAgentEncryptedDNS(cfg *Config, configPath string, sockets *agentDHCPRelaySockets, store *agentDNSStore) (*agentEncryptedDNS, error) {
	if cfg == nil || sockets == nil || store == nil || !cfg.DNS.Enabled {
		return nil, nil
	}
	if !cfg.DNS.DoT.Enabled && !cfg.DNS.DoQ.Enabled {
		return nil, nil
	}
	tlsConfig, err := loadAgentDNSTLSConfig(configPath, cfg.DNS.TLS)
	if err != nil {
		return nil, err
	}
	handler := agentDNSQueryHandler(store)
	started := &agentEncryptedDNS{}
	if cfg.DNS.DoT.Enabled {
		if sockets.dot == nil {
			return nil, errors.New("agent DoT listener socket is unavailable")
		}
		started.dot, err = reddns.StartDoTWithListener(sockets.dot, handler, tlsConfig)
		if err != nil {
			return nil, err
		}
		sockets.dot = nil
	}
	if cfg.DNS.DoQ.Enabled {
		if sockets.doq == nil {
			_ = started.shutdown()
			return nil, errors.New("agent DoQ listener socket is unavailable")
		}
		started.doq, err = reddns.StartDoQWithPacketConn(sockets.doq, handler, tlsConfig)
		if err != nil {
			_ = started.shutdown()
			return nil, err
		}
		sockets.doq = nil
	}
	return started, nil
}

func agentDNSQueryHandler(store *agentDNSStore) mdns.Handler {
	authoritative := reddns.NewAuthoritativeWithSource(store.source)
	authoritative.SetNotifyHandler(store.acceptNotify)
	return authoritative.Handler()
}

func loadAgentDNSTLSConfig(configPath string, configured DNSTLSConfig) (*tls.Config, error) {
	if configured.CertFile == "" || configured.KeyFile == "" {
		return nil, errors.New("agent DoT/DoQ requires dns.tls.cert_file and dns.tls.key_file")
	}
	certPath := resolveAgentDNSFile(configPath, configured.CertFile)
	keyPath := resolveAgentDNSFile(configPath, configured.KeyFile)
	if err := credfile.CheckPerms(keyPath); err != nil {
		return nil, fmt.Errorf("check agent DNS private-key permissions: %w", err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read agent DNS certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read agent DNS private key: %w", err)
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, errors.New("load agent DNS certificate and private key: invalid pair")
	}
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}, nil
}

func resolveAgentDNSFile(configPath, name string) string {
	if filepath.IsAbs(name) {
		return filepath.Clean(name)
	}
	return filepath.Join(filepath.Dir(configPath), filepath.Clean(name))
}

func (s *agentEncryptedDNS) shutdown() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.dot != nil {
		if err := s.dot.Shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.doq != nil {
		if err := s.doq.Shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
