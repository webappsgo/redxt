package logging

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

const remoteSyslogQueueSize = 1000

var sensitiveRemoteLogField = regexp.MustCompile(`(?i)([a-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|credential)[a-z0-9_.-]*["']?\s*[:=]\s*(?:Bearer\s+)?["']?)([^&,"'\s}\]]+)`)

func redactRemoteLogLine(line string, configured []string) string {
	line = sensitiveRemoteLogField.ReplaceAllString(line, `${1}xxxxx`)
	for _, value := range configured {
		if len(value) >= 4 {
			line = strings.ReplaceAll(line, value, "xxxxx")
		}
	}
	return sanitize(line)
}

// syslogMessage is an immutable event queued for asynchronous delivery.
type syslogMessage struct {
	at       time.Time
	level    int
	category string
	line     string
}

// syslogSink owns a bounded queue and one delivery worker.
type syslogSink struct {
	config   config.SyslogLog
	host     string
	network  string
	address  string
	tls      *tls.Config
	queue    chan syslogMessage
	warnings chan error
	stop     chan struct{}
	done     chan struct{}
	onError  func(error)
	dropped  atomic.Uint64
	close    sync.Once
}

func newSyslogSink(cfg config.SyslogLog, configDir string, onError func(error)) (*syslogSink, error) {
	network, address, host, err := syslogDialTarget(cfg.Address, cfg.Transport)
	if err != nil {
		return nil, err
	}
	sink := &syslogSink{
		config: cfg, network: network, address: address, host: host,
		queue: make(chan syslogMessage, remoteSyslogQueueSize), warnings: make(chan error, 1),
		stop: make(chan struct{}), done: make(chan struct{}), onError: onError,
	}
	if cfg.Transport == "tls" {
		tlsConfig, err := loadSyslogTLS(cfg, configDir, host)
		if err != nil {
			return nil, err
		}
		sink.tls = tlsConfig
	}
	go sink.run()
	return sink, nil
}

func syslogDialTarget(address, transport string) (string, string, string, error) {
	if strings.HasPrefix(address, "/") {
		if transport == "tls" || !filepath.IsAbs(address) {
			return "", "", "", errors.New("TLS syslog does not support Unix sockets")
		}
		if transport == "udp" {
			return "unixgram", address, "", nil
		}
		return "unix", address, "", nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
			host = strings.Trim(address, "[]")
		} else {
			host = address
		}
		defaultPort := "514"
		if transport == "tls" {
			defaultPort = "6514"
		}
		port = defaultPort
	}
	if host == "" {
		return "", "", "", errors.New("syslog address has no host")
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", "", "", errors.New("syslog port is invalid")
	}
	network := "tcp"
	if transport == "udp" {
		network = "udp"
	}
	return network, net.JoinHostPort(host, port), host, nil
}

func loadSyslogTLS(cfg config.SyslogLog, configDir, host string) (*tls.Config, error) {
	if configDir == "" {
		return nil, errors.New("syslog TLS requires a resolved config directory")
	}
	root := filepath.Join(configDir, "ssl")
	result := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: !cfg.TLSVerifyPeer}
	if cfg.TLSVerifyPeer && cfg.TLSCAFile != "" {
		ca, err := readSyslogTLSFile(root, cfg.TLSCAFile, false)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("syslog TLS CA file has no certificates")
		}
		result.RootCAs = pool
	}
	if cfg.TLSClientCert != "" || cfg.TLSClientKey != "" {
		if cfg.TLSClientCert == "" || cfg.TLSClientKey == "" {
			return nil, errors.New("syslog TLS client certificate and key must be configured together")
		}
		key, err := readSyslogTLSFile(root, cfg.TLSClientKey, true)
		if err != nil {
			return nil, err
		}
		cert, err := readSyslogTLSFile(root, cfg.TLSClientCert, false)
		if err != nil {
			return nil, err
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("load syslog TLS client certificate: %w", err)
		}
		result.Certificates = []tls.Certificate{pair}
	}
	return result, nil
}

func readSyslogTLSFile(root, name string, private bool) ([]byte, error) {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		return nil, errors.New("syslog TLS file name is invalid")
	}
	path := filepath.Join(root, name)
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("resolve syslog TLS directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("resolve syslog TLS file: %w", err)
	}
	if filepath.Dir(resolved) != resolvedRoot {
		return nil, errors.New("syslog TLS file must stay inside the ssl directory")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("syslog TLS path is not a regular file")
	}
	if private && info.Mode().Perm() != 0o600 {
		return nil, errors.New("syslog TLS client key must have mode 0600")
	}
	return os.ReadFile(resolved)
}

func (s *syslogSink) enqueue(message syslogMessage) bool {
	select {
	case <-s.stop:
		return false
	default:
	}
	select {
	case s.queue <- message:
		return true
	default:
		s.dropped.Add(1)
		select {
		case s.warnings <- errors.New("remote syslog queue is full"):
		default:
		}
		return false
	}
}

func (s *syslogSink) Dropped() uint64 {
	return s.dropped.Load()
}

func (s *syslogSink) Close() {
	s.close.Do(func() { close(s.stop) })
	<-s.done
}

func (s *syslogSink) run() {
	defer close(s.done)
	var connection net.Conn
	defer func() {
		if connection != nil {
			_ = connection.Close()
		}
	}()
	for {
		select {
		case <-s.stop:
			return
		case err := <-s.warnings:
			if s.onError != nil {
				s.onError(err)
			}
		case message := <-s.queue:
			if err := s.deliver(&connection, message); err != nil && s.onError != nil {
				s.onError(err)
			}
		}
	}
}

func (s *syslogSink) deliver(connection *net.Conn, event syslogMessage) error {
	message := renderRemoteSyslog(s.config, s.host, event)
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if *connection == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			conn, err := (&net.Dialer{}).DialContext(ctx, s.network, s.address)
			cancel()
			if err != nil {
				last = err
			} else if s.tls != nil {
				tlsConn := tls.Client(conn, s.tls.Clone())
				_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
				if err := tlsConn.Handshake(); err != nil {
					_ = conn.Close()
					last = err
				} else {
					*connection = tlsConn
				}
			} else {
				*connection = conn
			}
		}
		if *connection != nil {
			_ = (*connection).SetDeadline(time.Now().Add(5 * time.Second))
			if err := writeRemoteSyslog(*connection, s.config.Transport, message); err == nil {
				return nil
			} else {
				last = err
				_ = (*connection).Close()
				*connection = nil
			}
		}
		if attempt < 2 {
			delay := time.Duration(100<<attempt) * time.Millisecond
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-s.stop:
				if !timer.Stop() {
					<-timer.C
				}
				return errors.New("remote syslog delivery stopped")
			}
		}
	}
	return fmt.Errorf("remote syslog delivery failed: %w", last)
}

func renderRemoteSyslog(cfg config.SyslogLog, hostname string, event syslogMessage) string {
	facility := syslogFacility(cfg.Facility)
	severity := syslogSeverityFromLevel(event.level)
	pri := facility*8 + severity
	if hostname == "" {
		hostname = "-"
	}
	app := cfg.AppName
	if app == "" {
		app = "redxt"
	}
	category := sanitize(event.category)
	if category == "" {
		category = "server"
	}
	return fmt.Sprintf("<%d>1 %s %s %s %d %s [redxt category=\"%s\"] %s",
		pri, event.at.UTC().Format(time.RFC3339Nano), sanitize(hostname), sanitize(app),
		os.Getpid(), category, escapeSyslogSD(category), sanitize(event.line))
}

func writeRemoteSyslog(connection net.Conn, transport, message string) error {
	if transport == "udp" {
		_, err := connection.Write([]byte(message))
		return err
	}
	frame := strconv.Itoa(len(message)) + " " + message
	_, err := connection.Write([]byte(frame))
	return err
}

func syslogFacility(name string) int {
	values := map[string]int{"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23}
	return values[strings.ToLower(name)]
}

func syslogSeverityFromLevel(level int) int {
	switch {
	case level >= 8:
		return 3
	case level >= 4:
		return 4
	case level >= 0:
		return 6
	default:
		return 7
	}
}

func escapeSyslogSD(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return strings.ReplaceAll(value, "]", `\]`)
}
