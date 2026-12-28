package overlay

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
)

// i2pdCommonPaths are the well-known i2pd install locations checked when
// cfg.Binary is empty, before falling back to $PATH. Order matches AI.md
// PART 32.2 "I2P Process Management".
var i2pdCommonPaths = []string{
	"/usr/bin/i2pd",
	"/usr/sbin/i2pd",
	"/usr/local/bin/i2pd",
	"/opt/homebrew/bin/i2pd",
}

var i2pdCertificatePaths = []string{
	"/usr/share/i2pd/certificates",
	"/var/lib/i2pd/certificates",
	"/usr/local/share/i2pd/certificates",
}

func resolveI2PDCertificatesDir() (string, error) {
	for _, path := range i2pdCertificatePaths {
		info, err := os.Stat(path)
		if err == nil && info.IsDir() {
			return path, nil
		}
	}
	return "", fmt.Errorf("i2pd reseed trust certificates are unavailable in %s", strings.Join(i2pdCertificatePaths, ", "))
}

func getI2PDConf(samPort int, logPath, certificatesDir string) string {
	return fmt.Sprintf(`daemon = false
ipv4 = true
ipv6 = false
notransit = true
floodfill = false
log = file
logfile = %s
loglevel = warn
certsdir = %s

[http]
enabled = false
[httpproxy]
enabled = false
[socksproxy]
enabled = false
[sam]
enabled = true
address = 127.0.0.1
port = %d
[bob]
enabled = false
[i2cp]
enabled = false
[i2pcontrol]
enabled = false
[upnp]
enabled = false
`, logPath, certificatesDir, samPort)
}

// ErrI2PNoProvider means neither a local i2pd binary nor a reachable SAM
// bridge was available, so the optional eepsite remains disabled.
var ErrI2PNoProvider = errors.New("i2p provider unavailable")

// resolveI2PDBinary locates the i2pd executable: an explicit cfg.Binary
// override wins, then common install locations, then $PATH. Returns an
// error when no i2pd binary is available - in which case the caller falls
// back to SAM (Model B).
func resolveI2PDBinary(cfg *config.I2P) (string, error) {
	if cfg.Binary != "" {
		if _, err := statFile(cfg.Binary); err == nil {
			return cfg.Binary, nil
		}
		return "", fmt.Errorf("configured i2pd binary not found: %s", cfg.Binary)
	}
	for _, p := range i2pdCommonPaths {
		if _, err := statFile(p); err == nil {
			return p, nil
		}
	}
	if p, err := lookPath("i2pd"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("i2pd binary not found")
}

// dialSAM opens a TCP connection to a SAM bridge. It is a package var so
// tests can point it at a local net.Pipe/fake listener instead of a real
// I2P router.
var dialSAM = func(addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("tcp", addr, timeout)
}

// samReachable reports whether a SAMv3 bridge is accepting connections at
// addr.
func samReachable(addr string) bool {
	return probeSAM(addr) == nil
}

func probeSAM(addr string) error {
	conn, err := dialSAM(addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	if _, err := fmt.Fprintln(conn, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil {
		return err
	}
	if _, err := readSAMReply(reader, "HELLO REPLY"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(conn, "QUIT"); err != nil {
		return err
	}
	return nil
}

// ensureI2PDirs creates {config_dir}/i2p, {data_dir}/i2p, and
// {data_dir}/i2p/site with 0700 permissions, enforced idempotently on every
// call (mirrors ensureTorDirs).
func ensureI2PDirs(p paths.Paths) error {
	for _, dir := range []string{
		filepath.Join(p.Config, "i2p"),
		filepath.Join(p.Data, "i2p"),
		filepath.Join(p.Data, "i2p", "site"),
	} {
		if err := ensureDir(dir); err != nil {
			return err
		}
	}
	return nil
}

func i2pHostnamePath(p paths.Paths) string {
	return filepath.Join(p.Data, "i2p", "site", "hostname")
}

func clearI2PHostname(p paths.Paths) error {
	err := os.Remove(i2pHostnamePath(p))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ClearI2PHostname removes the persisted public address when I2P is disabled.
func ClearI2PHostname(p paths.Paths) error {
	return clearI2PHostname(p)
}

func writeI2PHostname(p paths.Paths, address string) error {
	path := i2pHostnamePath(p)
	if err := os.WriteFile(path, []byte(address), 0o644); err != nil {
		return fmt.Errorf("write I2P hostname: %w", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		return fmt.Errorf("set I2P hostname permissions: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chown(path, os.Getuid(), os.Getgid()); err != nil {
			return fmt.Errorf("set I2P hostname ownership: %w", err)
		}
	}
	return nil
}

// updateI2PTunnels (over)writes tunnels.conf with the given content.
func updateI2PTunnels(path string, content []byte) error {
	return writeSecureFile(path, content)
}

// I2PProvider identifies which backend created the eepsite.
type I2PProvider int

const (
	// I2PProviderNone means no provider was available (I2P disabled).
	I2PProviderNone I2PProvider = iota
	// I2PProviderI2PD spawns and manages a dedicated i2pd process (Model A).
	I2PProviderI2PD
	// I2PProviderSAM uses an external SAMv3 bridge (Model B).
	I2PProviderSAM
)

// String returns the provider name used in logs and CLI/admin status.
func (p I2PProvider) String() string {
	switch p {
	case I2PProviderI2PD:
		return "i2pd"
	case I2PProviderSAM:
		return "sam"
	default:
		return "none"
	}
}

// startI2PDProcess starts a real dedicated i2pd process. Overridden in
// tests so no test ever spawns a real i2pd binary or touches the I2P
// network.
var startI2PDProcess = func(ctx context.Context, binary string, args []string) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	setI2PParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

const i2pBootstrapTimeout = 300

const i2pSAMProbeInterval = 30 * time.Second

const i2pSAMProbeFailureLimit = 3

var i2pStartupRetryDelays = []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}

var (
	errI2PSAMNotReady    = errors.New("i2pd SAM port not ready")
	errI2PSessionTimeout = errors.New("I2P SAM session build timed out")
)

func i2pStartupRetrySchedule(err error, provider I2PProvider) []time.Duration {
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), "DUPLICATED_DEST") {
		return []time.Duration{60 * time.Second}
	}
	switch {
	case errors.Is(err, errI2PSAMNotReady) && provider == I2PProviderI2PD:
		return i2pStartupRetryDelays
	case errors.Is(err, errI2PSessionTimeout):
		if provider == I2PProviderI2PD {
			return append([]time.Duration{0}, i2pStartupRetryDelays...)
		}
		return []time.Duration{0}
	default:
		return nil
	}
}

// I2PService manages the I2P eepsite. Server binary owns the provider
// lifecycle: the full i2pd process for Model A, or the SAM session for
// Model B.
type I2PService struct {
	provider       I2PProvider
	eepsiteAddress string
	i2pBackendPort int
	binaryPath     string
	samAddress     string
	startedAt      time.Time
	// Model A: the managed i2pd process (nil for Model B)
	i2pd       *exec.Cmd
	i2pdExited chan struct{}
	// Both models keep a control socket and a forwarding control socket open.
	samConn       net.Conn
	forwardConn   net.Conn
	controlClosed atomic.Bool
	forwardClosed atomic.Bool
	probeMu       sync.Mutex
	lastProbe     time.Time
	probeFailures int
}

// EepsiteAddress returns the full .b32.i2p address.
func (s *I2PService) EepsiteAddress() string { return s.eepsiteAddress }

// Provider returns which backend is serving the eepsite.
func (s *I2PService) Provider() I2PProvider { return s.provider }

// BackendPort returns the dedicated plain loopback port the eepsite
// forwards to. Pass it to NewI2PBackendListener.
func (s *I2PService) BackendPort() int { return s.i2pBackendPort }

// HealthCheck reports whether the provider is still alive. The caller
// registers this as the i2p_health scheduler task; this package never
// imports src/scheduler or registers anything itself.
func (s *I2PService) HealthCheck(context.Context) error {
	switch s.provider {
	case I2PProviderI2PD:
		if s.i2pd == nil || s.i2pd.Process == nil {
			return fmt.Errorf("i2pd process not running")
		}
		select {
		case <-s.i2pdExited:
			return fmt.Errorf("i2pd process exited")
		default:
		}
		return s.samSessionHealth()
	case I2PProviderSAM:
		if err := s.samSessionHealth(); err != nil {
			return err
		}
		s.probeMu.Lock()
		defer s.probeMu.Unlock()
		if time.Since(s.lastProbe) < i2pSAMProbeInterval {
			if s.probeFailures >= i2pSAMProbeFailureLimit {
				return fmt.Errorf("sam bridge probe failed %d times", s.probeFailures)
			}
			return nil
		}
		s.lastProbe = time.Now()
		if err := probeSAM(s.samAddress); err != nil {
			s.probeFailures++
			if s.probeFailures >= i2pSAMProbeFailureLimit {
				return fmt.Errorf("sam bridge unresponsive after %d probes: %w", s.probeFailures, err)
			}
			return nil
		}
		s.probeFailures = 0
		return nil
	default:
		return fmt.Errorf("i2p not running")
	}
}

func (s *I2PService) samSessionHealth() error {
	if s.samConn == nil || s.forwardConn == nil {
		return fmt.Errorf("sam session not connected")
	}
	if s.controlClosed.Load() {
		return fmt.Errorf("sam session control socket closed")
	}
	if s.forwardClosed.Load() {
		return fmt.Errorf("sam forwarding socket closed")
	}
	return nil
}

// Close shuts down the provider (i2pd process or SAM session).
func (s *I2PService) Close() error {
	var closeErr error
	if s.forwardConn != nil {
		closeErr = errors.Join(closeErr, s.forwardConn.Close())
		s.forwardConn = nil
	}
	if s.samConn != nil {
		closeErr = errors.Join(closeErr, s.samConn.Close())
		s.samConn = nil
	}
	if s.i2pd != nil && s.i2pd.Process != nil {
		if s.i2pdExited == nil {
			closeErr = errors.Join(closeErr, s.i2pd.Process.Signal(os.Interrupt))
		} else {
			_ = s.i2pd.Process.Signal(os.Interrupt)
			select {
			case <-s.i2pdExited:
			case <-time.After(10 * time.Second):
				closeErr = errors.Join(closeErr, s.i2pd.Process.Kill())
				<-s.i2pdExited
			}
		}
		s.i2pd = nil
		s.i2pdExited = nil
	}
	return closeErr
}

// NewI2PBackendListener creates the dedicated plain loopback listener the
// eepsite forwards to. Unlike Tor, neither i2pd nor SAM prepends a
// PROXY-protocol header, so this listener is NOT wrapped with
// go-proxyproto. It is a separate listener from the clearnet HTTP port.
// Pass svc.BackendPort() as port.
func NewI2PBackendListener(port int) (net.Listener, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, fmt.Errorf("listen i2p backend port %d: %w", port, err)
	}
	return ln, nil
}

// startDedicatedI2P creates the eepsite when I2P is enabled AND a provider
// is available. It resolves the provider FIRST (i2pd binary, else a
// reachable SAM bridge); if neither is available it returns an error and NO
// backend port is allocated (I2P stays disabled). Nothing in this function,
// or anywhere in this package, ever sets cfg.Enabled.
func startDedicatedI2P(ctx context.Context, cfg *config.I2P, p paths.Paths, log Logger) (*I2PService, error) {
	log = orDiscard(log)

	if !cfg.Enabled {
		return nil, fmt.Errorf("i2p disabled (opt-in) - eepsite not started")
	}

	provider := I2PProviderNone
	i2pdBinary := ""
	if b, err := resolveI2PDBinary(cfg); err == nil {
		provider, i2pdBinary = I2PProviderI2PD, b
	} else if samReachable(cfg.SAMAddress) {
		provider = I2PProviderSAM
	} else {
		if err := clearI2PHostname(p); err != nil {
			log.Warnf("remove stale I2P hostname: %v", err)
		}
		log.Warnf("i2p enabled but no provider available (no i2pd binary, SAM %s unreachable)", cfg.SAMAddress)
		return nil, fmt.Errorf("%w (no i2pd binary, SAM %s unreachable)", ErrI2PNoProvider, cfg.SAMAddress)
	}

	if err := ensureI2PDirs(p); err != nil {
		return nil, fmt.Errorf("failed to create i2p directories: %w", err)
	}

	// Allocate the dedicated plain loopback port only now that a provider is
	// confirmed. Not persisted: a fresh port each run.
	i2pBackendPort := config.RandomUnusedPort()

	// The destination key persists here; the .b32.i2p address derives from
	// it.
	keysPath := filepath.Join(p.Data, "i2p", "site", "site-keys.dat")

	svc := &I2PService{
		provider: provider, i2pBackendPort: i2pBackendPort,
		binaryPath: i2pdBinary, startedAt: time.Now().UTC(),
	}
	if provider == I2PProviderSAM {
		svc.samAddress = cfg.SAMAddress
	}

	if provider == I2PProviderI2PD {
		samAddress, err := startI2PD(ctx, i2pdBinary, svc, p)
		if err != nil {
			return nil, err
		}
		svc.samAddress = samAddress
	} else {
		svc.samAddress = cfg.SAMAddress
	}
	addr, err := startSAMEepsite(ctx, cfg, keysPath, i2pBackendPort, svc)
	if err != nil {
		_ = svc.Close()
		return nil, err
	}
	svc.eepsiteAddress = addr
	if err := writeI2PHostname(p, addr); err != nil {
		_ = svc.Close()
		return nil, err
	}

	log.Infof("I2P eepsite started (%s): %s:%d -> 127.0.0.1:%d",
		provider.String(), svc.eepsiteAddress, cfg.VirtualPort, i2pBackendPort)
	return svc, nil
}

// startI2PD writes the isolated router config and starts a dedicated i2pd
// child. The returned private SAM address is used by the shared SAM session
// path; i2pd does not own the eepsite destination or tunnel config.
func startI2PD(ctx context.Context, binary string, svc *I2PService, p paths.Paths) (string, error) {
	certificatesDir, err := resolveI2PDCertificatesDir()
	if err != nil {
		return "", err
	}
	samPort := config.RandomUnusedPort()
	configPath := filepath.Join(p.Config, "i2p", "i2pd.conf")
	tunnelsPath := filepath.Join(p.Config, "i2p", "tunnels.conf")
	tunnelsDir := filepath.Join(p.Config, "i2p", "tunnels.d")
	pidPath := filepath.Join(p.Data, "i2p", "i2pd.pid")
	if err := reapStaleI2PD(pidPath, binary, configPath, filepath.Join(p.Data, "i2p")); err != nil {
		return "", err
	}
	if err := os.MkdirAll(tunnelsDir, 0o700); err != nil {
		return "", fmt.Errorf("failed to create i2pd tunnels directory: %w", err)
	}
	if err := os.Chmod(tunnelsDir, 0o700); err != nil {
		return "", fmt.Errorf("failed to secure i2pd tunnels directory: %w", err)
	}
	if err := updateI2PTunnels(tunnelsPath, nil); err != nil {
		return "", fmt.Errorf("failed to empty i2pd tunnels.conf: %w", err)
	}
	if err := writeSecureFile(configPath, []byte(getI2PDConf(samPort, filepath.Join(p.Logs, "i2pd.log"), certificatesDir))); err != nil {
		return "", fmt.Errorf("failed to write i2pd.conf: %w", err)
	}

	cmd, err := startI2PDProcess(ctx, binary, []string{
		"--conf", configPath,
		"--datadir", filepath.Join(p.Data, "i2p"),
		"--tunconf", tunnelsPath,
		"--tunnelsdir", tunnelsDir,
		"--pidfile", pidPath,
	})
	if err != nil {
		return "", fmt.Errorf("failed to start i2pd: %w", err)
	}
	svc.i2pd = cmd
	exited := make(chan struct{})
	svc.i2pdExited = exited
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	address := fmt.Sprintf("127.0.0.1:%d", samPort)
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	for {
		if probeErr := probeSAM(address); probeErr == nil {
			return address, nil
		}
		select {
		case <-exited:
			return "", fmt.Errorf("i2pd exited before its SAM port opened: %v", cmd.ProcessState)
		case <-ctx.Done():
			_ = svc.Close()
			return "", ctx.Err()
		case <-deadline.C:
			_ = svc.Close()
			return "", fmt.Errorf("%w after 60 seconds; see %s", errI2PSAMNotReady, filepath.Join(p.Logs, "i2pd.log"))
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// b32Address derives the .b32.i2p address: base32(sha256(destination))
// without padding, lowercased, plus the ".b32.i2p" suffix.
func b32Address(destBinary []byte) string {
	sum := sha256.Sum256(destBinary)
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	return strings.ToLower(enc.EncodeToString(sum[:])) + ".b32.i2p"
}

// i2pBase64 is the SAMv3/I2P base64 alphabet: standard base64 with "-" in
// place of "+" and "~" in place of "/", unpadded.
var i2pBase64 = base64.NewEncoding(
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~",
).WithPadding(base64.NoPadding)

// decodeI2PBase64 decodes a SAM-alphabet base64 string, tolerating a
// trailing "=" some routers still emit despite the format being unpadded.
func decodeI2PBase64(s string) ([]byte, error) {
	return i2pBase64.DecodeString(strings.TrimRight(s, "="))
}

// readSAMReply reads one line from r and requires it to start with
// wantPrefix and carry RESULT=OK.
func readSAMReply(r *bufio.Reader, wantPrefix string) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("read SAM reply: %w", err)
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, wantPrefix) {
		return "", fmt.Errorf("unexpected SAM reply: %s", line)
	}
	if !strings.Contains(line, "RESULT=OK") {
		return "", fmt.Errorf("SAM error: %s", line)
	}
	return line, nil
}

// samField extracts the value of KEY=value out of a SAM reply line.
func samField(line, key string) (string, bool) {
	prefix := key + "="
	for _, tok := range strings.Fields(line) {
		if strings.HasPrefix(tok, prefix) {
			return strings.TrimPrefix(tok, prefix), true
		}
	}
	return "", false
}

// samDestination holds a SAM destination's private key string (as SAM's
// DESTINATION= parameter expects it) and its decoded public bytes (as
// b32Address expects them).
type samDestination struct {
	priv string
	pub  []byte
}

// destinationBytes derives the address destination from SAM's private key.
func destinationBytes(priv string) ([]byte, error) {
	raw, err := decodeI2PBase64(priv)
	if err != nil || len(raw) < 387 {
		return nil, fmt.Errorf("invalid destination key")
	}
	n := 387 + int(binary.BigEndian.Uint16(raw[385:387]))
	if len(raw) < n {
		return nil, fmt.Errorf("truncated destination key")
	}
	return raw[:n], nil
}

// parsePersistedSAMDestination validates the bare SAM PRIV value stored by the app.
func parsePersistedSAMDestination(data []byte) (*samDestination, bool) {
	priv := string(data)
	if priv == "" || strings.TrimSpace(priv) != priv {
		return nil, false
	}
	destination, err := destinationBytes(priv)
	if err != nil {
		return nil, false
	}
	return &samDestination{priv: priv, pub: destination}, true
}

// writePersistedSAMDestination persists dest to keysPath so subsequent
// restarts reuse the same .b32.i2p address instead of generating a new one.
func writePersistedSAMDestination(keysPath, priv string) error {
	if _, err := destinationBytes(priv); err != nil {
		return fmt.Errorf("invalid destination key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keysPath), 0o700); err != nil {
		return fmt.Errorf("create destination directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(keysPath), ".site-keys-*")
	if err != nil {
		return fmt.Errorf("create destination temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure destination temp file: %w", err)
	}
	if _, err := tmp.WriteString(priv); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write destination key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync destination key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close destination key: %w", err)
	}
	if err := os.Rename(tmpPath, keysPath); err != nil {
		return fmt.Errorf("replace destination key: %w", err)
	}
	dir, err := os.Open(filepath.Dir(keysPath))
	if err != nil {
		return fmt.Errorf("open destination directory: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync destination directory: %w", err)
	}
	return nil
}

// loadOrCreateSAMDestination loads the persisted destination from keysPath,
// or - if none is persisted yet - issues DEST GENERATE over the SAM control
// connection and persists the result.
func loadOrCreateSAMDestination(conn net.Conn, r *bufio.Reader, keysPath string, sigType int) (*samDestination, error) {
	if data, err := os.ReadFile(keysPath); err == nil {
		if dest, ok := parsePersistedSAMDestination(data); ok {
			return dest, nil
		}
		return nil, fmt.Errorf("corrupt destination key file %s", keysPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read destination key file %s: %w", keysPath, err)
	}

	if _, err := fmt.Fprintf(conn, "DEST GENERATE SIGNATURE_TYPE=%d\n", sigType); err != nil {
		return nil, fmt.Errorf("send DEST GENERATE: %w", err)
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read DEST GENERATE reply: %w", err)
	}
	line = strings.TrimRight(line, "\r\n")
	_, ok := samField(line, "PUB")
	if !ok {
		return nil, fmt.Errorf("DEST GENERATE reply missing PUB")
	}
	priv, ok := samField(line, "PRIV")
	if !ok {
		return nil, fmt.Errorf("DEST GENERATE reply missing PRIV")
	}
	pubBytes, err := destinationBytes(priv)
	if err != nil {
		return nil, fmt.Errorf("DEST GENERATE returned an unusable key")
	}
	if err := writePersistedSAMDestination(keysPath, priv); err != nil {
		return nil, fmt.Errorf("persist i2p destination: %w", err)
	}
	return &samDestination{priv: priv, pub: pubBytes}, nil
}

// startSAMEepsite opens a SAMv3 control connection, loads (or generates and
// persists) the destination, creates a STREAM session, and forwards
// incoming streams to the dedicated backend port. Returns the .b32.i2p
// address. The control connection is kept open for the session's lifetime.
func startSAMEepsite(ctx context.Context, cfg *config.I2P, keysPath string, i2pBackendPort int, svc *I2PService) (string, error) {
	samAddress := svc.samAddress
	conn, err := dialSAM(samAddress, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("failed to dial SAM %s: %w", samAddress, err)
	}
	r := bufio.NewReader(conn)

	// 1. Handshake
	if _, err := fmt.Fprintf(conn, "HELLO VERSION MIN=3.1 MAX=3.3\n"); err != nil {
		_ = conn.Close()
		return "", err
	}
	if _, err := readSAMReply(r, "HELLO REPLY"); err != nil {
		_ = conn.Close()
		return "", err
	}

	// 2. Load persisted destination or generate + persist a new one.
	dest, err := loadOrCreateSAMDestination(conn, r, keysPath, cfg.SignatureType)
	if err != nil {
		_ = conn.Close()
		return "", err
	}
	if err := conn.SetDeadline(time.Now().Add(time.Duration(i2pBootstrapTimeout) * time.Second)); err != nil {
		_ = conn.Close()
		return "", fmt.Errorf("set SAM session deadline: %w", err)
	}

	// 3. Create the STREAM session bound to that destination.
	sessionID, err := createSAMSession(conn, r, cfg, dest.priv)
	if err != nil {
		_ = conn.Close()
		return "", err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return "", fmt.Errorf("clear SAM session deadline: %w", err)
	}

	// 4. Forward incoming eepsite streams on a second SAM socket.
	forwardConn, err := dialSAM(samAddress, 5*time.Second)
	if err != nil {
		_ = conn.Close()
		return "", fmt.Errorf("dial SAM forwarding socket %s: %w", samAddress, err)
	}
	forwardReader := bufio.NewReader(forwardConn)
	if _, err := fmt.Fprintln(forwardConn, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil {
		_ = forwardConn.Close()
		_ = conn.Close()
		return "", fmt.Errorf("send SAM forwarding handshake: %w", err)
	}
	if _, err := readSAMReply(forwardReader, "HELLO REPLY"); err != nil {
		_ = forwardConn.Close()
		_ = conn.Close()
		return "", err
	}
	if _, err := fmt.Fprintf(forwardConn, "STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true\n", sessionID, i2pBackendPort); err != nil {
		_ = forwardConn.Close()
		_ = conn.Close()
		return "", fmt.Errorf("send SAM STREAM FORWARD: %w", err)
	}
	if _, err := readSAMReply(forwardReader, "STREAM STATUS"); err != nil {
		_ = forwardConn.Close()
		_ = conn.Close()
		return "", err
	}

	svc.samConn, svc.forwardConn = conn, forwardConn
	go watchSAMSocket(conn, &svc.controlClosed)
	go watchSAMSocket(forwardConn, &svc.forwardClosed)
	return b32Address(dest.pub), nil
}

func watchSAMSocket(conn net.Conn, closed *atomic.Bool) {
	var data [1]byte
	if n, err := conn.Read(data[:]); n > 0 || err != nil {
		closed.Store(true)
	}
}

func createSAMSession(conn net.Conn, reader *bufio.Reader, cfg *config.I2P, destination string) (string, error) {
	baseID := fmt.Sprintf("site-%d", os.Getpid())
	for attempt := 0; attempt < 2; attempt++ {
		sessionID := baseID
		if attempt > 0 {
			sessionID = fmt.Sprintf("%s-%d", baseID, attempt)
		}
		if _, err := fmt.Fprintf(conn, "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s "+
			"i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d\n",
			sessionID, destination, cfg.InboundLength, cfg.OutboundLength, cfg.InboundQuantity, cfg.OutboundQuantity); err != nil {
			return "", fmt.Errorf("send SESSION CREATE: %w", err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return "", fmt.Errorf("%w: %w", errI2PSessionTimeout, err)
			}
			return "", fmt.Errorf("read SESSION STATUS: %w", err)
		}
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "SESSION STATUS ") {
			return "", fmt.Errorf("unexpected SESSION STATUS reply")
		}
		result, ok := samField(line, "RESULT")
		if !ok {
			return "", fmt.Errorf("SESSION STATUS omitted RESULT")
		}
		if result == "OK" {
			return sessionID, nil
		}
		if result == "DUPLICATED_ID" && attempt == 0 {
			continue
		}
		return "", fmt.Errorf("SESSION CREATE failed: %s", result)
	}
	return "", fmt.Errorf("SESSION CREATE failed after duplicate ID retry")
}

// I2PManager owns the running I2PService and handles start/restart/
// regenerate operations. It stores NO backend port itself - the dedicated
// port is allocated inside startDedicatedI2P (only when I2P is enabled AND
// a provider is available).
type I2PManager struct {
	mu       sync.Mutex
	service  *I2PService
	onReady  func(*I2PService) error
	provider atomic.Int32
	config   *config.I2P
	paths    paths.Paths
	log      Logger
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

type I2PStatus struct {
	State         string
	Provider      string
	BinaryPath    string
	SAMAddress    string
	Address       string
	UptimeSeconds int64
}

// NewI2PManager creates a new I2P manager with the given configuration.
func NewI2PManager(ctx context.Context, cfg *config.I2P, p paths.Paths, log Logger) *I2PManager {
	return &I2PManager{
		config: cfg,
		paths:  p,
		log:    orDiscard(log),
		ctx:    ctx,
	}
}

// Start initializes the eepsite if I2P is enabled and a provider is
// available, and starts the health monitor. A disabled I2P config is not an
// error: Start returns nil and no eepsite runs.
func (im *I2PManager) Start() error {
	im.mu.Lock()
	defer im.mu.Unlock()
	if !im.config.Enabled {
		return clearI2PHostname(im.paths)
	}
	err := im.startLocked()
	delays := i2pStartupRetrySchedule(err, I2PProvider(im.provider.Load()))
	if err != nil {
		for _, delay := range delays {
			timer := time.NewTimer(delay)
			select {
			case <-im.ctx.Done():
				timer.Stop()
				return im.ctx.Err()
			case <-timer.C:
			}
			err = im.startLocked()
			if err == nil {
				break
			}
		}
	}
	if err != nil {
		return err
	}
	im.startMonitorLocked()
	return nil
}

func (im *I2PManager) startLocked() error {
	im.provider.Store(int32(I2PProviderNone))
	if err := clearI2PHostname(im.paths); err != nil {
		return err
	}
	if !im.config.Enabled {
		return nil
	}
	if _, err := resolveI2PDBinary(im.config); err == nil {
		im.provider.Store(int32(I2PProviderI2PD))
	} else if samReachable(im.config.SAMAddress) {
		im.provider.Store(int32(I2PProviderSAM))
	}
	service, err := startDedicatedI2P(im.ctx, im.config, im.paths, im.log)
	if err != nil {
		return err
	}
	im.service = service
	if im.onReady != nil {
		if err := im.onReady(service); err != nil {
			_ = service.Close()
			im.service = nil
			return err
		}
	}
	return nil
}

// SetOnReady installs the callback used after each successful provider start.
// It lets the server attach a replacement backend listener after recovery.
func (im *I2PManager) SetOnReady(callback func(*I2PService) error) {
	if im == nil {
		return
	}
	im.mu.Lock()
	im.onReady = callback
	im.mu.Unlock()
}

func (im *I2PManager) startMonitorLocked() {
	monCtx, cancel := context.WithCancel(im.ctx)
	im.cancel = cancel
	im.wg.Add(1)
	go func() {
		defer im.wg.Done()
		monitorI2P(monCtx, im)
	}()
}

// UpdateConfig applies new settings and restarts I2P. If the new config
// disables I2P, the eepsite stays down.
func (im *I2PManager) UpdateConfig(cfg *config.I2P) error {
	im.mu.Lock()
	defer im.mu.Unlock()
	im.config = cfg
	im.provider.Store(int32(I2PProviderNone))
	if im.service != nil {
		_ = im.service.Close()
		im.service = nil
	}
	if !cfg.Enabled {
		return nil
	}
	if err := im.startLocked(); err != nil {
		return err
	}
	if im.cancel == nil {
		im.startMonitorLocked()
	}
	return nil
}

func (im *I2PManager) Restart() error {
	if im == nil {
		return errors.New("i2p manager is unavailable")
	}
	im.mu.Lock()
	defer im.mu.Unlock()
	if im.service != nil {
		_ = im.service.Close()
		im.service = nil
	}
	if err := im.startLocked(); err != nil {
		return err
	}
	if im.cancel == nil {
		im.startMonitorLocked()
	}
	return nil
}

func (im *I2PManager) Status() I2PStatus {
	status := I2PStatus{State: "no_provider"}
	if im == nil {
		return status
	}
	if !im.mu.TryLock() {
		status.State = "starting"
		return status
	}
	defer im.mu.Unlock()
	if im.config == nil || !im.config.Enabled {
		status.State = "disabled"
		return status
	}
	if im.service == nil {
		if I2PProvider(im.provider.Load()) != I2PProviderNone {
			status.State = "error"
			status.Provider = I2PProvider(im.provider.Load()).String()
		}
		return status
	}
	status.State = "running"
	status.Provider = im.service.provider.String()
	status.BinaryPath = im.service.binaryPath
	status.SAMAddress = im.service.samAddress
	status.Address = im.service.eepsiteAddress
	status.UptimeSeconds = int64(time.Since(im.service.startedAt).Seconds())
	return status
}

// RegenerateAddress creates a new random .b32.i2p destination.
func (im *I2PManager) RegenerateAddress() (string, error) {
	im.mu.Lock()
	defer im.mu.Unlock()
	if im.service != nil {
		_ = im.service.Close()
		im.service = nil
	}
	if err := os.RemoveAll(filepath.Join(im.paths.Data, "i2p", "site")); err != nil {
		return "", fmt.Errorf("failed to remove old i2p keys: %w", err)
	}
	if err := im.startLocked(); err != nil {
		return "", err
	}
	if im.cancel == nil {
		im.startMonitorLocked()
	}
	return im.service.EepsiteAddress(), nil
}

// EepsiteAddress returns the current .b32.i2p address (empty if not
// running).
func (im *I2PManager) EepsiteAddress() string {
	if !im.mu.TryLock() {
		return ""
	}
	defer im.mu.Unlock()
	if im.service != nil {
		return im.service.EepsiteAddress()
	}
	return ""
}

// Service returns the currently running I2PService, or nil.
func (im *I2PManager) Service() *I2PService {
	if !im.mu.TryLock() {
		return nil
	}
	defer im.mu.Unlock()
	return im.service
}

// Provider returns the selected provider even while its router is starting.
func (im *I2PManager) Provider() I2PProvider {
	return I2PProvider(im.provider.Load())
}

// Close stops the health monitor and the provider. This runs synchronously
// so the overlay process is fully stopped before a caller goes on to cancel
// the context it passed to NewI2PManager.
func (im *I2PManager) Close() error {
	im.mu.Lock()
	cancel := im.cancel
	im.cancel = nil
	im.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	im.wg.Wait()

	im.mu.Lock()
	defer im.mu.Unlock()
	if im.service != nil {
		err := im.service.Close()
		im.service = nil
		return err
	}
	return nil
}

// monitorI2P is the 30-second health/restart loop for the I2P provider
// (mirrors monitorTor).
func monitorI2P(ctx context.Context, im *I2PManager) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			im.checkHealth()
		}
	}
}

func (im *I2PManager) checkHealth() {
	im.mu.Lock()
	defer im.mu.Unlock()
	svc := im.service
	if svc == nil {
		return
	}
	if err := svc.HealthCheck(context.Background()); err == nil {
		return
	}
	im.log.Warnf("I2P provider unresponsive, restarting...")
	_ = svc.Close()
	im.service = nil
	delay := 5 * time.Second
	for {
		if im.ctx.Err() != nil {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-im.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if err := im.startLocked(); err == nil {
			return
		} else {
			im.log.Warnf("Failed to restart I2P: %v", err)
			if strings.Contains(err.Error(), "DUPLICATED_DEST") {
				delay = 60 * time.Second
			} else {
				delay = min(delay*2, 300*time.Second)
			}
		}
	}
}
