package startup

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/pidfile"
	svcmgr "github.com/webappsgo/redxt/src/svcmgr"
)

func supportsIPv6Listener() bool {
	listener, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		return false
	}
	_ = listener.Close()
	return true
}

type privilegedPortBindError struct {
	Port    int
	Label   string
	Address string
	Err     error
}

func (e *privilegedPortBindError) Error() string {
	return fmt.Sprintf("startup: bind privileged %s listener on %s:%d: %v", e.Label, e.Address, e.Port, e.Err)
}

func (e *privilegedPortBindError) Unwrap() error { return e.Err }

func isPermissionBindError(err error) bool {
	return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

func portPrivilegeError(bindErr *privilegedPortBindError, binaryName string) error {
	if bindErr.Label == "HTTP" || bindErr.Label == "HTTPS" || bindErr.Label == "HTTP/3" {
		return fmt.Errorf("cannot bind to port %d\n\nPort %d requires elevated privileges. Options:\n  1. Install as service (requires admin): sudo %s --service --install\n  2. Use high port (no admin needed): %s --port 8080", bindErr.Port, bindErr.Port, binaryName, binaryName)
	}
	return fmt.Errorf("cannot bind %s port %d\n\nPort %d requires elevated privileges. Install the system service with administrator access: %s --service --install", bindErr.Label, bindErr.Port, bindErr.Port, binaryName)
}

type privilegedListeners struct {
	http    net.Listener
	https   net.Listener
	http3   net.PacketConn
	dnsUDP  net.PacketConn
	dnsTCP  net.Listener
	dot     net.Listener
	doq     net.PacketConn
	tftpUDP net.PacketConn
	dhcpv4  net.PacketConn
	dhcpv6  net.PacketConn
}

func (l *privilegedListeners) close() error {
	var errs []error
	for _, listener := range []interface{ Close() error }{l.http, l.https, l.http3, l.dnsUDP, l.dnsTCP, l.dot, l.doq, l.tftpUDP, l.dhcpv4, l.dhcpv6} {
		if listener != nil {
			if err := listener.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	*l = privilegedListeners{}
	return errors.Join(errs...)
}

func bindPrivilegedListeners(cfg *config.Config) (privilegedListeners, error) {
	var bound privilegedListeners
	bindTCP := func(address string, port int, label string) (net.Listener, error) {
		if port <= 0 || port >= 1024 {
			return nil, nil
		}
		listener, err := net.Listen("tcp", net.JoinHostPort(address, fmt.Sprint(port)))
		if err != nil {
			return nil, &privilegedPortBindError{Port: port, Label: label, Address: address, Err: err}
		}
		return listener, nil
	}
	bindUDP := func(address string, port int, label string) (net.PacketConn, error) {
		if port <= 0 || port >= 1024 {
			return nil, nil
		}
		packetConn, err := net.ListenPacket("udp", net.JoinHostPort(address, fmt.Sprint(port)))
		if err != nil {
			return nil, &privilegedPortBindError{Port: port, Label: label, Address: address, Err: err}
		}
		return packetConn, nil
	}
	bind := func() error {
		var err error
		if bound.http, err = bindTCP(cfg.Server.Listen, cfg.HTTPPort(), "HTTP"); err != nil {
			return err
		}
		if bound.https, err = bindTCP(cfg.Server.Listen, cfg.HTTPSPort(), "HTTPS"); err != nil {
			return err
		}
		if bound.http3, err = bindUDP(cfg.Server.Listen, cfg.HTTPSPort(), "HTTP/3"); err != nil {
			return err
		}
		if cfg.DNS.Enabled {
			if bound.dnsUDP, err = bindUDP(cfg.DNSAddress(), cfg.DNS.Port, "Do53 UDP"); err != nil {
				return err
			}
			if bound.dnsTCP, err = bindTCP(cfg.DNSAddress(), cfg.DNS.Port, "Do53 TCP"); err != nil {
				return err
			}
			if cfg.DNS.DoT.Enabled {
				if bound.dot, err = bindTCP(cfg.DoTAddress(), cfg.DNS.DoT.Port, "DoT"); err != nil {
					return err
				}
			}
			if cfg.DNS.DoQ.Enabled {
				if bound.doq, err = bindUDP(cfg.DoQAddress(), cfg.DNS.DoQ.Port, "DoQ"); err != nil {
					return err
				}
			}
		}
		if cfg.TFTP.Enabled {
			if bound.tftpUDP, err = bindUDP(cfg.TFTPAddress(), cfg.TFTP.Port, "TFTP"); err != nil {
				return err
			}
		}
		if cfg.DHCPv4.Enabled {
			if bound.dhcpv4, err = bindUDP(cfg.DHCPv4Address(), cfg.DHCPv4.Port, "DHCPv4"); err != nil {
				return err
			}
		}
		if cfg.DHCPv6.Enabled {
			if bound.dhcpv6, err = bindUDP(cfg.DHCPv6Address(), cfg.DHCPv6.Port, "DHCPv6"); err != nil {
				return err
			}
		}
		return nil
	}
	if err := bind(); err != nil {
		_ = bound.close()
		return privilegedListeners{}, err
	}
	return bound, nil
}

func classifyHTTPListener(cfg *config.Config, listeners *privilegedListeners) {
	if cfg.HTTPPort() == 0 && cfg.HTTPSPort() > 0 && listeners.http != nil {
		listeners.https = listeners.http
		listeners.http = nil
	}
}

func ensureServiceIdentity(p paths.Paths) (svcmgr.Identity, error) {
	if runtime.GOOS == "windows" || !paths.StartedElevated() {
		return svcmgr.Identity{}, nil
	}
	return svcmgr.EnsureSystemUser(
		runtime.GOOS,
		paths.InternalName(),
		p.Data,
		svcmgr.NewOSIDLookup(),
		svcmgr.NewOSFileLookup(),
		svcmgr.NewExecRunner(),
	)
}

func legacyDarwinServiceAccountName(goos, name string) string {
	if goos != "darwin" || name == "" {
		return ""
	}
	return "_" + strings.ToLower(name)
}

func chownStartupPaths(p paths.Paths, identity svcmgr.Identity, warn func(string, ...any)) error {
	if runtime.GOOS == "windows" || !paths.StartedElevated() {
		return nil
	}
	owned := []string{p.Config, p.Data, p.Cache, p.Logs, p.DB, p.SSL, p.Security}
	if !pidfile.IsContainer() && p.PIDFile != "" {
		owned = append(owned, filepath.Dir(p.PIDFile))
	}
	if err := svcmgr.ChownTree(owned, identity); err != nil {
		return err
	}
	if p.Backup != "" {
		if err := os.Chown(p.Backup, identity.UID, identity.GID); err != nil {
			if warn != nil {
				warn("Backup directory ownership could not be changed for %s: %v", p.Backup, err)
			}
		}
	}
	return nil
}

func prepareAuditLogPermissions(logDir, filename string, identity svcmgr.Identity, groupID int, groupEnabled bool) error {
	mode := os.FileMode(0o600)
	if groupEnabled {
		mode = 0o640
		if err := os.Chown(logDir, -1, groupID); err != nil {
			return fmt.Errorf("startup: set audit log directory group: %w", err)
		}
		if err := os.Chmod(logDir, os.ModeSetgid|0o750); err != nil {
			return fmt.Errorf("startup: set audit log directory permissions: %w", err)
		}
	}
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("startup: prepare audit log: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("startup: close audit log: %w", err)
	}
	fileUID := identity.UID
	fileGID := identity.GID
	if groupEnabled {
		fileGID = groupID
	}
	if err := os.Chown(filename, fileUID, fileGID); err != nil {
		return fmt.Errorf("startup: set audit log ownership: %w", err)
	}
	if err := os.Chmod(filename, mode); err != nil {
		return fmt.Errorf("startup: set audit log permissions: %w", err)
	}
	return nil
}

func (s *Server) verifyBackupDirectory() {
	if s.Paths.Backup == "" {
		s.Log.Errorf("Backup directory is not configured for service user %s (uid=%d gid=%d)", paths.InternalName(), s.serviceIdentity.UID, s.serviceIdentity.GID)
		return
	}
	probe, err := os.CreateTemp(s.Paths.Backup, ".redxt-write-test-")
	if err == nil {
		name := probe.Name()
		err = errors.Join(probe.Close(), os.Remove(name))
	}
	if err == nil {
		return
	}
	info, statErr := os.Stat(s.Paths.Backup)
	owner, mode := "unknown", "unknown"
	if statErr == nil {
		owner = fmt.Sprintf("%v", info.Sys())
		mode = fmt.Sprintf("%04o", info.Mode().Perm())
	}
	s.Log.Errorf("Backup directory %s is not writable by service user %s (uid=%d gid=%d, owner=%s mode=%s): %v", s.Paths.Backup, paths.InternalName(), s.serviceIdentity.UID, s.serviceIdentity.GID, owner, mode, err)
}
