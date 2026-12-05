package startup

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"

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

type privilegedListeners struct {
	http   net.Listener
	https  net.Listener
	dnsUDP net.PacketConn
	dnsTCP net.Listener
	dot    net.Listener
	doq    net.PacketConn
}

func (l *privilegedListeners) close() error {
	var errs []error
	for _, listener := range []interface{ Close() error }{l.http, l.https, l.dnsUDP, l.dnsTCP, l.dot, l.doq} {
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
			return nil, fmt.Errorf("startup: bind privileged %s listener on %s:%d: %w", label, address, port, err)
		}
		return listener, nil
	}
	bindUDP := func(address string, port int, label string) (net.PacketConn, error) {
		if port <= 0 || port >= 1024 {
			return nil, nil
		}
		packetConn, err := net.ListenPacket("udp", net.JoinHostPort(address, fmt.Sprint(port)))
		if err != nil {
			return nil, fmt.Errorf("startup: bind privileged %s listener on %s:%d: %w", label, address, port, err)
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
