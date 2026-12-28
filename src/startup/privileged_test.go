package startup

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	service "github.com/webappsgo/redxt/src/svcmgr"
)

func TestBindPrivilegedListenersHandsOffHTTPAndDNS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("binding a privileged test port requires root")
	}
	port := availablePrivilegedTCPPort(t)
	cfg := config.DefaultConfig()
	cfg.Server.Listen = "127.0.0.1"
	cfg.Server.Port = port
	cfg.Server.SSL.Enabled = false
	cfg.Server.SSL.Port = 0
	cfg.DNS.Enabled = true
	cfg.DNS.Address = "127.0.0.1"
	cfg.DNS.Port = port

	listeners, err := bindPrivilegedListeners(cfg)
	if err == nil {
		_ = listeners.close()
		t.Fatal("expected a TCP bind conflict between HTTP and Do53")
	}
	if listeners.http != nil || listeners.dnsUDP != nil || listeners.dnsTCP != nil {
		t.Fatalf("failed bind returned open listeners: %#v", listeners)
	}
	probe, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("TCP listener remained open after bind failure: %v", err)
	}
	_ = probe.Close()
	packet, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("UDP listener remained open after bind failure: %v", err)
	}
	_ = packet.Close()
}

func TestLegacyDarwinServiceAccountName(t *testing.T) {
	for _, test := range []struct {
		goos string
		name string
		want string
	}{
		{goos: "darwin", name: "RedXT", want: "_redxt"},
		{goos: "linux", name: "redxt", want: ""},
		{goos: "darwin", name: "", want: ""},
	} {
		if got := legacyDarwinServiceAccountName(test.goos, test.name); got != test.want {
			t.Errorf("legacyDarwinServiceAccountName(%q, %q) = %q, want %q", test.goos, test.name, got, test.want)
		}
	}
}

func TestBindPrivilegedListenersBindsDHCPFamilies(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("binding privileged DHCP ports requires root")
	}
	v4Port := availablePrivilegedTCPPort(t)
	v4Reservation, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(v4Port)))
	if err != nil {
		t.Fatal(err)
	}
	v6Port := availablePrivilegedTCPPort(t)
	if err := v4Reservation.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.Port = 8080
	cfg.Server.SSL.Enabled = false
	cfg.Server.SSL.Port = 0
	cfg.DNS.Enabled = false
	cfg.TFTP.Enabled = false
	cfg.DHCPv4 = config.DHCP{Enabled: true, Address: "127.0.0.1", Port: v4Port}
	cfg.DHCPv6 = config.DHCP{Enabled: true, Address: "::1", Port: v6Port}
	listeners, err := bindPrivilegedListeners(cfg)
	if err != nil {
		t.Fatalf("bind DHCP sockets before privilege drop: %v", err)
	}
	defer func() { _ = listeners.close() }()
	if listeners.dhcpv4 == nil || listeners.dhcpv6 == nil {
		t.Fatalf("DHCP sockets were not prebound: v4=%v v6=%v", listeners.dhcpv4, listeners.dhcpv6)
	}
}

func TestBindPrivilegedListenersBindsHTTP3AlongsideHTTPS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("binding a privileged test port requires root")
	}
	port := availablePrivilegedTCPPort(t)
	cfg := config.DefaultConfig()
	cfg.Server.Listen = "127.0.0.1"
	cfg.Server.Port = port
	cfg.Server.SSL.Enabled = true
	cfg.Server.SSL.Port = 0
	cfg.DNS.Enabled = false
	listeners, err := bindPrivilegedListeners(cfg)
	if err != nil {
		t.Fatalf("bind HTTPS and HTTP/3 sockets before privilege drop: %v", err)
	}
	defer func() { _ = listeners.close() }()
	if listeners.https == nil || listeners.http3 == nil {
		t.Fatalf("HTTPS or HTTP/3 socket was not prebound: https=%v http3=%v", listeners.https, listeners.http3)
	}
}

func TestPrepareAuditLogPermissions(t *testing.T) {
	for _, test := range []struct {
		name        string
		groupID     int
		groupOn     bool
		wantDirMode os.FileMode
		wantLogMode os.FileMode
	}{
		{name: "group readable", groupID: os.Getgid(), groupOn: true, wantDirMode: os.ModeSetgid | 0o750, wantLogMode: 0o640},
		{name: "private", wantDirMode: 0o755, wantLogMode: 0o600},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(dir, "audit.log")
			if err := os.WriteFile(logPath, []byte("entry\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			identity := service.Identity{UID: os.Getuid(), GID: os.Getgid()}
			if err := prepareAuditLogPermissions(dir, logPath, identity, test.groupID, test.groupOn); err != nil {
				t.Fatalf("prepareAuditLogPermissions: %v", err)
			}
			assertMode(t, dir, test.wantDirMode)
			assertMode(t, logPath, test.wantLogMode)
		})
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm() | info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky); got != want {
		t.Errorf("%s mode = %04o, want %04o", path, got, want)
	}
}

func availablePrivilegedTCPPort(t *testing.T) int {
	t.Helper()
	for port := 1023; port > 0; port-- {
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		packet, packetErr := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		_ = listener.Close()
		if packetErr == nil {
			_ = packet.Close()
			return port
		}
	}
	t.Fatal("no available privileged TCP port")
	return 0
}

func TestPrivilegedPortBindFailureOnlyEscalatesForPermissionErrors(t *testing.T) {
	if !isPermissionBindError(&net.OpError{Op: "listen", Net: "tcp", Err: syscall.EACCES}) {
		t.Fatal("permission denied bind should request escalation")
	}
	if isPermissionBindError(&net.OpError{Op: "listen", Net: "tcp", Err: syscall.EADDRINUSE}) {
		t.Fatal("port conflict must not request escalation")
	}
}

func TestPortPrivilegeErrorPreservesProtocolAndOptions(t *testing.T) {
	httpErr := portPrivilegeError(&privilegedPortBindError{Port: 80, Label: "HTTP"}, "redxt")
	if got := httpErr.Error(); !strings.Contains(got, "cannot bind to port 80") || !strings.Contains(got, "redxt --port 8080") {
		t.Fatalf("HTTP privilege error = %q", got)
	}
	dnsErr := portPrivilegeError(&privilegedPortBindError{Port: 53, Label: "Do53 UDP"}, "redxt")
	if got := dnsErr.Error(); !strings.Contains(got, "Do53 UDP port 53") || strings.Contains(got, "--port 8080") {
		t.Fatalf("raw DNS privilege error = %q", got)
	}
}
