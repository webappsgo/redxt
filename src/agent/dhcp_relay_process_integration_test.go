package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/startup"
)

func TestAgentRelayKeepsDHCPv4LeaseAcrossSeparateServerProcesses(t *testing.T) {
	iface, interfaceAddress := liveDHCPRelayIPv4Interface(t)
	prefix := netip.MustParsePrefix(iface.Subnet)
	if prefix.Bits() > 30 {
		t.Skipf("interface subnet %s is too small for a DHCP pool", prefix)
	}
	poolStart, poolEnd, ok := dhcpRelayTestPool(prefix, interfaceAddress)
	if !ok {
		t.Skipf("interface subnet %s has no usable test DHCP pool", prefix)
	}
	preflight := listenDHCPRelayTestPrimary(t, "127.0.0.1")
	_ = preflight.Close()

	dir := projectScopedDHCPProcessTempDir(t)
	serverDB, usersDB, scopeID := openDHCPRelayTestDatabases(t, dir, iface, interfaceAddress, prefix, poolStart, poolEnd)
	if err := usersDB.Close(); err != nil {
		t.Fatalf("close setup users database: %v", err)
	}
	if err := serverDB.Close(); err != nil {
		t.Fatalf("close setup server database: %v", err)
	}

	startDHCPv4ResponderProcess(t, dir, "127.0.0.1")
	startDHCPv4ResponderProcess(t, dir, "127.0.0.2")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relayConn, err := net.ListenPacket("udp4", net.JoinHostPort(interfaceAddress.String(), strconv.Itoa(dhcpv4.DHCPServerPort)))
	if err != nil {
		t.Skipf("bind agent DHCP relay on %s:%d: %v", interfaceAddress, dhcpv4.DHCPServerPort, err)
	}
	assignment := DHCPRelayAssignment{
		ScopeID: scopeID, Family: "ipv4", Subnet: prefix.Masked().String(), SiteID: "integration-site", InterfaceName: iface.Name,
	}
	listener, err := startAgentDHCPRelayListener(ctx, relayConn, nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: dhcpv4.DHCPServerPort}, nil,
		"relay-agent", nil, nil)
	if err != nil {
		_ = relayConn.Close()
		t.Fatalf("start agent relay listener: %v", err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close agent relay listener: %v", err)
		}
	}()
	applySignedDHCPRelayAssignment(t, listener, assignment)

	client, err := net.ListenUDP("udp4", &net.UDPAddr{Port: dhcpv4.DHCPClientPort})
	if err != nil {
		t.Skipf("bind isolated DHCP client on port %d: %v", dhcpv4.DHCPClientPort, err)
	}
	defer func() { _ = client.Close() }()
	if err := client.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatalf("set DHCP process integration client deadline: %v", err)
	}
	relayAddress := relayConn.LocalAddr().(*net.UDPAddr)
	clientHardwareAddress := []byte{2, 4, 6, 8, 10, 12}
	discover := dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, XID: 201, Flags: dhcpv4.BroadcastFlag,
		CHAddr:  clientHardwareAddress,
		Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}},
	}
	if err := sendDHCPRelayClientPacket(client, relayAddress, discover); err != nil {
		t.Fatalf("send DHCPDISCOVER through relay to process A: %v", err)
	}
	offer := receiveDHCPRelayClientPacket(t, client)
	if messageType, err := offer.MessageType(); err != nil || messageType != dhcpv4.MessageOffer || !offer.YIAddr.Equal(net.ParseIP(poolStart)) {
		t.Fatalf("process A DHCP offer = %#v, error %v", offer, err)
	}

	if err := listener.SetUpstreams(&net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: dhcpv4.DHCPServerPort}, nil); err != nil {
		t.Fatalf("switch relay to process B: %v", err)
	}
	request := dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, XID: 202, Flags: dhcpv4.BroadcastFlag,
		CHAddr: clientHardwareAddress,
		Options: map[byte][]byte{
			dhcpv4.OptionMessageType:      {dhcpv4.MessageRequest},
			dhcpv4.OptionRequestedAddress: append([]byte(nil), offer.YIAddr.To4()...),
			dhcpv4.OptionServerIdentifier: net.ParseIP("192.0.2.1").To4(),
		},
	}
	if err := sendDHCPRelayClientPacket(client, relayAddress, request); err != nil {
		t.Fatalf("send DHCPREQUEST through relay to process B: %v", err)
	}
	ack := receiveDHCPRelayClientPacket(t, client)
	if messageType, err := ack.MessageType(); err != nil || messageType != dhcpv4.MessageAck || !ack.YIAddr.Equal(offer.YIAddr) {
		t.Fatalf("process B DHCP ACK = %#v, error %v", ack, err)
	}

	verifyDB, err := database.Open(config.Database{Type: database.DriverSQLite}, dir, database.UsersDBFile, "users-verifier")
	if err != nil {
		t.Fatalf("open shared users database verifier: %v", err)
	}
	defer func() { _ = verifyDB.Close() }()
	active, total, err := store.New(verifyDB).ListOrgDHCPLeases(context.Background(), 1, scopeID, "active", 10, 0)
	if err != nil || total != 1 || len(active) != 1 || active[0].Address != poolStart {
		t.Fatalf("process B did not persist the shared active lease: leases=%+v total=%d err=%v", active, total, err)
	}
}

func TestDHCPv4ResponderProcessHelper(t *testing.T) {
	if os.Getenv("REDXT_DHCPV4_PROCESS_HELPER") != "1" {
		return
	}
	dir := os.Getenv("REDXT_DHCPV4_DATABASE_DIR")
	bindAddress := os.Getenv("REDXT_DHCPV4_BIND_ADDRESS")
	readyFile := os.Getenv("REDXT_DHCPV4_READY_FILE")
	serverDB, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, dir)
	if err != nil {
		t.Fatalf("open process server database: %v", err)
	}
	defer func() { _ = serverDB.Close() }()
	usersDB, err := database.Open(config.Database{Type: database.DriverSQLite}, dir, database.UsersDBFile, "users-process")
	if err != nil {
		t.Fatalf("open process users database: %v", err)
	}
	defer func() { _ = usersDB.Close() }()
	policy, err := service.New(service.Options{Store: store.New(usersDB), ServerDB: serverDB, Config: config.DefaultConfig()})
	if err != nil {
		t.Fatalf("create process DHCP service policy: %v", err)
	}
	listener, err := net.ListenPacket("udp4", net.JoinHostPort(bindAddress, strconv.Itoa(dhcpv4.DHCPServerPort)))
	if err != nil {
		t.Fatalf("bind process DHCPv4 responder: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	server, err := dhcpv4.Start(ctx, listener, &dhcpv4.Server{
		Handler: policy.OrgDHCPv4PacketHandler(startup.NewOrgDHCPv4RelayResolver(
			serverDB, usersDB, netip.MustParseAddr("192.0.2.1"), 3600)),
	})
	if err != nil {
		cancel()
		_ = listener.Close()
		t.Fatalf("start process DHCPv4 responder: %v", err)
	}
	if err := os.WriteFile(readyFile, []byte("ready\n"), 0o600); err != nil {
		_ = server.Shutdown()
		cancel()
		t.Fatalf("write process readiness file: %v", err)
	}
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	if err := server.Shutdown(); err != nil {
		t.Fatalf("stop process DHCPv4 responder: %v", err)
	}
	cancel()
}

type dhcpv4ResponderProcess struct {
	stdin   io.WriteCloser
	cmd     *exec.Cmd
	stdout  bytes.Buffer
	stderr  bytes.Buffer
	done    chan struct{}
	waitErr error
}

func startDHCPv4ResponderProcess(t *testing.T, dir, bindAddress string) {
	t.Helper()
	readyFile := filepath.Join(dir, "ready-"+strings.ReplaceAll(bindAddress, ".", "-"))
	cmd := exec.Command(os.Args[0], "-test.run=^TestDHCPv4ResponderProcessHelper$")
	cmd.Env = append(os.Environ(),
		"REDXT_DHCPV4_PROCESS_HELPER=1",
		"REDXT_DHCPV4_DATABASE_DIR="+dir,
		"REDXT_DHCPV4_BIND_ADDRESS="+bindAddress,
		"REDXT_DHCPV4_READY_FILE="+readyFile,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("open process stdin: %v", err)
	}
	process := &dhcpv4ResponderProcess{stdin: stdin, cmd: cmd, done: make(chan struct{})}
	cmd.Stdout = &process.stdout
	cmd.Stderr = &process.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start independent DHCP server %s: %v", bindAddress, err)
	}
	go func() {
		process.waitErr = cmd.Wait()
		close(process.done)
	}()
	t.Cleanup(func() {
		_, _ = process.stdin.Write([]byte("stop\n"))
		_ = process.stdin.Close()
		select {
		case <-process.done:
		case <-time.After(3 * time.Second):
			_ = process.cmd.Process.Kill()
			<-process.done
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			return
		}
		select {
		case <-process.done:
			t.Fatalf("independent DHCP server %s exited before readiness: %v; stdout: %s; stderr: %s", bindAddress, process.waitErr, process.stdout.String(), process.stderr.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	_ = process.cmd.Process.Kill()
	<-process.done
	t.Fatalf("independent DHCP server %s did not become ready; stdout: %s; stderr: %s", bindAddress, process.stdout.String(), process.stderr.String())
}

func projectScopedDHCPProcessTempDir(t *testing.T) string {
	t.Helper()
	tmpRoot := os.Getenv("TMPDIR")
	if tmpRoot == "" {
		home := os.Getenv("HOME")
		if home == "" {
			t.Fatal("HOME is required when TMPDIR is unset")
		}
		tmpRoot = filepath.Join(home, ".local", "tmp")
	}
	runsDir := filepath.Join(tmpRoot, paths.ProjectOrg(), paths.InternalName(), "runs")
	if err := os.MkdirAll(runsDir, 0o755); err != nil {
		t.Fatalf("create project-scoped test temp root: %v", err)
	}
	dir, err := os.MkdirTemp(runsDir, paths.InternalName()+"-")
	if err != nil {
		t.Fatalf("create project-scoped test temp dir: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove project-scoped test temp dir: %v", err)
		}
	})
	return dir
}
