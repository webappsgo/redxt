package overlay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
)

func TestResolveI2PDBinary(t *testing.T) {
	cases := []struct {
		name       string
		cfgBinary  string
		existing   map[string]bool
		pathBin    string
		wantBinary string
		wantErr    bool
	}{
		{
			name:       "explicit config path wins",
			cfgBinary:  "/custom/i2pd",
			existing:   map[string]bool{"/custom/i2pd": true, "/usr/bin/i2pd": true},
			wantBinary: "/custom/i2pd",
		},
		{
			name:      "explicit config path missing is an error, no fallback",
			cfgBinary: "/custom/i2pd",
			existing:  map[string]bool{"/usr/bin/i2pd": true},
			wantErr:   true,
		},
		{
			name:       "well-known path found",
			existing:   map[string]bool{"/usr/sbin/i2pd": true},
			wantBinary: "/usr/sbin/i2pd",
		},
		{
			name:       "falls back to $PATH",
			existing:   map[string]bool{},
			pathBin:    "/opt/bin/i2pd",
			wantBinary: "/opt/bin/i2pd",
		},
		{
			name:     "not found anywhere",
			existing: map[string]bool{},
			wantErr:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withFakeBinaryFS(t, tc.existing, tc.pathBin)
			got, err := resolveI2PDBinary(&config.I2P{Binary: tc.cfgBinary})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got binary %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantBinary {
				t.Fatalf("got %q, want %q", got, tc.wantBinary)
			}
		})
	}
}

func baseI2PConfig() *config.I2P {
	return &config.I2P{
		Enabled:          true,
		SAMAddress:       "127.0.0.1:7656",
		VirtualPort:      80,
		InboundLength:    3,
		OutboundLength:   3,
		InboundQuantity:  5,
		OutboundQuantity: 5,
		SignatureType:    7,
	}
}

func fakeSAMDestination() (string, string) {
	raw := make([]byte, 512)
	return i2pBase64.EncodeToString(raw), i2pBase64.EncodeToString(raw[:387])
}

func withFakeI2PDCertificates(t *testing.T, parent string) {
	t.Helper()
	dir := filepath.Join(parent, "i2pd-certificates")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	original := i2pdCertificatePaths
	i2pdCertificatePaths = []string{dir}
	t.Cleanup(func() { i2pdCertificatePaths = original })
}

func TestResolveI2PDCertificatesDirUsesFirstPackagedDirectory(t *testing.T) {
	parent := t.TempDir()
	first := filepath.Join(parent, "first")
	second := filepath.Join(parent, "second")
	if err := os.MkdirAll(second, 0o700); err != nil {
		t.Fatal(err)
	}
	original := i2pdCertificatePaths
	i2pdCertificatePaths = []string{first, second}
	t.Cleanup(func() { i2pdCertificatePaths = original })
	got, err := resolveI2PDCertificatesDir()
	if err != nil || got != second {
		t.Fatalf("resolveI2PDCertificatesDir() = %q, %v; want %q", got, err, second)
	}
}

func TestGetI2PDConfUsesPackagedCertificateDirectory(t *testing.T) {
	got := getI2PDConf(12345, "/logs/i2pd.log", "/usr/share/i2pd/certificates")
	for _, want := range []string{"certsdir = /usr/share/i2pd/certificates", "port = 12345", "notransit = true", "floodfill = false"} {
		if !strings.Contains(got, want) {
			t.Errorf("i2pd.conf omits %q", want)
		}
	}
	for _, forbiddenPort := range []string{"7070", "4444", "4447", "7654"} {
		if strings.Contains(got, "port = "+forbiddenPort) {
			t.Errorf("i2pd.conf enables forbidden service port %s", forbiddenPort)
		}
	}
}

func TestB32AddressKnownAnswer(t *testing.T) {
	dest := make([]byte, 387)
	want := "gem7z2yovuoqqbg3sd5qzb5dhaiit6osezfdo3cbuonanzjsuzaq.b32.i2p"

	got := b32Address(dest)
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if !strings.HasSuffix(got, ".b32.i2p") {
		t.Errorf("missing .b32.i2p suffix: %q", got)
	}
	if strings.ToLower(got) != got {
		t.Errorf("expected lowercase address, got %q", got)
	}
	if strings.Contains(got, "=") {
		t.Errorf("expected unpadded base32, got %q", got)
	}
}

func TestEnsureI2PDirsPermissions(t *testing.T) {
	tmp := t.TempDir()
	p := paths.Paths{Config: filepath.Join(tmp, "config"), Data: filepath.Join(tmp, "data")}

	if err := ensureI2PDirs(p); err != nil {
		t.Fatalf("ensureI2PDirs: %v", err)
	}

	for _, dir := range []string{
		filepath.Join(p.Config, "i2p"),
		filepath.Join(p.Data, "i2p"),
		filepath.Join(p.Data, "i2p", "site"),
	} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Errorf("dir %s has perm %o, want 0700", dir, perm)
		}
	}
}

// pipeConn wraps one end of a net.Pipe so it satisfies net.Conn with the
// deadline methods dialSAM callers rely on (net.Pipe's Conn already does).
func fakeSAMServer(t *testing.T, script func(int, *bufio.Reader, net.Conn)) (addr string, cleanup func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for connectionNumber := 1; connectionNumber <= 10; connectionNumber++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(number int, connection net.Conn) {
				defer func() { _ = connection.Close() }()
				reader := bufio.NewReader(connection)
				script(number, reader, connection)
				_, _ = io.Copy(io.Discard, reader)
			}(connectionNumber, conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestSAMHandshakeAndEepsiteStart(t *testing.T) {
	tmp := t.TempDir()
	keysPath := filepath.Join(tmp, "site-keys.dat")

	// A realistic-length fake public destination so decodeI2PBase64 succeeds.
	fakePriv, fakePub := fakeSAMDestination()
	sessionID := make(chan string, 1)

	addr, cleanup := fakeSAMServer(t, func(connectionNumber int, r *bufio.Reader, w net.Conn) {
		line, _ := r.ReadString('\n')
		if !strings.HasPrefix(line, "HELLO VERSION MIN=3.1 MAX=3.3") {
			t.Errorf("unexpected first line: %q", line)
		}
		_, _ = w.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.1\n"))
		if connectionNumber == 1 {
			line, _ = r.ReadString('\n')
			if !strings.HasPrefix(line, "DEST GENERATE") {
				t.Errorf("expected DEST GENERATE, got %q", line)
			}
			_, _ = w.Write([]byte("DEST REPLY PUB=" + fakePub + " PRIV=" + fakePriv + "\n"))

			line, _ = r.ReadString('\n')
			if !strings.Contains(line, "i2cp.leaseSetEncType=4") {
				t.Errorf("SESSION CREATE omitted lease-set encryption: %q", line)
			}
			_, _ = w.Write([]byte("SESSION STATUS RESULT=DUPLICATED_ID\n"))
			line, _ = r.ReadString('\n')
			id, ok := samField(line, "ID")
			if !ok || !strings.HasSuffix(id, "-1") {
				t.Errorf("duplicate session retry ID = %q, want a suffixed ID", line)
			}
			sessionID <- id
			_, _ = w.Write([]byte("SESSION STATUS RESULT=OK\n"))
			return
		}

		line, _ = r.ReadString('\n')
		wantID := <-sessionID
		if !strings.HasPrefix(line, "STREAM FORWARD ID="+wantID+" PORT=54321 HOST=127.0.0.1 SILENT=true") {
			t.Errorf("expected silent STREAM FORWARD on second socket, got %q", line)
		}
		_, _ = w.Write([]byte("STREAM STATUS RESULT=OK\n"))
	})
	defer cleanup()

	origDial := dialSAM
	dialSAM = func(a string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", addr, timeout)
	}
	t.Cleanup(func() { dialSAM = origDial })

	cfg := baseI2PConfig()
	cfg.SAMAddress = addr
	svc := &I2PService{samAddress: addr}

	got, err := startSAMEepsite(context.Background(), cfg, keysPath, 54321, svc)
	if err != nil {
		t.Fatalf("startSAMEepsite: %v", err)
	}
	if !strings.HasSuffix(got, ".b32.i2p") {
		t.Errorf("expected .b32.i2p address, got %q", got)
	}
	if svc.samConn == nil {
		t.Error("expected samConn to be kept open")
	}
	if svc.forwardConn == nil {
		t.Error("expected forwardConn to be kept open separately")
	}

	if _, err := os.Stat(keysPath); err != nil {
		t.Errorf("expected destination to be persisted: %v", err)
	}

	_ = svc.Close()
}

func TestI2PSAMHealthCheckProbesBridge(t *testing.T) {
	addr, cleanup := fakeSAMServer(t, func(_ int, r *bufio.Reader, w net.Conn) {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Errorf("read SAM probe: %v", err)
			return
		}
		if !strings.HasPrefix(line, "HELLO VERSION MIN=3.1 MAX=3.3") {
			t.Errorf("unexpected SAM probe: %q", line)
		}
		_, _ = w.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.1\n"))
		line, err = r.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "QUIT" {
			t.Errorf("SAM probe QUIT = %q, %v", line, err)
		}
	})
	defer cleanup()

	origDial := dialSAM
	dialSAM = func(_ string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", addr, timeout)
	}
	t.Cleanup(func() { dialSAM = origDial })

	svc := &I2PService{
		provider:    I2PProviderSAM,
		samAddress:  addr,
		samConn:     &net.TCPConn{},
		forwardConn: &net.TCPConn{},
	}
	if err := svc.HealthCheck(context.Background()); err != nil {
		t.Fatalf("HealthCheck() = %v, want healthy SAM bridge", err)
	}
}

func TestI2PSAMHealthCheckRequiresThreeFailedProbes(t *testing.T) {
	origDial := dialSAM
	dialSAM = func(string, time.Duration) (net.Conn, error) {
		return nil, errors.New("unreachable")
	}
	t.Cleanup(func() { dialSAM = origDial })

	svc := &I2PService{
		provider:    I2PProviderSAM,
		samAddress:  "127.0.0.1:7656",
		samConn:     &net.TCPConn{},
		forwardConn: &net.TCPConn{},
	}
	for attempt := 1; attempt <= i2pSAMProbeFailureLimit; attempt++ {
		svc.probeMu.Lock()
		svc.lastProbe = time.Now().Add(-i2pSAMProbeInterval)
		svc.probeMu.Unlock()
		err := svc.HealthCheck(context.Background())
		if attempt < i2pSAMProbeFailureLimit && err != nil {
			t.Fatalf("HealthCheck attempt %d = %v, want grace period", attempt, err)
		}
		if attempt == i2pSAMProbeFailureLimit && err == nil {
			t.Fatal("HealthCheck accepted three failed probes")
		}
	}
}

func TestI2PSAMSessionHealthDetectsClosedControlSockets(t *testing.T) {
	for _, closeForward := range []bool{false, true} {
		control, controlPeer := net.Pipe()
		forward, forwardPeer := net.Pipe()
		svc := &I2PService{samConn: control, forwardConn: forward}
		closed := &svc.controlClosed
		peer := controlPeer
		watched := net.Conn(control)
		if closeForward {
			closed = &svc.forwardClosed
			peer = forwardPeer
			watched = forward
		}
		go watchSAMSocket(watched, closed)
		_ = peer.Close()
		deadline := time.Now().Add(time.Second)
		for !closed.Load() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if err := svc.samSessionHealth(); err == nil {
			t.Fatalf("samSessionHealth() accepted a closed socket (forward=%v)", closeForward)
		}
		_ = control.Close()
		_ = forward.Close()
		_ = controlPeer.Close()
		_ = forwardPeer.Close()
	}
}

func TestLoadOrCreateSAMDestinationReusesPersisted(t *testing.T) {
	tmp := t.TempDir()
	keysPath := filepath.Join(tmp, "site-keys.dat")

	priv, _ := fakeSAMDestination()
	if err := writePersistedSAMDestination(keysPath, priv); err != nil {
		t.Fatalf("writePersistedSAMDestination: %v", err)
	}
	if got, err := os.ReadFile(keysPath); err != nil || string(got) != priv {
		t.Fatalf("persisted key = %q, %v; want the bare PRIV value", got, err)
	}

	dest, err := loadOrCreateSAMDestination(nil, nil, keysPath, 7)
	if err != nil {
		t.Fatalf("loadOrCreateSAMDestination: %v", err)
	}
	if dest.priv != priv {
		t.Errorf("priv mismatch: got %q", dest.priv)
	}
	if len(dest.pub) == 0 {
		t.Error("expected decoded pub bytes")
	}
}

func TestLoadOrCreateSAMDestinationRejectsCorruptPersistedKey(t *testing.T) {
	keysPath := filepath.Join(t.TempDir(), "site-keys.dat")
	if err := os.WriteFile(keysPath, []byte("PRIV=not-a-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateSAMDestination(nil, nil, keysPath, 7); err == nil || !strings.Contains(err.Error(), keysPath) {
		t.Fatalf("corrupt key error = %v, want error naming %s", err, keysPath)
	}
}

func TestSAMInvalidKeyDoesNotRegenerateOrExposePrivateKey(t *testing.T) {
	keysPath := filepath.Join(t.TempDir(), "site-keys.dat")
	priv, _ := fakeSAMDestination()
	if err := writePersistedSAMDestination(keysPath, priv); err != nil {
		t.Fatal(err)
	}
	addr, cleanup := fakeSAMServer(t, func(_ int, reader *bufio.Reader, conn net.Conn) {
		_, _ = reader.ReadString('\n')
		_, _ = conn.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.1\n"))
		command, _ := reader.ReadString('\n')
		if !strings.Contains(command, "SESSION CREATE") || !strings.Contains(command, priv) {
			t.Errorf("SESSION CREATE did not use persisted destination")
		}
		_, _ = conn.Write([]byte("SESSION STATUS RESULT=INVALID_KEY MESSAGE=private-key-rejected\n"))
	})
	defer cleanup()
	origDial := dialSAM
	dialSAM = func(string, time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", addr, 3*time.Second)
	}
	t.Cleanup(func() { dialSAM = origDial })

	svc := &I2PService{samAddress: addr}
	if _, err := startSAMEepsite(context.Background(), baseI2PConfig(), keysPath, 54321, svc); err == nil {
		t.Fatal("startSAMEepsite accepted INVALID_KEY")
	} else if strings.Contains(err.Error(), priv) || strings.Contains(err.Error(), "private-key-rejected") {
		t.Fatalf("SAM error disclosed private response data: %v", err)
	}
	if got, err := os.ReadFile(keysPath); err != nil || string(got) != priv {
		t.Fatalf("invalid key response changed persisted key: %q, %v", got, err)
	}
}

func TestDecodeI2PBase64Alphabet(t *testing.T) {
	// "-" and "~" are the SAM-alphabet substitutes for "+" and "/".
	input := []byte{0xfb, 0xff}
	encoded := i2pBase64.EncodeToString(input)
	if encoded != "-~8" {
		t.Fatalf("I2P base64 = %q, want -~8", encoded)
	}
	decoded, err := decodeI2PBase64(encoded)
	if err != nil {
		t.Fatalf("decode SAM-alphabet string: %v", err)
	}
	if !bytes.Equal(decoded, input) {
		t.Errorf("round trip = %x, want %x", decoded, input)
	}
}

func TestStartDedicatedI2PDisabled(t *testing.T) {
	tmp := t.TempDir()
	p := paths.Paths{Config: filepath.Join(tmp, "config"), Data: filepath.Join(tmp, "data")}
	cfg := baseI2PConfig()
	cfg.Enabled = false

	_, err := startDedicatedI2P(context.Background(), cfg, p, nil)
	if err == nil {
		t.Fatal("expected error when I2P is disabled")
	}
}

func TestStartDedicatedI2PNoProvider(t *testing.T) {
	withFakeBinaryFS(t, map[string]bool{}, "")
	origDial := dialSAM
	dialSAM = func(string, time.Duration) (net.Conn, error) { return nil, errors.New("unreachable") }
	t.Cleanup(func() { dialSAM = origDial })

	tmp := t.TempDir()
	p := paths.Paths{Config: filepath.Join(tmp, "config"), Data: filepath.Join(tmp, "data")}
	cfg := baseI2PConfig()
	if err := os.MkdirAll(filepath.Dir(i2pHostnamePath(p)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(i2pHostnamePath(p), []byte("stale.b32.i2p"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := startDedicatedI2P(context.Background(), cfg, p, nil)
	if err == nil {
		t.Fatal("expected error when neither i2pd nor SAM is available")
	}
	if _, err := os.Stat(i2pHostnamePath(p)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale hostname remains after provider resolution failure: %v", err)
	}
}

func TestStartDedicatedI2PModelA(t *testing.T) {
	withFakeBinaryFS(t, map[string]bool{"/usr/bin/i2pd": true}, "")

	tmp := t.TempDir()
	withFakeI2PDCertificates(t, tmp)
	p := paths.Paths{Config: filepath.Join(tmp, "config"), Data: filepath.Join(tmp, "data")}
	cfg := baseI2PConfig()

	fakePriv, fakePub := fakeSAMDestination()
	samAddr, cleanup := fakeSAMServer(t, func(number int, r *bufio.Reader, w net.Conn) {
		line, err := r.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "HELLO VERSION") {
			t.Errorf("connection %d HELLO = %q, %v", number, line, err)
			return
		}
		_, _ = w.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.1\n"))
		if number == 1 {
			return
		}
		if number == 2 {
			line, _ = r.ReadString('\n')
			if !strings.HasPrefix(line, "DEST GENERATE") {
				t.Errorf("expected DEST GENERATE, got %q", line)
			}
			_, _ = w.Write([]byte("DEST REPLY PUB=" + fakePub + " PRIV=" + fakePriv + "\n"))
			line, _ = r.ReadString('\n')
			if !strings.HasPrefix(line, "SESSION CREATE") {
				t.Errorf("expected SESSION CREATE, got %q", line)
			}
			_, _ = w.Write([]byte("SESSION STATUS RESULT=OK\n"))
			return
		}
		line, _ = r.ReadString('\n')
		if !strings.HasPrefix(line, "STREAM FORWARD ID=site-") || !strings.Contains(line, "SILENT=true") {
			t.Errorf("unexpected forwarding command %q", line)
		}
		_, _ = w.Write([]byte("STREAM STATUS RESULT=OK\n"))
	})
	defer cleanup()
	origDial := dialSAM
	dialSAM = func(string, time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", samAddr, 3*time.Second)
	}
	t.Cleanup(func() { dialSAM = origDial })

	origStart := startI2PDProcess
	startI2PDProcess = func(ctx context.Context, binary string, args []string) (*exec.Cmd, error) {
		if binary != "/usr/bin/i2pd" {
			t.Errorf("unexpected binary %q", binary)
		}
		if len(args) == 0 || args[0] != "--conf" {
			t.Errorf("i2pd arguments = %q, want isolated config", args)
		}
		cmd := exec.CommandContext(ctx, "sleep", "60")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return cmd, nil
	}
	t.Cleanup(func() { startI2PDProcess = origStart })

	svc, err := startDedicatedI2P(context.Background(), cfg, p, nil)
	if err != nil {
		t.Fatalf("startDedicatedI2P: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	if svc.Provider() != I2PProviderI2PD {
		t.Errorf("expected I2PProviderI2PD, got %v", svc.Provider())
	}
	if !strings.HasSuffix(svc.EepsiteAddress(), ".b32.i2p") {
		t.Errorf("expected .b32.i2p address, got %q", svc.EepsiteAddress())
	}

	tunnelsPath := filepath.Join(p.Config, "i2p", "tunnels.conf")
	if contents, err := os.ReadFile(tunnelsPath); err != nil || len(contents) != 0 {
		t.Errorf("tunnels.conf = %q, %v; want empty file", contents, err)
	}
	if entries, err := os.ReadDir(filepath.Join(p.Config, "i2p", "tunnels.d")); err != nil || len(entries) != 0 {
		t.Errorf("tunnels.d entries = %v, %v; want empty directory", entries, err)
	}
	if _, err := os.Stat(filepath.Join(p.Data, "i2p", "site", "site-keys.dat")); err != nil {
		t.Errorf("SAM session did not persist destination: %v", err)
	}
	hostnamePath := i2pHostnamePath(p)
	if contents, err := os.ReadFile(hostnamePath); err != nil || string(contents) != svc.EepsiteAddress() {
		t.Errorf("hostname = %q, %v; want %q", contents, err, svc.EepsiteAddress())
	}
	if info, err := os.Stat(hostnamePath); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("hostname permissions = %v, %v; want 0644", info, err)
	}
	configBytes, err := os.ReadFile(filepath.Join(p.Config, "i2p", "i2pd.conf"))
	if err != nil {
		t.Fatalf("read generated i2pd.conf: %v", err)
	}
	if !strings.Contains(string(configBytes), "certsdir = "+i2pdCertificatePaths[0]) {
		t.Errorf("generated i2pd.conf omitted the packaged certificate directory: %s", configBytes)
	}
}

func TestStartDedicatedI2PModelB(t *testing.T) {
	withFakeBinaryFS(t, map[string]bool{}, "")

	tmp := t.TempDir()
	p := paths.Paths{Config: filepath.Join(tmp, "config"), Data: filepath.Join(tmp, "data")}
	fakePriv, fakePub := fakeSAMDestination()
	address, cleanup := fakeSAMServer(t, func(number int, reader *bufio.Reader, connection net.Conn) {
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "HELLO VERSION MIN=3.1 MAX=3.3") {
			t.Errorf("connection %d HELLO = %q, %v", number, line, err)
			return
		}
		_, _ = connection.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.1\n"))
		if number == 1 {
			line, err = reader.ReadString('\n')
			if err != nil || line != "QUIT\n" {
				t.Errorf("probe QUIT = %q, %v", line, err)
			}
			return
		}
		if number == 2 {
			line, err = reader.ReadString('\n')
			if err != nil || !strings.HasPrefix(line, "DEST GENERATE SIGNATURE_TYPE=") {
				t.Errorf("destination command = %q, %v", line, err)
				return
			}
			_, _ = connection.Write([]byte("DEST REPLY PUB=" + fakePub + " PRIV=" + fakePriv + "\n"))
			line, err = reader.ReadString('\n')
			if err != nil || !strings.HasPrefix(line, "SESSION CREATE STYLE=STREAM") || !strings.Contains(line, "DESTINATION="+fakePriv) {
				t.Errorf("session command = %q, %v", line, err)
				return
			}
			_, _ = connection.Write([]byte("SESSION STATUS RESULT=OK\n"))
			return
		}
		line, err = reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "STREAM FORWARD ID=site-") || !strings.Contains(line, "SILENT=true") {
			t.Errorf("forward command = %q, %v", line, err)
			return
		}
		_, _ = connection.Write([]byte("STREAM STATUS RESULT=OK\n"))
	})
	defer cleanup()
	originalDial := dialSAM
	dialSAM = func(string, time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", address, 3*time.Second)
	}
	t.Cleanup(func() { dialSAM = originalDial })

	cfg := baseI2PConfig()
	cfg.Binary = filepath.Join(tmp, "missing-i2pd")
	cfg.SAMAddress = address
	svc, err := startDedicatedI2P(context.Background(), cfg, p, nil)
	if err != nil {
		t.Fatalf("startDedicatedI2P Model B: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	if svc.Provider() != I2PProviderSAM {
		t.Fatalf("Provider() = %q, want sam", svc.Provider())
	}
	if svc.EepsiteAddress() == "" || !strings.HasSuffix(svc.EepsiteAddress(), ".b32.i2p") {
		t.Fatalf("EepsiteAddress() = %q, want .b32.i2p address", svc.EepsiteAddress())
	}
	keyPath := filepath.Join(p.Data, "i2p", "site", "site-keys.dat")
	if got, err := os.ReadFile(keyPath); err != nil || string(got) != fakePriv {
		t.Fatalf("persisted destination = %q, %v", got, err)
	}
	if svc.i2pd != nil {
		t.Fatal("Model B unexpectedly started an i2pd process")
	}
}

func TestNewI2PBackendListenerIsPlain(t *testing.T) {
	ln, err := NewI2PBackendListener(0)
	if err != nil {
		t.Fatalf("NewI2PBackendListener: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// A plain net.Listener from net.Listen, not wrapped with proxyproto.
	if _, ok := ln.(*net.TCPListener); !ok {
		t.Errorf("expected *net.TCPListener, got %T", ln)
	}
}

func TestI2PManagerUpdateConfigDisablingStopsService(t *testing.T) {
	withFakeBinaryFS(t, map[string]bool{"/usr/bin/i2pd": true}, "")
	tmp := t.TempDir()
	withFakeI2PDCertificates(t, tmp)
	p := paths.Paths{Config: filepath.Join(tmp, "config"), Data: filepath.Join(tmp, "data")}
	cfg := baseI2PConfig()

	fakePriv, fakePub := fakeSAMDestination()
	samAddr, cleanup := fakeSAMServer(t, func(number int, r *bufio.Reader, w net.Conn) {
		line, _ := r.ReadString('\n')
		if strings.HasPrefix(line, "HELLO VERSION") {
			_, _ = w.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.1\n"))
		}
		if number == 1 || number == 4 {
			return
		}
		line, _ = r.ReadString('\n')
		if number == 2 {
			if !strings.HasPrefix(line, "DEST GENERATE") {
				t.Errorf("expected DEST GENERATE, got %q", line)
			}
			_, _ = w.Write([]byte("DEST REPLY PUB=" + fakePub + " PRIV=" + fakePriv + "\n"))
			line, _ = r.ReadString('\n')
		}
		if number == 2 || number == 5 {
			if !strings.HasPrefix(line, "SESSION CREATE") {
				t.Errorf("expected SESSION CREATE, got %q", line)
			}
			_, _ = w.Write([]byte("SESSION STATUS RESULT=OK\n"))
			return
		}
		if !strings.HasPrefix(line, "STREAM FORWARD") {
			t.Errorf("expected STREAM FORWARD, got %q", line)
		}
		_, _ = w.Write([]byte("STREAM STATUS RESULT=OK\n"))
	})
	defer cleanup()
	origDial := dialSAM
	dialSAM = func(string, time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", samAddr, 3*time.Second)
	}
	t.Cleanup(func() { dialSAM = origDial })

	origStart := startI2PDProcess
	startI2PDProcess = func(ctx context.Context, binary string, args []string) (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, "sleep", "60")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return cmd, nil
	}
	t.Cleanup(func() { startI2PDProcess = origStart })

	im := NewI2PManager(context.Background(), cfg, p, nil)
	readyCalls := 0
	im.SetOnReady(func(service *I2PService) error {
		if service == nil {
			t.Fatal("ready callback received nil service")
		}
		readyCalls++
		return nil
	})
	if err := im.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if readyCalls != 1 {
		t.Fatalf("ready callback called %d times, want once", readyCalls)
	}
	if got := im.Provider(); got != I2PProviderI2PD {
		t.Fatalf("Provider() = %q, want i2pd while running", got.String())
	}
	if im.Service() == nil {
		t.Fatal("expected a running service")
	}
	if err := im.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if readyCalls != 2 {
		t.Fatalf("ready callback called %d times after restart, want twice", readyCalls)
	}

	disabled := baseI2PConfig()
	disabled.Enabled = false
	if err := im.UpdateConfig(disabled); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if im.Service() != nil {
		t.Error("expected service to be nil after disabling I2P")
	}
	if got := im.Provider(); got != I2PProviderNone {
		t.Errorf("Provider() after disabling = %q, want none", got.String())
	}

	if err := im.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestI2PManagerReportsProviderWhenBootstrapFails(t *testing.T) {
	originalDelays := i2pStartupRetryDelays
	i2pStartupRetryDelays = []time.Duration{0, 0, 0}
	t.Cleanup(func() { i2pStartupRetryDelays = originalDelays })
	withFakeBinaryFS(t, map[string]bool{"/usr/bin/i2pd": true}, "")
	tmp := t.TempDir()
	withFakeI2PDCertificates(t, tmp)
	p := paths.Paths{Config: filepath.Join(tmp, "config"), Data: filepath.Join(tmp, "data")}
	cfg := baseI2PConfig()

	origStart := startI2PDProcess
	startI2PDProcess = func(context.Context, string, []string) (*exec.Cmd, error) {
		return nil, errors.New("i2pd failed to start")
	}
	t.Cleanup(func() { startI2PDProcess = origStart })

	im := NewI2PManager(context.Background(), cfg, p, nil)
	if err := im.Start(); err == nil {
		t.Fatal("Start() error = nil, want i2pd startup failure")
	}
	if got := im.Provider(); got != I2PProviderI2PD {
		t.Fatalf("Provider() after bootstrap failure = %q, want i2pd", got.String())
	}
}

func TestI2PStartupRetrySchedule(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		provider I2PProvider
		want     []time.Duration
	}{
		{name: "child exit fails immediately", err: errors.New("i2pd exited"), provider: I2PProviderI2PD},
		{name: "SAM readiness retries", err: errI2PSAMNotReady, provider: I2PProviderI2PD, want: []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}},
		{name: "session timeout recreates once before startup policy", err: errI2PSessionTimeout, provider: I2PProviderI2PD, want: []time.Duration{0, 30 * time.Second, 60 * time.Second, 120 * time.Second}},
		{name: "external SAM session timeout retries once", err: errI2PSessionTimeout, provider: I2PProviderSAM, want: []time.Duration{0}},
		{name: "duplicate destination backs off", err: errors.New("SESSION CREATE failed: DUPLICATED_DEST"), provider: I2PProviderSAM, want: []time.Duration{60 * time.Second}},
		{name: "disabled provider does not retry", err: errors.New("failure"), provider: I2PProviderNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := i2pStartupRetrySchedule(tc.err, tc.provider)
			if len(got) != len(tc.want) {
				t.Fatalf("retry schedule = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("retry schedule = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestReapStaleI2PDPreservesUnrelatedProcess(t *testing.T) {
	pidPath := filepath.Join(t.TempDir(), "i2pd.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reapStaleI2PD(pidPath, "/usr/bin/i2pd", "/tmp/app/i2p/i2pd.conf", "/tmp/app/i2p"); err != nil {
		t.Fatalf("reapStaleI2PD: %v", err)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("stale PID file remains: %v", err)
	}
	if _, err := os.FindProcess(os.Getpid()); err != nil {
		t.Fatalf("current test process unavailable: %v", err)
	}
}

func TestIsManagedI2PDCommandMatchesQuotedPaths(t *testing.T) {
	command := []byte(`i2pd.exe --conf "C:\ProgramData\redxt\i2p\i2pd.conf" --datadir "C:\ProgramData\redxt\i2p" --pidfile "C:\ProgramData\redxt\i2p\i2pd.pid"`)
	if !isManagedI2PDCommand(command, `C:\Program Files\i2pd\i2pd.exe`, `C:\ProgramData\redxt\i2p\i2pd.conf`, `C:\ProgramData\redxt\i2p`, `C:\ProgramData\redxt\i2p\i2pd.pid`) {
		t.Fatal("quoted managed i2pd command was not recognized")
	}
}

func TestSAMEepsiteAcceptsSixtySecondSessionBuild(t *testing.T) {
	fakePriv, fakePub := fakeSAMDestination()
	address, cleanup := fakeSAMServer(t, func(number int, reader *bufio.Reader, connection net.Conn) {
		line, _ := reader.ReadString('\n')
		if !strings.HasPrefix(line, "HELLO VERSION") {
			t.Errorf("connection %d first command = %q, want HELLO", number, line)
			return
		}
		_, _ = connection.Write([]byte("HELLO REPLY RESULT=OK VERSION=3.1\n"))
		if number == 1 {
			line, _ = reader.ReadString('\n')
			if !strings.HasPrefix(line, "DEST GENERATE") {
				t.Errorf("destination command = %q, want DEST GENERATE", line)
				return
			}
			_, _ = connection.Write([]byte("DEST REPLY PUB=" + fakePub + " PRIV=" + fakePriv + "\n"))
			line, _ = reader.ReadString('\n')
			if !strings.HasPrefix(line, "SESSION CREATE") {
				t.Errorf("session command = %q, want SESSION CREATE", line)
				return
			}
			time.Sleep(60 * time.Second)
			_, _ = connection.Write([]byte("SESSION STATUS RESULT=OK\n"))
			return
		}
		line, _ = reader.ReadString('\n')
		if !strings.Contains(line, "STREAM FORWARD") || !strings.Contains(line, "SILENT=true") {
			t.Errorf("forward command = %q, want silent STREAM FORWARD", line)
			return
		}
		_, _ = connection.Write([]byte("STREAM STATUS RESULT=OK\n"))
	})
	defer cleanup()
	originalDial := dialSAM
	dialSAM = func(string, time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", address, 3*time.Second)
	}
	t.Cleanup(func() { dialSAM = originalDial })

	started := time.Now()
	service := &I2PService{provider: I2PProviderSAM, samAddress: address}
	got, err := startSAMEepsite(context.Background(), baseI2PConfig(), filepath.Join(t.TempDir(), "site-keys.dat"), 12345, service)
	if err != nil {
		t.Fatalf("startSAMEepsite after slow session build: %v", err)
	}
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Errorf("close I2P service: %v", err)
		}
	})
	if time.Since(started) < 60*time.Second {
		t.Fatalf("session completed too early after %s", time.Since(started))
	}
	if got == "" {
		t.Fatal("startSAMEepsite returned an empty address")
	}
}
