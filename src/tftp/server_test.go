package tftp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type catalogOpenFunc func(context.Context, string) (*os.File, error)

func (open catalogOpenFunc) OpenCatalogAsset(ctx context.Context, name string) (*os.File, error) {
	return open(ctx, name)
}

func TestServerTransfersPublishedAssetWithNegotiatedOptions(t *testing.T) {
	rootPath := t.TempDir()
	assetRoot, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = assetRoot.Close() })
	if err := os.Mkdir(filepath.Join(rootPath, "boot"), 0o700); err != nil {
		t.Fatal(err)
	}
	want := []byte("PXE loader")
	if err := os.WriteFile(filepath.Join(rootPath, "boot", "loader.efi"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	request := encodeRequest(requestRead, "boot/loader.efi", "octet", []Option{
		{Name: "blksize", Value: "1024"},
		{Name: "tsize", Value: "0"},
		{Name: "windowsize", Value: "4"},
	})
	transfer := startTFTPTestServer(t, Server{Assets: assetRoot, Policy: SourcePolicy{all: true}, Timeout: time.Second})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(request, transfer); err != nil {
		t.Fatal(err)
	}
	packet, addr := readTFTPTestPacket(t, client)
	if len(packet) < 2 || binary.BigEndian.Uint16(packet[:2]) != optionAckOpcode {
		t.Fatalf("first server packet = %v, want OACK", packet)
	}
	if string(packet[2:]) != "blksize\x001024\x00tsize\x0010\x00windowsize\x004\x00" {
		t.Fatalf("OACK options = %q", packet[2:])
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 0}, addr); err != nil {
		t.Fatal(err)
	}
	packet, addr = readTFTPTestPacket(t, client)
	if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || binary.BigEndian.Uint16(packet[2:4]) != 1 {
		t.Fatalf("data packet = %v, want DATA block 1", packet)
	}
	if string(packet[4:]) != string(want) {
		t.Fatalf("data = %q, want %q", packet[4:], want)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 1}, addr); err != nil {
		t.Fatal(err)
	}
}

func TestServerAcceptsRFC2347RequestLargerThan512Bytes(t *testing.T) {
	rootPath := t.TempDir()
	assetRoot, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = assetRoot.Close() })
	want := []byte("boot")
	if err := os.WriteFile(filepath.Join(rootPath, "loader"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	options := make([]Option, 32)
	for index := range options {
		options[index] = Option{Name: fmt.Sprintf("x%d", index), Value: strings.Repeat("v", 32)}
	}
	request := encodeRequest(requestRead, "loader", "octet", options)
	if len(request) <= 512 {
		t.Fatalf("request size = %d; test must exceed 512 bytes", len(request))
	}
	transfer := startTFTPTestServer(t, Server{Assets: assetRoot, Policy: SourcePolicy{all: true}, Timeout: time.Second})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(request, transfer); err != nil {
		t.Fatal(err)
	}
	packet, _ := readTFTPTestPacket(t, client)
	if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || string(packet[4:]) != string(want) {
		t.Fatalf("response to large RFC 2347 request = %v, want DATA with %q", packet, want)
	}
}

func TestServerTransfersEmptyFileAsTerminalDataBlock(t *testing.T) {
	rootPath := t.TempDir()
	assetRoot, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = assetRoot.Close() })
	if err := os.WriteFile(filepath.Join(rootPath, "empty"), []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	serverAddr := startTFTPTestServer(t, Server{Assets: assetRoot, Policy: SourcePolicy{all: true}, Timeout: time.Second})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(encodeRequest(requestRead, "empty", "octet", nil), serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, transferAddr := readTFTPTestPacket(t, client)
	if len(packet) != 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || binary.BigEndian.Uint16(packet[2:]) != 1 {
		t.Fatalf("empty-file response = %v, want an empty terminal DATA block 1", packet)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 1}, transferAddr); err != nil {
		t.Fatal(err)
	}
}

func TestServerRetransmitsOACKUntilClientAcknowledgesIt(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "loader"), []byte("boot"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}, Timeout: 40 * time.Millisecond})
	client := openTFTPTestClient(t)
	request := encodeRequest(requestRead, "loader", "octet", []Option{{Name: "blksize", Value: "1024"}})
	if _, err := client.WriteTo(request, serverAddr); err != nil {
		t.Fatal(err)
	}
	first, transferAddr := readTFTPTestPacket(t, client)
	if len(first) < 2 || binary.BigEndian.Uint16(first[:2]) != optionAckOpcode {
		t.Fatalf("first packet = %v, want OACK", first)
	}
	second, retryAddr := readTFTPTestPacket(t, client)
	if string(second) != string(first) || !samePeer(retryAddr, transferAddr) {
		t.Fatalf("OACK retry = %v from %v; want identical packet from %v", second, retryAddr, transferAddr)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 0}, transferAddr); err != nil {
		t.Fatal(err)
	}
	data, _ := readTFTPTestPacket(t, client)
	if len(data) < 4 || binary.BigEndian.Uint16(data[:2]) != dataOpcode || binary.BigEndian.Uint16(data[2:4]) != 1 || string(data[4:]) != "boot" {
		t.Fatalf("first DATA after ACK0 = %v; want DATA block 1 with boot contents", data)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 1}, transferAddr); err != nil {
		t.Fatal(err)
	}
}

func TestServerServesCatalogAssetOnlyThroughProfilePath(t *testing.T) {
	root, err := OpenAssetRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	assetPath := filepath.Join(t.TempDir(), "catalog-object")
	want := []byte("catalog PXE loader")
	if err := os.WriteFile(assetPath, want, 0o600); err != nil {
		t.Fatal(err)
	}
	serverAddr := startTFTPTestServer(t, Server{
		Assets: root, Policy: SourcePolicy{all: true},
		Catalog: catalogOpenFunc(func(_ context.Context, name string) (*os.File, error) {
			if name != "profiles/12/boot/loader.efi" {
				return nil, os.ErrNotExist
			}
			return os.Open(assetPath)
		}),
	})
	client := openTFTPTestClient(t)
	request := encodeRequest(requestRead, "profiles/12/boot/loader.efi", "octet", nil)
	if _, err := client.WriteTo(request, serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, transferAddr := readTFTPTestPacket(t, client)
	if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || binary.BigEndian.Uint16(packet[2:4]) != 1 || string(packet[4:]) != string(want) {
		t.Fatalf("catalog TFTP data packet = %v, want profile asset contents", packet)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 1}, transferAddr); err != nil {
		t.Fatal(err)
	}
}

func TestServerBusyUsesUndefinedTFTPErrorCode(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "loader"), []byte("boot"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}, MaxTransfers: 1, Timeout: time.Second})
	firstClient := openTFTPTestClient(t)
	if _, err := firstClient.WriteTo(encodeRequest(requestRead, "loader", "octet", nil), serverAddr); err != nil {
		t.Fatal(err)
	}
	_, transferAddr := readTFTPTestPacket(t, firstClient)

	busyClient := openTFTPTestClient(t)
	if _, err := busyClient.WriteTo(encodeRequest(requestRead, "loader", "octet", nil), serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, responseAddr := readTFTPTestPacket(t, busyClient)
	if len(packet) < 5 || binary.BigEndian.Uint16(packet[:2]) != errorOpcode || binary.BigEndian.Uint16(packet[2:4]) != 0 || string(packet[4:]) != "Server is busy\x00" {
		t.Fatalf("busy response = %v, want ERROR code 0 with server-busy message", packet)
	}
	if responseAddr.String() == serverAddr.String() {
		t.Fatalf("busy response source = %s, want a transfer TID distinct from listener %s", responseAddr, serverAddr)
	}
	if _, err := firstClient.WriteTo([]byte{0, ackOpcode, 0, 1}, transferAddr); err != nil {
		t.Fatal(err)
	}
}

func TestServerRejectsWriteRequests(t *testing.T) {
	root, err := OpenAssetRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}})
	client := openTFTPTestClient(t)
	request := encodeRequest(requestWrite, "boot/loader.efi", "octet", nil)
	if _, err := client.WriteTo(request, serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, _ := readTFTPTestPacket(t, client)
	if len(packet) < 5 || binary.BigEndian.Uint16(packet[:2]) != errorOpcode || binary.BigEndian.Uint16(packet[2:4]) != errorAccess {
		t.Fatalf("WRQ response = %v, want access violation", packet)
	}
}

func TestServerMalformedWriteRequestIsAccessViolation(t *testing.T) {
	root, err := OpenAssetRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo([]byte{0, requestWrite, 'x'}, serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, responseAddr := readTFTPTestPacket(t, client)
	if len(packet) < 5 || binary.BigEndian.Uint16(packet[:2]) != errorOpcode || binary.BigEndian.Uint16(packet[2:4]) != errorAccess {
		t.Fatalf("malformed WRQ response = %v, want access violation", packet)
	}
	if responseAddr.String() == serverAddr.String() {
		t.Fatalf("malformed WRQ response source = %s, want server transfer ID distinct from listener TID", responseAddr)
	}
}

func TestServerMalformedRequestErrorUsesTransferID(t *testing.T) {
	root, err := OpenAssetRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo([]byte{0, requestRead, 'x'}, serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, responseAddr := readTFTPTestPacket(t, client)
	if len(packet) < 5 || binary.BigEndian.Uint16(packet[:2]) != errorOpcode || binary.BigEndian.Uint16(packet[2:4]) != errorIllegal {
		t.Fatalf("malformed request response = %v, want ERROR code %d", packet, errorIllegal)
	}
	if responseAddr.String() == serverAddr.String() {
		t.Fatalf("malformed request response source = %s, want server transfer ID distinct from listener TID", responseAddr)
	}
}

func TestServerRejectsInvalidOptionNegotiationOnWire(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "loader"), []byte("boot"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}})
	client := openTFTPTestClient(t)
	request := encodeRequest(requestRead, "loader", "octet", []Option{{Name: "blksize", Value: "1"}})
	if _, err := client.WriteTo(request, serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, _ := readTFTPTestPacket(t, client)
	if len(packet) < 5 || binary.BigEndian.Uint16(packet[:2]) != errorOpcode || binary.BigEndian.Uint16(packet[2:4]) != errorOption {
		t.Fatalf("invalid-option response = %v, want ERROR code %d", packet, errorOption)
	}
}

func TestServerTransfersAssetOverIPv6(t *testing.T) {
	rootPath := t.TempDir()
	want := make([]byte, defaultBlockSize)
	for index := range want {
		want[index] = byte(index % 251)
	}
	if err := os.WriteFile(filepath.Join(rootPath, "loader"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	listener, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	server := &Server{Assets: root, Policy: SourcePolicy{all: true}}
	go func() { done <- server.Serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("IPv6 TFTP server stopped with error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("IPv6 TFTP server did not stop after cancellation")
		}
	})
	client, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 client socket is unavailable: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	serverAddress, ok := listener.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("IPv6 listener address has type %T", listener.LocalAddr())
	}
	if _, err := client.WriteToUDP(encodeRequest(requestRead, "loader", "octet", nil), serverAddress); err != nil {
		t.Fatalf("send IPv6 TFTP request: %v", err)
	}
	data, transferAddress := readTFTPTestPacket(t, client)
	if len(data) != defaultBlockSize+4 || binary.BigEndian.Uint16(data[:2]) != dataOpcode || binary.BigEndian.Uint16(data[2:4]) != 1 || string(data[4:]) != string(want) {
		t.Fatalf("IPv6 transfer DATA block 1 length = %d; payload did not match the exact block-size fixture", len(data))
	}
	transferUDP, ok := transferAddress.(*net.UDPAddr)
	if !ok || transferUDP.IP.To4() != nil || transferUDP.IP.To16() == nil || transferUDP.Port == serverAddress.Port {
		t.Fatalf("IPv6 transfer address = %v, want IPv6 ephemeral transfer TID", transferAddress)
	}
	if _, err := client.WriteToUDP([]byte{0, ackOpcode, 0, 1}, transferUDP); err != nil {
		t.Fatalf("acknowledge IPv6 data block: %v", err)
	}
	final, transferAddress := readTFTPTestPacket(t, client)
	if len(final) != 4 || binary.BigEndian.Uint16(final[:2]) != dataOpcode || binary.BigEndian.Uint16(final[2:4]) != 2 {
		t.Fatalf("IPv6 final packet = %v, want empty DATA block 2", final)
	}
	finalUDP, ok := transferAddress.(*net.UDPAddr)
	if !ok {
		t.Fatalf("IPv6 final transfer address has type %T", transferAddress)
	}
	if _, err := client.WriteToUDP([]byte{0, ackOpcode, 0, 2}, finalUDP); err != nil {
		t.Fatalf("acknowledge IPv6 final block: %v", err)
	}
}

func TestServerTransfersFullWindowsAndTerminatesWithShortBlock(t *testing.T) {
	rootPath := t.TempDir()
	want := []byte("0123456789abcdef")
	if err := os.WriteFile(filepath.Join(rootPath, "image"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}})
	client := openTFTPTestClient(t)
	request := encodeRequest(requestRead, "image", "octet", []Option{
		{Name: "blksize", Value: "8"},
		{Name: "windowsize", Value: "2"},
	})
	if _, err := client.WriteTo(request, serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, transferAddr := readTFTPTestPacket(t, client)
	if len(packet) < 2 || binary.BigEndian.Uint16(packet[:2]) != optionAckOpcode {
		t.Fatalf("first response = %v, want OACK", packet)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 0}, transferAddr); err != nil {
		t.Fatal(err)
	}
	var received []byte
	for block := uint16(1); block <= 2; block++ {
		packet, transferAddr = readTFTPTestPacket(t, client)
		if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || binary.BigEndian.Uint16(packet[2:4]) != block {
			t.Fatalf("window packet = %v, want DATA block %d", packet, block)
		}
		received = append(received, packet[4:]...)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 2}, transferAddr); err != nil {
		t.Fatal(err)
	}
	packet, transferAddr = readTFTPTestPacket(t, client)
	if len(packet) != 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || binary.BigEndian.Uint16(packet[2:4]) != 3 {
		t.Fatalf("terminating packet = %v, want empty DATA block 3", packet)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 3}, transferAddr); err != nil {
		t.Fatal(err)
	}
	if string(received) != string(want) {
		t.Fatalf("received data = %q, want %q", received, want)
	}
}

func TestServerResumesWindowAfterPartialAcknowledgement(t *testing.T) {
	rootPath := t.TempDir()
	want := []byte("0123456789abcdefghijklmnopqrstuv")
	if err := os.WriteFile(filepath.Join(rootPath, "image"), want, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}})
	client := openTFTPTestClient(t)
	request := encodeRequest(requestRead, "image", "octet", []Option{
		{Name: "blksize", Value: "8"},
		{Name: "windowsize", Value: "4"},
	})
	if _, err := client.WriteTo(request, serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, transferAddr := readTFTPTestPacket(t, client)
	if len(packet) < 2 || binary.BigEndian.Uint16(packet[:2]) != optionAckOpcode {
		t.Fatalf("first response = %v, want OACK", packet)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 0}, transferAddr); err != nil {
		t.Fatal(err)
	}
	for block := uint16(1); block <= 4; block++ {
		packet, transferAddr = readTFTPTestPacket(t, client)
		if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || binary.BigEndian.Uint16(packet[2:4]) != block {
			t.Fatalf("initial window packet = %v, want DATA block %d", packet, block)
		}
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 2}, transferAddr); err != nil {
		t.Fatal(err)
	}
	for block := uint16(3); block <= 4; block++ {
		packet, transferAddr = readTFTPTestPacket(t, client)
		if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || binary.BigEndian.Uint16(packet[2:4]) != block {
			t.Fatalf("resumed window packet = %v, want DATA block %d", packet, block)
		}
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 4}, transferAddr); err != nil {
		t.Fatal(err)
	}
	packet, transferAddr = readTFTPTestPacket(t, client)
	if len(packet) != 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || binary.BigEndian.Uint16(packet[2:4]) != 5 {
		t.Fatalf("terminating packet = %v, want empty DATA block 5", packet)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 5}, transferAddr); err != nil {
		t.Fatal(err)
	}
}

func TestServerTransferWrapsBlockNumbers(t *testing.T) {
	peer := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 12345}
	conn := &tftpAckConn{peer: peer}
	reader := io.LimitReader(zeroTFTPReader{}, int64(65536*defaultBlockSize))
	server := Server{}
	server.transfer(context.Background(), conn, peer, reader, defaultBlockSize, 1, time.Second)

	if conn.writes != 65537 {
		t.Fatalf("DATA packet count = %d, want 65537", conn.writes)
	}
	want := []uint16{65534, 65535, 0, 1}
	if len(conn.recentBlocks) != len(want) {
		t.Fatalf("recent DATA blocks = %v, want %v", conn.recentBlocks, want)
	}
	for index, block := range want {
		if conn.recentBlocks[index] != block {
			t.Fatalf("DATA block sequence near rollover = %v, want %v", conn.recentBlocks, want)
		}
	}
}

type tftpAckConn struct {
	peer         net.Addr
	lastBlock    uint16
	writes       int
	recentBlocks []uint16
}

func (c *tftpAckConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	binary.BigEndian.PutUint16(packet[:2], ackOpcode)
	binary.BigEndian.PutUint16(packet[2:4], c.lastBlock)
	return 4, c.peer, nil
}

func (c *tftpAckConn) WriteTo(packet []byte, _ net.Addr) (int, error) {
	if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode {
		return 0, errors.New("expected TFTP DATA packet")
	}
	c.lastBlock = binary.BigEndian.Uint16(packet[2:4])
	c.writes++
	c.recentBlocks = append(c.recentBlocks, c.lastBlock)
	if len(c.recentBlocks) > 4 {
		c.recentBlocks = c.recentBlocks[1:]
	}
	return len(packet), nil
}

func (*tftpAckConn) Close() error                     { return nil }
func (*tftpAckConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4zero, Port: 69} }
func (*tftpAckConn) SetDeadline(time.Time) error      { return nil }
func (*tftpAckConn) SetReadDeadline(time.Time) error  { return nil }
func (*tftpAckConn) SetWriteDeadline(time.Time) error { return nil }

type zeroTFTPReader struct{}

func (zeroTFTPReader) Read(buffer []byte) (int, error) {
	clear(buffer)
	return len(buffer), nil
}

func TestServerRetransmitsDataAfterTimeout(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "loader"), make([]byte, defaultBlockSize), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}, Timeout: 50 * time.Millisecond})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(encodeRequest(requestRead, "loader", "octet", nil), serverAddr); err != nil {
		t.Fatal(err)
	}
	first, transferAddr := readTFTPTestPacket(t, client)
	second, retryAddr := readTFTPTestPacket(t, client)
	if transferAddr.String() != retryAddr.String() || string(first) != string(second) {
		t.Fatalf("retransmitted packet (%v from %s) differs from first (%v from %s)", second, retryAddr, first, transferAddr)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 1}, transferAddr); err != nil {
		t.Fatal(err)
	}
	finalBlock, finalAddr := readTFTPTestPacket(t, client)
	if len(finalBlock) != 4 || binary.BigEndian.Uint16(finalBlock[:2]) != dataOpcode || binary.BigEndian.Uint16(finalBlock[2:4]) != 2 {
		t.Fatalf("original transfer after unknown-TID packet = %v from %s, want empty DATA block 2", finalBlock, finalAddr)
	}
}

func TestServerRejectsPacketsFromUnknownTransferID(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "loader"), []byte("boot"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}, Timeout: time.Second})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(encodeRequest(requestRead, "loader", "octet", nil), serverAddr); err != nil {
		t.Fatal(err)
	}
	data, transferAddr := readTFTPTestPacket(t, client)
	if len(data) < 4 || binary.BigEndian.Uint16(data[:2]) != dataOpcode {
		t.Fatalf("initial packet = %v, want DATA", data)
	}

	strayClient := openTFTPTestClient(t)
	if _, err := strayClient.WriteTo([]byte{0, ackOpcode, 0, 1}, transferAddr); err != nil {
		t.Fatal(err)
	}
	packet, responseAddr := readTFTPTestPacket(t, strayClient)
	if len(packet) < 5 || binary.BigEndian.Uint16(packet[:2]) != errorOpcode || binary.BigEndian.Uint16(packet[2:4]) != errorUnknownTID {
		t.Fatalf("unknown-TID response = %v, want ERROR code %d", packet, errorUnknownTID)
	}
	if responseAddr.String() != transferAddr.String() {
		t.Fatalf("unknown-TID response source = %s, want transfer ID %s", responseAddr, transferAddr)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 1}, transferAddr); err != nil {
		t.Fatal(err)
	}
}

func TestTransferPacketConnMapsIPv6WildcardForIPv4Peer(t *testing.T) {
	conn, err := transferPacketConn(
		&net.UDPAddr{IP: net.IPv6unspecified},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 69},
	)
	if err != nil {
		t.Fatalf("transferPacketConn on IPv6 wildcard for IPv4 peer: %v", err)
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || local.IP.To4() == nil {
		t.Fatalf("transfer address = %v, want IPv4 TID", conn.LocalAddr())
	}
}

func TestSamePeerIncludesIPv6Zone(t *testing.T) {
	peer := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 41000, Zone: "eth0"}
	sameZone := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 41000, Zone: "eth0"}
	differentZone := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 41000, Zone: "eth1"}
	if !samePeer(peer, sameZone) {
		t.Fatal("same IPv6 address, port, and zone were not treated as the same peer")
	}
	if samePeer(peer, differentZone) {
		t.Fatal("identical link-local address and port on different zones were treated as the same peer")
	}
}

func TestServerSilentlyDropsDisallowedSources(t *testing.T) {
	root, err := OpenAssetRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Timeout: 100 * time.Millisecond})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(encodeRequest(requestRead, "missing", "octet", nil), serverAddr); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 64)
	if _, _, err := client.ReadFrom(buffer); err == nil {
		t.Fatal("disallowed source received a response")
	}
}

func TestServerTreatsClosedListenerAsCleanAfterCancellation(t *testing.T) {
	root, err := OpenAssetRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	server := Server{Assets: root}
	if err := server.Serve(ctx, listener); err != nil {
		t.Fatalf("Serve after cancellation and listener close: %v", err)
	}
}

func startTFTPTestServer(t *testing.T, server Server) net.Addr {
	t.Helper()
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("TFTP server stopped with error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("TFTP server did not stop after cancellation")
		}
	})
	return listener.LocalAddr()
}

func openTFTPTestClient(t *testing.T) *net.UDPConn {
	t.Helper()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func readTFTPTestPacket(t *testing.T, client *net.UDPConn) ([]byte, net.Addr) {
	t.Helper()
	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, maxBlockSize+4)
	n, addr, err := client.ReadFrom(packet)
	if err != nil {
		t.Fatalf("read TFTP packet: %v", err)
	}
	return packet[:n], addr
}

func TestServerConvertsNetasciiLineEndings(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "text.txt"), []byte("one\ntwo\r"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(encodeRequest(requestRead, "text.txt", "netascii", nil), serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, addr := readTFTPTestPacket(t, client)
	if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || binary.BigEndian.Uint16(packet[2:4]) != 1 {
		t.Fatalf("netascii response = %v, want DATA block 1", packet)
	}
	want := []byte{'o', 'n', 'e', '\r', '\n', 't', 'w', 'o', '\r', 0}
	if string(packet[4:]) != string(want) {
		t.Fatalf("netascii data = %v, want %v", packet[4:], want)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 1}, addr); err != nil {
		t.Fatal(err)
	}
}

func TestServerReportsNetasciiTransferSizeAfterEncoding(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "text.txt"), []byte("one\ntwo\r"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}})
	client := openTFTPTestClient(t)
	request := encodeRequest(requestRead, "text.txt", "netascii", []Option{{Name: "tsize", Value: "0"}})
	if _, err := client.WriteTo(request, serverAddr); err != nil {
		t.Fatal(err)
	}
	oack, transferAddr := readTFTPTestPacket(t, client)
	if len(oack) < 2 || binary.BigEndian.Uint16(oack[:2]) != optionAckOpcode || string(oack[2:]) != "tsize\x0010\x00" {
		t.Fatalf("netascii OACK = %v, want tsize 10", oack)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 0}, transferAddr); err != nil {
		t.Fatal(err)
	}
	data, transferAddr := readTFTPTestPacket(t, client)
	want := []byte{'o', 'n', 'e', '\r', '\n', 't', 'w', 'o', '\r', 0}
	if len(data) < 4 || binary.BigEndian.Uint16(data[:2]) != dataOpcode || binary.BigEndian.Uint16(data[2:4]) != 1 || string(data[4:]) != string(want) {
		t.Fatalf("netascii DATA = %v, want block 1 containing %v", data, want)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 1}, transferAddr); err != nil {
		t.Fatal(err)
	}
}

func TestNetasciiReaderPreservesWindowsLineEndings(t *testing.T) {
	reader := newNetasciiReaderWithPlatform(strings.NewReader("one\r\ntwo\nthree\rfour\r"), true)
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{'o', 'n', 'e', '\r', '\n', 't', 'w', 'o', '\r', '\n', 't', 'h', 'r', 'e', 'e', '\r', 0, 'f', 'o', 'u', 'r', '\r', 0}
	if string(data) != string(want) {
		t.Fatalf("Windows netascii data = %v, want %v", data, want)
	}
}

func TestServerReportsMissingFile(t *testing.T) {
	root, err := OpenAssetRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(encodeRequest(requestRead, "missing", "octet", nil), serverAddr); err != nil {
		t.Fatal(err)
	}
	packet, _ := readTFTPTestPacket(t, client)
	if len(packet) < 5 || binary.BigEndian.Uint16(packet[:2]) != errorOpcode || binary.BigEndian.Uint16(packet[2:4]) != errorNotFound {
		t.Fatalf("missing file response = %v, want file-not-found error", packet)
	}
}

func TestServerReportsCompletedTransferEvent(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "loader"), []byte("boot"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	events := make(chan string, 1)
	serverAddr := startTFTPTestServer(t, Server{Assets: root, Policy: SourcePolicy{all: true}, OnEvent: func(outcome string) { events <- outcome }})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(encodeRequest(requestRead, "loader", "octet", nil), serverAddr); err != nil {
		t.Fatal(err)
	}
	data, transferAddr := readTFTPTestPacket(t, client)
	if len(data) < 4 || binary.BigEndian.Uint16(data[:2]) != dataOpcode {
		t.Fatalf("read response = %v, want DATA", data)
	}
	if _, err := client.WriteTo([]byte{0, ackOpcode, 0, 1}, transferAddr); err != nil {
		t.Fatal(err)
	}
	select {
	case outcome := <-events:
		if outcome != "completed" {
			t.Fatalf("transfer outcome = %q, want completed", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("completed transfer event was not reported")
	}
}

func TestServerDoesNotReportShutdownCancellationAsTransferFailure(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "loader"), make([]byte, 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	events := make(chan string, 1)
	server := Server{
		Assets: root,
		Policy: SourcePolicy{all: true},
		OnEvent: func(outcome string) {
			events <- outcome
		},
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	stopped := false
	t.Cleanup(func() {
		cancel()
		if stopped {
			return
		}
		select {
		case err := <-done:
			stopped = true
			if err != nil {
				t.Errorf("TFTP server stopped with error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("TFTP server did not stop after cancellation")
		}
	})
	client := openTFTPTestClient(t)
	if _, err := client.WriteTo(encodeRequest(requestRead, "loader", "octet", nil), listener.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	packet, _ := readTFTPTestPacket(t, client)
	if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode {
		t.Fatalf("read response = %v, want DATA", packet)
	}
	cancel()
	select {
	case err := <-done:
		stopped = true
		if err != nil {
			t.Fatalf("TFTP server stopped with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TFTP server did not stop after cancellation")
	}
	select {
	case outcome := <-events:
		t.Fatalf("shutdown reported a transfer outcome %q", outcome)
	default:
	}
}
