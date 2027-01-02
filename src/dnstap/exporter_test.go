package dnstap

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	dnstapwire "github.com/dnstap/golang-dnstap"
	frame "github.com/farsightsec/golang-framestream"
	mdns "github.com/miekg/dns"
	"google.golang.org/protobuf/proto"
)

func TestExporterWritesStandardFrameStreamDnstapResponse(t *testing.T) {
	socketPath := shortTestSocketPath(t)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	exporter, err := NewExporter(socketPath, Options{QueueSize: 2, Identity: "dns-node", Version: "test"})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	exporter.Start()

	request := new(mdns.Msg)
	request.SetQuestion("MiXeD.example.", mdns.TypeA)
	response := new(mdns.Msg)
	response.SetReply(request)
	response.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: "MiXeD.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
		A:   net.ParseIP("192.0.2.15").To4(),
	}}
	queryWire, err := request.Pack()
	if err != nil {
		t.Fatalf("Pack query: %v", err)
	}
	responseWire, err := response.Pack()
	if err != nil {
		t.Fatalf("Pack response: %v", err)
	}
	remote := &net.UDPAddr{IP: net.ParseIP("192.0.2.20"), Port: 53000}
	local := &net.UDPAddr{IP: net.ParseIP("198.51.100.53"), Port: 53}
	if !exporter.Observe(request, response, remote, local, dnstapwire.SocketProtocol_UDP, 1500*time.Microsecond) {
		t.Fatal("Observe rejected valid DNS messages")
	}
	request.SetQuestion("changed-after-enqueue.example.", mdns.TypeAAAA)

	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer conn.Close()
	reader, err := frame.NewReader(conn, &frame.ReaderOptions{
		ContentTypes:  [][]byte{[]byte(contentType)},
		Bidirectional: true,
		Timeout:       time.Second,
	})
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	if got := string(reader.ContentType()); got != contentType {
		t.Fatalf("content type = %q, want %q", got, contentType)
	}
	buffer := make([]byte, 1<<20)
	length, err := reader.ReadFrame(buffer)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	var tap dnstapwire.Dnstap
	if err := proto.Unmarshal(buffer[:length], &tap); err != nil {
		t.Fatalf("Unmarshal dnstap: %v", err)
	}
	message := tap.GetMessage()
	if tap.GetType() != dnstapwire.Dnstap_MESSAGE || message == nil || message.GetType() != dnstapwire.Message_CLIENT_RESPONSE {
		t.Fatalf("unexpected dnstap envelope: %v", &tap)
	}
	if string(tap.GetIdentity()) != "dns-node" || string(tap.GetVersion()) != "test" {
		t.Fatalf("identity/version = %q/%q", tap.GetIdentity(), tap.GetVersion())
	}
	if string(message.GetQueryMessage()) != string(queryWire) || string(message.GetResponseMessage()) != string(responseWire) {
		t.Fatal("dNSTap did not retain the packed request and response captured before Observe returned")
	}
	if got := net.IP(message.GetQueryAddress()).String(); got != "192.0.2.20" {
		t.Fatalf("query address = %s", got)
	}
	if got := net.IP(message.GetResponseAddress()).String(); got != "198.51.100.53" {
		t.Fatalf("response address = %s", got)
	}
	if message.GetQueryPort() != 53000 || message.GetResponsePort() != 53 || message.GetSocketFamily() != dnstapwire.SocketFamily_INET || message.GetSocketProtocol() != dnstapwire.SocketProtocol_UDP {
		t.Fatalf("unexpected dnstap socket metadata: %v", message)
	}
	if message.GetResponseTimeSec() < message.GetQueryTimeSec() {
		t.Fatalf("response time %d precedes query time %d", message.GetResponseTimeSec(), message.GetQueryTimeSec())
	}
	if got := exporter.Dropped(); got != 0 {
		t.Fatalf("Dropped = %d, want 0", got)
	}
	if err := exporter.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestResponseMessageOmitsProtocolForDoQ(t *testing.T) {
	request := new(mdns.Msg)
	request.SetQuestion("example.", mdns.TypeA)
	response := new(mdns.Msg)
	response.SetReply(request)
	queryWire, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	responseWire, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	message, ok := responseMessage(queryWire, responseWire,
		&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 1234},
		&net.UDPAddr{IP: net.ParseIP("192.0.2.53"), Port: 53}, 0, time.Millisecond, time.Now())
	if !ok || message.GetMessage().SocketProtocol != nil {
		t.Fatalf("DoQ response message should omit the unsupported protocol enum: %v", message)
	}
}

func TestExporterReportsEncodingDropWithoutBlockingObserver(t *testing.T) {
	failed := make(chan struct{}, 1)
	exporter, err := NewExporter(shortTestSocketPath(t), Options{
		OnFailure: func() { failed <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	exporter.Start()
	defer exporter.Close()
	request := new(mdns.Msg)
	request.SetQuestion("example.", mdns.TypeA)
	response := new(mdns.Msg)
	response.SetReply(request)
	started := time.Now()
	if exporter.Observe(request, response, &net.UnixAddr{Name: "client"},
		&net.UDPAddr{IP: net.ParseIP("198.51.100.53"), Port: 53},
		dnstapwire.SocketProtocol_UDP, time.Millisecond) {
		t.Fatal("Observe accepted an exchange with an unsupported client address")
	}
	if time.Since(started) > 100*time.Millisecond {
		t.Fatal("Observe waited for the failure callback")
	}
	select {
	case <-failed:
	case <-time.After(time.Second):
		t.Fatal("encoding drop did not trigger a sanitized failure callback")
	}
}

func TestExporterQueueSaturationDropsWithoutBlockingObserve(t *testing.T) {
	socketPath := shortTestSocketPath(t)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	exporter, err := NewExporter(socketPath, Options{QueueSize: 1, ConnectTimeout: time.Second, WriteTimeout: time.Second})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	exporter.Start()
	request := new(mdns.Msg)
	request.SetQuestion("example.", mdns.TypeA)
	response := new(mdns.Msg)
	response.SetReply(request)
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 53000}
	local := &net.TCPAddr{IP: net.ParseIP("198.51.100.53"), Port: 53}
	if !exporter.Observe(request, response, remote, local, dnstapwire.SocketProtocol_TCP, time.Millisecond) {
		t.Fatal("first Observe rejected")
	}
	var conn net.Conn
	select {
	case conn = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("exporter did not connect to the local receiver")
	}
	defer conn.Close()
	if !exporter.Observe(request, response, remote, local, dnstapwire.SocketProtocol_TCP, time.Millisecond) {
		t.Fatal("queue did not accept one pending event during Frame Streams negotiation")
	}
	started := time.Now()
	if exporter.Observe(request, response, remote, local, dnstapwire.SocketProtocol_TCP, time.Millisecond) {
		t.Fatal("Observe accepted an event beyond the bounded queue")
	}
	if time.Since(started) > 100*time.Millisecond {
		t.Fatal("Observe waited on socket I/O instead of returning after queue saturation")
	}
	if got := exporter.Dropped(); got != 1 {
		t.Fatalf("Dropped before close = %d, want 1", got)
	}
	if err := exporter.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := exporter.Dropped(); got < 2 {
		t.Fatalf("Dropped after closing with a pending item = %d, want at least 2", got)
	}
}

func shortTestSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "d-")
	if err != nil {
		t.Fatalf("create socket directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}

func TestNewExporterRequiresCleanAbsoluteSocketPathAndBoundedQueue(t *testing.T) {
	for _, path := range []string{"relative.sock", "/tmp/../tmp/dnstap.sock"} {
		if _, err := NewExporter(path, Options{}); err == nil {
			t.Errorf("NewExporter(%q) succeeded", path)
		}
	}
	if _, err := NewExporter(filepath.Join(t.TempDir(), "dnstap.sock"), Options{QueueSize: maximumQueueSize + 1}); err == nil {
		t.Fatal("NewExporter accepted a queue above the memory bound")
	}
}
