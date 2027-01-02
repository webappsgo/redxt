package dnstap

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dnstapwire "github.com/dnstap/golang-dnstap"
	frame "github.com/farsightsec/golang-framestream"
	mdns "github.com/miekg/dns"
	"google.golang.org/protobuf/proto"
)

const (
	contentType       = "protobuf:dnstap.Dnstap"
	defaultQueueSize  = 256
	maximumQueueSize  = 1024
	maximumWireLength = 65535
)

var errExporterClosed = errors.New("dnstap exporter is closed")

// Options controls bounded delivery to the local Frame Streams receiver.
type Options struct {
	QueueSize      int
	ConnectTimeout time.Duration
	WriteTimeout   time.Duration
	Identity       string
	Version        string
	OnFailure      func()
}

// Exporter asynchronously writes completed DNS query/response pairs as
// standard dnstap protobuf frames over a local Unix-domain socket.
type Exporter struct {
	socketPath     string
	options        Options
	queue          chan []byte
	failureSignals chan struct{}
	stop           chan struct{}
	done           chan struct{}

	lifecycleMu sync.Mutex
	started     bool
	closed      bool
	connMu      sync.Mutex
	activeConn  net.Conn
	dropped     atomic.Uint64
}

// NewExporter validates the local socket path and constructs a stopped
// exporter. Start must be called before Observe accepts events.
func NewExporter(socketPath string, options Options) (*Exporter, error) {
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || strings.IndexByte(socketPath, 0) >= 0 {
		return nil, errors.New("dnstap exporter requires a clean absolute Unix socket path")
	}
	if options.QueueSize == 0 {
		options.QueueSize = defaultQueueSize
	}
	if options.QueueSize < 1 || options.QueueSize > maximumQueueSize {
		return nil, errors.New("dnstap exporter queue size is out of range")
	}
	if options.ConnectTimeout <= 0 {
		options.ConnectTimeout = time.Second
	}
	if options.WriteTimeout <= 0 {
		options.WriteTimeout = time.Second
	}
	return &Exporter{
		socketPath:     socketPath,
		options:        options,
		queue:          make(chan []byte, options.QueueSize),
		failureSignals: make(chan struct{}, 1),
		stop:           make(chan struct{}),
		done:           make(chan struct{}),
	}, nil
}

// Start begins the single Frame Streams writer. Calling Start more than once
// has no effect.
func (e *Exporter) Start() {
	if e == nil {
		return
	}
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	if e.started || e.closed {
		return
	}
	e.started = true
	go e.run()
}

// Observe encodes one completed DNS client exchange and enqueues it without
// waiting for socket I/O. It returns false when the exporter is stopped, the
// message cannot be encoded, or the bounded queue is full.
func (e *Exporter) Observe(request, response *mdns.Msg, remote, local net.Addr, protocol dnstapwire.SocketProtocol, latency time.Duration) bool {
	if e == nil || request == nil || response == nil {
		return false
	}
	e.lifecycleMu.Lock()
	started := e.started && !e.closed
	e.lifecycleMu.Unlock()
	if !started {
		return false
	}
	queryWire, err := request.Pack()
	if err != nil || len(queryWire) == 0 || len(queryWire) > maximumWireLength {
		e.dropped.Add(1)
		e.signalFailure()
		return false
	}
	responseWire, err := response.Pack()
	if err != nil || len(responseWire) == 0 || len(responseWire) > maximumWireLength {
		e.dropped.Add(1)
		e.signalFailure()
		return false
	}
	message, ok := responseMessage(queryWire, responseWire, remote, local, protocol, latency, time.Now())
	if !ok {
		e.dropped.Add(1)
		e.signalFailure()
		return false
	}
	message.Identity = []byte(e.options.Identity)
	message.Version = []byte(e.options.Version)
	frameBytes, err := proto.Marshal(message)
	if err != nil || len(frameBytes) == 0 {
		e.dropped.Add(1)
		e.signalFailure()
		return false
	}
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	if !e.started || e.closed {
		return false
	}
	select {
	case e.queue <- frameBytes:
		return true
	default:
		e.dropped.Add(1)
		e.signalFailure()
		return false
	}
}

// Dropped returns the number of events that could not be delivered because
// encoding, queueing, connection, or writing failed.
func (e *Exporter) Dropped() uint64 {
	if e == nil {
		return 0
	}
	return e.dropped.Load()
}

// Close stops the writer, closes its local socket, and waits for the worker.
// Connection and write timeouts bound the wait when the receiver is stuck.
func (e *Exporter) Close() error {
	if e == nil {
		return nil
	}
	e.lifecycleMu.Lock()
	if e.closed {
		started := e.started
		e.lifecycleMu.Unlock()
		if started {
			<-e.done
		}
		return nil
	}
	e.closed = true
	started := e.started
	close(e.stop)
	e.connMu.Lock()
	conn := e.activeConn
	e.connMu.Unlock()
	if !started {
		close(e.done)
	}
	e.lifecycleMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if started {
		<-e.done
	}
	return nil
}

func (e *Exporter) run() {
	defer close(e.done)
	var conn net.Conn
	var writer *frame.Writer
	var retryAt time.Time
	backoff := 100 * time.Millisecond
	closeConnection := func() {
		if conn != nil {
			e.clearActiveConn(conn)
			_ = conn.Close()
			conn = nil
			writer = nil
		}
	}
	defer closeConnection()
	for {
		select {
		case <-e.failureSignals:
			e.failure()
		case <-e.stop:
			if writer != nil {
				_ = writer.Close()
			}
			for {
				select {
				case <-e.queue:
					e.dropped.Add(1)
				default:
					return
				}
			}
		case payload := <-e.queue:
			if writer == nil {
				if time.Now().Before(retryAt) {
					e.dropped.Add(1)
					continue
				}
				connected, err := e.connect()
				if err != nil {
					e.dropped.Add(1)
					e.failure()
					retryAt = time.Now().Add(backoff)
					backoff = min(backoff*2, 5*time.Second)
					continue
				}
				conn = connected
				writer, err = frame.NewWriter(conn, &frame.WriterOptions{
					ContentTypes:  [][]byte{[]byte(contentType)},
					Bidirectional: true,
					Timeout:       e.options.ConnectTimeout,
				})
				if err != nil {
					e.dropped.Add(1)
					e.failure()
					closeConnection()
					retryAt = time.Now().Add(backoff)
					backoff = min(backoff*2, 5*time.Second)
					continue
				}
			}
			if err := conn.SetWriteDeadline(time.Now().Add(e.options.WriteTimeout)); err != nil {
				e.dropped.Add(1)
				e.failure()
				closeConnection()
				continue
			}
			_, writeErr := writer.WriteFrame(payload)
			if writeErr == nil {
				writeErr = writer.Flush()
			}
			if writeErr != nil {
				e.dropped.Add(1)
				e.failure()
				closeConnection()
				retryAt = time.Now().Add(backoff)
				backoff = min(backoff*2, 5*time.Second)
				continue
			}
			retryAt = time.Time{}
			backoff = 100 * time.Millisecond
		}
	}
}

func (e *Exporter) signalFailure() {
	if e == nil {
		return
	}
	select {
	case e.failureSignals <- struct{}{}:
	default:
	}
}

func (e *Exporter) connect() (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), e.options.ConnectTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", e.socketPath)
	if err != nil {
		return nil, err
	}
	if !e.setActiveConn(conn) {
		_ = conn.Close()
		return nil, errExporterClosed
	}
	return conn, nil
}

func (e *Exporter) setActiveConn(conn net.Conn) bool {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	closed := e.closed
	if closed {
		return false
	}
	e.connMu.Lock()
	e.activeConn = conn
	e.connMu.Unlock()
	return true
}

func (e *Exporter) clearActiveConn(conn net.Conn) {
	e.connMu.Lock()
	if e.activeConn == conn {
		e.activeConn = nil
	}
	e.connMu.Unlock()
}

func (e *Exporter) failure() {
	if e.options.OnFailure != nil {
		e.options.OnFailure()
	}
}

func responseMessage(queryWire, responseWire []byte, remote, local net.Addr, protocol dnstapwire.SocketProtocol, latency time.Duration, responseAt time.Time) (*dnstapwire.Dnstap, bool) {
	if protocol != 0 && protocol != dnstapwire.SocketProtocol_UDP && protocol != dnstapwire.SocketProtocol_TCP && protocol != dnstapwire.SocketProtocol_DOT && protocol != dnstapwire.SocketProtocol_DOH {
		return nil, false
	}
	queryAddress, queryPort, queryOK := addressAndPort(remote)
	responseAddress, responsePort, responseOK := addressAndPort(local)
	if !queryOK || !responseOK || queryAddress.BitLen() != responseAddress.BitLen() {
		return nil, false
	}
	family := dnstapwire.SocketFamily_INET
	if queryAddress.Is6() {
		family = dnstapwire.SocketFamily_INET6
	}
	if latency < 0 {
		latency = 0
	}
	queryAt := responseAt.Add(-latency)
	messageType := dnstapwire.Message_CLIENT_RESPONSE
	tapType := dnstapwire.Dnstap_MESSAGE
	querySec, responseSec := uint64(queryAt.Unix()), uint64(responseAt.Unix())
	queryNsec, responseNsec := uint32(queryAt.Nanosecond()), uint32(responseAt.Nanosecond())
	queryPortValue, responsePortValue := uint32(queryPort), uint32(responsePort)
	socketFamily := family
	var socketProtocol *dnstapwire.SocketProtocol
	if protocol != 0 {
		socketProtocol = &protocol
	}
	message := &dnstapwire.Message{
		Type:             &messageType,
		SocketFamily:     &socketFamily,
		SocketProtocol:   socketProtocol,
		QueryAddress:     append([]byte(nil), queryAddress.AsSlice()...),
		ResponseAddress:  append([]byte(nil), responseAddress.AsSlice()...),
		QueryPort:        &queryPortValue,
		ResponsePort:     &responsePortValue,
		QueryTimeSec:     &querySec,
		QueryTimeNsec:    &queryNsec,
		QueryMessage:     append([]byte(nil), queryWire...),
		ResponseTimeSec:  &responseSec,
		ResponseTimeNsec: &responseNsec,
		ResponseMessage:  append([]byte(nil), responseWire...),
	}
	return &dnstapwire.Dnstap{Type: &tapType, Message: message}, true
}

func addressAndPort(addr net.Addr) (netip.Addr, uint16, bool) {
	if addr == nil {
		return netip.Addr{}, 0, false
	}
	var port int
	switch value := addr.(type) {
	case *net.UDPAddr:
		if value == nil || value.Port < 0 || value.Port > 65535 {
			return netip.Addr{}, 0, false
		}
		address, ok := netip.AddrFromSlice(value.IP)
		return address.Unmap(), uint16(value.Port), ok
	case *net.TCPAddr:
		if value == nil || value.Port < 0 || value.Port > 65535 {
			return netip.Addr{}, 0, false
		}
		address, ok := netip.AddrFromSlice(value.IP)
		return address.Unmap(), uint16(value.Port), ok
	default:
		var err error
		host, portString, splitErr := net.SplitHostPort(addr.String())
		if splitErr != nil {
			return netip.Addr{}, 0, false
		}
		port, err = strconv.Atoi(portString)
		if err != nil || port < 0 || port > 65535 {
			return netip.Addr{}, 0, false
		}
		address, err := netip.ParseAddr(host)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		return address.Unmap(), uint16(port), true
	}
}
