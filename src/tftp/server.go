package tftp

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dataOpcode      = 3
	ackOpcode       = 4
	errorOpcode     = 5
	optionAckOpcode = 6
	errorUndefined  = 0
	errorNotFound   = 1
	errorAccess     = 2
	errorIllegal    = 4
	errorUnknownTID = 5
	errorOption     = 8
	maxRetries      = 5
)

// Server serves read-only TFTP requests from a confined asset root.
type Server struct {
	Assets       *AssetRoot
	Catalog      CatalogAssetOpener
	Policy       SourcePolicy
	Limits       OptionLimits
	Timeout      time.Duration
	MaxTransfers int
	OnEvent      func(string)
	policyState  *policyState
}

// CatalogAssetOpener opens an exact profile-scoped path from published boot media.
type CatalogAssetOpener interface {
	OpenCatalogAsset(context.Context, string) (*os.File, error)
}

type policyState struct {
	current atomic.Pointer[SourcePolicy]
}

// SetPolicy replaces the listener's source filter for subsequent requests.
func (s *Server) SetPolicy(policy SourcePolicy) {
	if s == nil {
		return
	}
	if s.policyState == nil {
		s.policyState = &policyState{}
	}
	copy := policy
	s.policyState.current.Store(&copy)
}

// ListenAndServe binds the UDP endpoint and stops when ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, address string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("tftp: invalid listener port %d", port)
	}
	packetConn, err := net.ListenPacket("udp", net.JoinHostPort(address, strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("tftp: bind listener: %w", err)
	}
	return s.Serve(ctx, packetConn)
}

// Serve handles TFTP requests on a UDP socket. The socket is owned by Serve
// and closed when the context is cancelled or the method returns.
func (s *Server) Serve(ctx context.Context, listener net.PacketConn) error {
	if s == nil || s.Assets == nil || listener == nil {
		return errors.New("tftp: server, asset root and listener are required")
	}
	if ctx == nil {
		return errors.New("tftp: context is required")
	}
	ctx, cancel := context.WithCancel(ctx)
	state := s.policyState
	if state == nil {
		state = &policyState{}
		s.policyState = state
	}
	maxTransfers := s.MaxTransfers
	if maxTransfers <= 0 {
		maxTransfers = runtime.NumCPU() * 8
		if maxTransfers < 16 {
			maxTransfers = 16
		}
	}
	if state.current.Load() == nil {
		policy := s.Policy
		if !policy.all && len(policy.networks) == 0 {
			policy = DefaultSourcePolicy()
		}
		state.current.Store(&policy)
	}
	transfers := make(chan struct{}, maxTransfers)
	var active sync.WaitGroup
	stopClose := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer func() {
		cancel()
		stopClose()
		_ = listener.Close()
		active.Wait()
	}()
	buffer := make([]byte, requestLimit+1)
	for {
		if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("tftp: set listener deadline: %w", err)
		}
		n, peer, err := listener.ReadFrom(buffer)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			return fmt.Errorf("tftp: receive request: %w", err)
		}
		packet := append([]byte(nil), buffer[:n]...)
		if policy := state.current.Load(); policy == nil || !policy.Allows(peerIP(peer)) {
			s.reportEvent("rejected")
			continue
		}
		request, parseErr := ParseRequest(packet)
		if parseErr != nil {
			s.reportEvent("rejected")
			code, message := uint16(errorIllegal), "Illegal TFTP operation"
			if len(packet) >= 2 && binary.BigEndian.Uint16(packet[:2]) == requestWrite {
				code, message = errorAccess, "Write requests are not permitted"
			}
			responseConn, responseErr := transferPacketConn(listener.LocalAddr(), peer)
			if responseErr != nil {
				continue
			}
			_ = sendTFTPError(responseConn, peer, code, message)
			_ = responseConn.Close()
			continue
		}
		select {
		case transfers <- struct{}{}:
			active.Add(1)
			go func() {
				defer active.Done()
				defer func() { <-transfers }()
				if s.serveRequest(ctx, listener.LocalAddr(), peer, request) {
					s.reportEvent("completed")
				} else if ctx.Err() == nil {
					s.reportEvent("failed")
				}
			}()
		default:
			s.reportEvent("rejected")
			responseConn, responseErr := transferPacketConn(listener.LocalAddr(), peer)
			if responseErr == nil {
				_ = sendTFTPError(responseConn, peer, errorUndefined, "Server is busy")
				_ = responseConn.Close()
			}
		}
	}
}

func (s *Server) serveRequest(ctx context.Context, local net.Addr, peer net.Addr, request Request) bool {
	transferConn, err := transferPacketConn(local, peer)
	if err != nil {
		return false
	}
	defer func() { _ = transferConn.Close() }()
	if request.Opcode == requestWrite {
		_ = sendTFTPError(transferConn, peer, errorAccess, "Write requests are not permitted")
		return false
	}
	file, err := s.openAsset(ctx, request.Filename)
	if err != nil {
		code := uint16(errorAccess)
		if errors.Is(err, os.ErrNotExist) {
			code = errorNotFound
		}
		_ = sendTFTPError(transferConn, peer, code, "Unable to read requested file")
		return false
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		_ = sendTFTPError(transferConn, peer, errorAccess, "Unable to read requested file")
		return false
	}
	transferSize := info.Size()
	if request.Mode == "netascii" {
		transferSize, err = netasciiSize(file)
		if err != nil {
			_ = sendTFTPError(transferConn, peer, errorUndefined, "Unable to read requested file")
			return false
		}
	}
	options, err := NegotiateOptions(request, transferSize, s.Limits)
	if err != nil {
		_ = sendTFTPError(transferConn, peer, errorOption, "Option negotiation failed")
		return false
	}
	defaultTimeout := s.Timeout
	if defaultTimeout <= 0 {
		defaultTimeout = time.Second
	}
	blockSize, windowSize, timeout := negotiatedValues(options, defaultTimeout)
	stopClose := context.AfterFunc(ctx, func() { _ = transferConn.Close() })
	defer stopClose()
	if len(options) > 0 {
		oack, encodeErr := EncodeOptionAcknowledgement(options)
		if encodeErr != nil {
			_ = sendTFTPError(transferConn, peer, errorOption, "Option negotiation failed")
			return false
		}
		if !s.awaitOptionAck(ctx, transferConn, peer, oack, timeout) {
			return false
		}
	}
	reader := io.Reader(file)
	if request.Mode == "netascii" {
		reader = newNetasciiReader(file)
	}
	return s.transfer(ctx, transferConn, peer, reader, blockSize, windowSize, timeout)
}

func (s *Server) reportEvent(outcome string) {
	if s != nil && s.OnEvent != nil {
		s.OnEvent(outcome)
	}
}

func (s *Server) openAsset(ctx context.Context, filename string) (*os.File, error) {
	if strings.HasPrefix(filename, "profiles/") {
		if s.Catalog == nil {
			return nil, os.ErrNotExist
		}
		return s.Catalog.OpenCatalogAsset(ctx, filename)
	}
	return s.Assets.Open(filename)
}

func (s *Server) awaitOptionAck(ctx context.Context, conn net.PacketConn, peer net.Addr, oack []byte, timeout time.Duration) bool {
	for attempt := 0; attempt < maxRetries; attempt++ {
		if _, err := conn.WriteTo(oack, peer); err != nil {
			return false
		}
		packet, addr, err := readTransferPacket(conn, timeout)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return false
		}
		if !samePeer(addr, peer) {
			_ = sendTFTPError(conn, addr, errorUnknownTID, "Unknown transfer ID")
			continue
		}
		if len(packet) == 4 && binary.BigEndian.Uint16(packet[:2]) == ackOpcode && binary.BigEndian.Uint16(packet[2:]) == 0 {
			return true
		}
		if len(packet) >= 2 && binary.BigEndian.Uint16(packet[:2]) == errorOpcode {
			return false
		}
		_ = sendTFTPError(conn, peer, errorIllegal, "Expected acknowledgement")
		return false
	}
	return false
}

func (s *Server) transfer(ctx context.Context, conn net.PacketConn, peer net.Addr, reader io.Reader, blockSize, windowSize int, timeout time.Duration) bool {
	block := uint16(0)
	window := make([][]byte, 0, windowSize)
	finalWindow := false
	for !finalWindow {
		window = window[:0]
		for range windowSize {
			data := make([]byte, blockSize)
			n, err := io.ReadFull(reader, data)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				_ = sendTFTPError(conn, peer, errorUndefined, "Unable to read requested file")
				return false
			}
			block++
			packet := make([]byte, 4+n)
			binary.BigEndian.PutUint16(packet[:2], dataOpcode)
			binary.BigEndian.PutUint16(packet[2:4], block)
			copy(packet[4:], data[:n])
			window = append(window, packet)
			if n < blockSize {
				finalWindow = true
				break
			}
		}
		if !s.sendWindow(ctx, conn, peer, window, block, timeout) {
			return false
		}
	}
	return true
}

func (s *Server) sendWindow(ctx context.Context, conn net.PacketConn, peer net.Addr, packets [][]byte, lastBlock uint16, timeout time.Duration) bool {
	toSend := packets
	firstBlock := binary.BigEndian.Uint16(packets[0][2:4])
	previousBlock := firstBlock - 1
	for attempt := 0; attempt < maxRetries; attempt++ {
		for _, packet := range toSend {
			if _, err := conn.WriteTo(packet, peer); err != nil {
				return false
			}
		}
		packet, addr, err := readTransferPacket(conn, timeout)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return false
		}
		if !samePeer(addr, peer) {
			_ = sendTFTPError(conn, addr, errorUnknownTID, "Unknown transfer ID")
			continue
		}
		if len(packet) >= 2 && binary.BigEndian.Uint16(packet[:2]) == errorOpcode {
			return false
		}
		if len(packet) != 4 || binary.BigEndian.Uint16(packet[:2]) != ackOpcode {
			_ = sendTFTPError(conn, peer, errorIllegal, "Expected acknowledgement")
			return false
		}
		ack := binary.BigEndian.Uint16(packet[2:])
		if ack == lastBlock {
			return true
		}
		toSend = packets
		if ack != previousBlock {
			for index, data := range packets {
				if binary.BigEndian.Uint16(data[2:4]) == ack && index+1 < len(packets) {
					toSend = packets[index+1:]
					break
				}
			}
		}
		if ctx.Err() != nil {
			return false
		}
	}
	return false
}

func negotiatedValues(options []Option, defaultTimeout time.Duration) (int, int, time.Duration) {
	blockSize, windowSize, timeout := defaultBlockSize, 1, defaultTimeout
	for _, option := range options {
		value, _ := strconv.Atoi(option.Value)
		switch option.Name {
		case "blksize":
			blockSize = value
		case "windowsize":
			windowSize = value
		case "timeout":
			timeout = time.Duration(value) * time.Second
		}
	}
	return blockSize, windowSize, timeout
}

func transferPacketConn(local, peer net.Addr) (net.PacketConn, error) {
	remote, ok := peer.(*net.UDPAddr)
	if !ok {
		return nil, errors.New("tftp: unsupported peer address")
	}
	localUDP, _ := local.(*net.UDPAddr)
	bind := &net.UDPAddr{}
	if localUDP != nil {
		bind.IP = append(net.IP(nil), localUDP.IP...)
		bind.Zone = localUDP.Zone
	}
	network := "udp6"
	if remote.IP.To4() != nil {
		network = "udp4"
		bind.Zone = ""
		if bind.IP != nil {
			if ipv4 := bind.IP.To4(); ipv4 != nil {
				bind.IP = ipv4
			} else {
				bind.IP = net.IPv4zero
			}
		}
	} else if bind.IP != nil {
		bind.IP = bind.IP.To16()
	}
	return net.ListenUDP(network, bind)
}

func readTransferPacket(conn net.PacketConn, timeout time.Duration) ([]byte, net.Addr, error) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, nil, err
	}
	buffer := make([]byte, maxBlockSize+4)
	n, addr, err := conn.ReadFrom(buffer)
	return buffer[:n], addr, err
}

func sendTFTPError(conn net.PacketConn, peer net.Addr, code uint16, message string) error {
	packet := []byte{0, errorOpcode, byte(code >> 8), byte(code)}
	packet = append(packet, []byte(message)...)
	packet = append(packet, 0)
	_, err := conn.WriteTo(packet, peer)
	return err
}

func isTimeout(err error) bool {
	var networkError net.Error
	return errors.As(err, &networkError) && networkError.Timeout()
}

func peerIP(peer net.Addr) net.IP {
	if udp, ok := peer.(*net.UDPAddr); ok {
		return udp.IP
	}
	host, _, err := net.SplitHostPort(peer.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}

func samePeer(left, right net.Addr) bool {
	leftUDP, leftOK := left.(*net.UDPAddr)
	rightUDP, rightOK := right.(*net.UDPAddr)
	return leftOK && rightOK && leftUDP.Port == rightUDP.Port && leftUDP.Zone == rightUDP.Zone && leftUDP.IP.Equal(rightUDP.IP)
}

func netasciiSize(file *os.File) (int64, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	reader := newNetasciiReader(file)
	var count int64
	buffer := make([]byte, 8192)
	for {
		n, err := reader.Read(buffer)
		count += int64(n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, err
		}
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	return count, nil
}

type netasciiReader struct {
	reader        *bufio.Reader
	pending       byte
	hasNext       bool
	pendingSource byte
	hasSource     bool
	windows       bool
}

func newNetasciiReader(reader io.Reader) *netasciiReader {
	return newNetasciiReaderWithPlatform(reader, runtime.GOOS == "windows")
}

func newNetasciiReaderWithPlatform(reader io.Reader, windows bool) *netasciiReader {
	return &netasciiReader{reader: bufio.NewReader(reader), windows: windows}
}

func (r *netasciiReader) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	written := 0
	for written < len(buffer) {
		if r.hasNext {
			buffer[written] = r.pending
			r.hasNext = false
			written++
			continue
		}
		current, err := r.readSourceByte()
		if err != nil {
			if written > 0 {
				return written, nil
			}
			return 0, err
		}
		switch current {
		case '\n':
			buffer[written] = '\r'
			r.pending = '\n'
			r.hasNext = true
		case '\r':
			buffer[written] = '\r'
			r.pending = 0
			r.hasNext = true
			if r.windows {
				next, readErr := r.reader.ReadByte()
				if readErr == nil && next == '\n' {
					r.pending = '\n'
				} else if readErr == nil {
					r.pendingSource = next
					r.hasSource = true
				} else if !errors.Is(readErr, io.EOF) {
					return written, readErr
				}
			}
		default:
			buffer[written] = current
		}
		written++
	}
	return written, nil
}

func (r *netasciiReader) readSourceByte() (byte, error) {
	if r.hasSource {
		r.hasSource = false
		return r.pendingSource, nil
	}
	return r.reader.ReadByte()
}
