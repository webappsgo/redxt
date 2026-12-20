package tftp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	requestRead  = 1
	requestWrite = 2
	requestLimit = 65527

	defaultBlockSize = 512
	minBlockSize     = 8
	maxBlockSize     = 65464
	maxWindowSize    = 65535
	maxWindowBytes   = 1 << 20
)

var ErrOptionNegotiation = errors.New("TFTP option negotiation failed")

// Option is one client-proposed TFTP option and value.
type Option struct {
	Name  string
	Value string
}

// Request is a decoded read or write request packet.
type Request struct {
	Opcode   uint16
	Filename string
	Mode     string
	Options  []Option
}

// OptionLimits bounds the transfer parameters a server is willing to accept.
// Zero values use conservative defaults suitable for network boot traffic.
type OptionLimits struct {
	BlockSize   int
	WindowSize  int
	WindowBytes int
}

// ParseRequest decodes an RFC 1350 request and its RFC 2347 option pairs.
func ParseRequest(packet []byte) (Request, error) {
	if len(packet) < 4 || len(packet) > requestLimit {
		return Request{}, fmt.Errorf("invalid TFTP request length %d", len(packet))
	}
	request := Request{Opcode: binary.BigEndian.Uint16(packet[:2])}
	if request.Opcode != requestRead && request.Opcode != requestWrite {
		return Request{}, fmt.Errorf("unsupported TFTP request opcode %d", request.Opcode)
	}
	fields, err := requestFields(packet[2:])
	if err != nil {
		return Request{}, err
	}
	if len(fields) < 2 || len(fields)%2 != 0 || len(fields[0]) == 0 || len(fields[1]) == 0 {
		return Request{}, errors.New("malformed TFTP request fields")
	}
	for _, char := range fields[0] {
		if char > 0x7f {
			return Request{}, errors.New("TFTP filename is not netascii")
		}
	}
	request.Filename = string(fields[0])
	request.Mode = strings.ToLower(string(fields[1]))
	if request.Mode != "octet" && request.Mode != "netascii" {
		return Request{}, fmt.Errorf("unsupported TFTP transfer mode %q", request.Mode)
	}
	seen := make(map[string]struct{}, (len(fields)-2)/2)
	for i := 2; i < len(fields); i += 2 {
		name := strings.ToLower(string(fields[i]))
		value := string(fields[i+1])
		if name == "" || value == "" || !asciiField(name) || !asciiField(value) {
			return Request{}, errors.New("malformed TFTP option")
		}
		if _, exists := seen[name]; exists {
			return Request{}, fmt.Errorf("duplicate TFTP option %q", name)
		}
		seen[name] = struct{}{}
		request.Options = append(request.Options, Option{Name: name, Value: value})
	}
	return request, nil
}

// NegotiateOptions accepts supported options in request order and omits
// unknown options as required by RFC 2347.
func NegotiateOptions(request Request, transferSize int64, limits OptionLimits) ([]Option, error) {
	if transferSize < 0 {
		return nil, errors.New("negative TFTP transfer size")
	}
	if limits.BlockSize == 0 {
		limits.BlockSize = 8192
	}
	if limits.WindowSize == 0 {
		limits.WindowSize = 16
	}
	if limits.WindowBytes == 0 {
		limits.WindowBytes = maxWindowBytes
	}
	if limits.BlockSize < minBlockSize || limits.BlockSize > maxBlockSize || limits.WindowSize < 1 || limits.WindowSize > maxWindowSize {
		return nil, errors.New("invalid TFTP option limits")
	}
	if limits.WindowBytes < defaultBlockSize {
		return nil, errors.New("invalid TFTP window byte limit")
	}
	if limits.BlockSize > limits.WindowBytes {
		limits.BlockSize = limits.WindowBytes
	}
	accepted := make([]Option, 0, len(request.Options))
	for _, option := range request.Options {
		switch option.Name {
		case "blksize":
			value, err := parseOptionNumber(option)
			if err != nil {
				return nil, err
			}
			if value < minBlockSize || value > maxBlockSize {
				return nil, fmt.Errorf("%w: blksize is outside %d..%d", ErrOptionNegotiation, minBlockSize, maxBlockSize)
			}
			if int(value) > limits.BlockSize {
				value = uint64(limits.BlockSize)
			}
			accepted = append(accepted, Option{Name: option.Name, Value: strconv.FormatUint(value, 10)})
		case "timeout":
			value, err := parseOptionNumber(option)
			if err != nil {
				return nil, err
			}
			if value < 1 || value > 255 {
				return nil, fmt.Errorf("%w: timeout is outside 1..255", ErrOptionNegotiation)
			}
			accepted = append(accepted, option)
		case "tsize":
			value, err := parseOptionNumber(option)
			if err != nil {
				return nil, err
			}
			if request.Opcode != requestRead || value != 0 {
				return nil, fmt.Errorf("%w: RRQ tsize must be zero", ErrOptionNegotiation)
			}
			accepted = append(accepted, Option{Name: option.Name, Value: strconv.FormatInt(transferSize, 10)})
		case "windowsize":
			value, err := parseOptionNumber(option)
			if err != nil {
				return nil, err
			}
			if value < 1 || value > maxWindowSize {
				return nil, fmt.Errorf("%w: windowsize is outside 1..%d", ErrOptionNegotiation, maxWindowSize)
			}
			if int(value) > limits.WindowSize {
				value = uint64(limits.WindowSize)
			}
			accepted = append(accepted, Option{Name: option.Name, Value: strconv.FormatUint(value, 10)})
		}
	}
	negotiatedBlockSize := defaultBlockSize
	windowOption := -1
	for index, option := range accepted {
		switch option.Name {
		case "blksize":
			negotiatedBlockSize, _ = strconv.Atoi(option.Value)
		case "windowsize":
			windowOption = index
		}
	}
	if windowOption >= 0 {
		maxWindow := limits.WindowBytes / negotiatedBlockSize
		if maxWindow < 1 {
			maxWindow = 1
		}
		window, _ := strconv.Atoi(accepted[windowOption].Value)
		if window > maxWindow {
			accepted[windowOption].Value = strconv.Itoa(maxWindow)
		}
	}
	return accepted, nil
}

func parseOptionNumber(option Option) (uint64, error) {
	for _, digit := range option.Value {
		if digit < '0' || digit > '9' {
			return 0, fmt.Errorf("%w: invalid %s value", ErrOptionNegotiation, option.Name)
		}
	}
	value, err := strconv.ParseUint(option.Value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid %s value", ErrOptionNegotiation, option.Name)
	}
	return value, nil
}

// EncodeOptionAcknowledgement constructs an RFC 2347 OACK packet.
func EncodeOptionAcknowledgement(options []Option) ([]byte, error) {
	if len(options) == 0 {
		return nil, errors.New("TFTP OACK requires at least one option")
	}
	packet := []byte{0, 6}
	for _, option := range options {
		if option.Name == "" || option.Value == "" || !asciiField(option.Name) || !asciiField(option.Value) {
			return nil, errors.New("invalid TFTP OACK option")
		}
		packet = append(packet, option.Name...)
		packet = append(packet, 0)
		packet = append(packet, option.Value...)
		packet = append(packet, 0)
	}
	return packet, nil
}

func requestFields(data []byte) ([][]byte, error) {
	fields := make([][]byte, 0, 6)
	for len(data) > 0 {
		end := bytes.IndexByte(data, 0)
		if end < 0 {
			return nil, errors.New("unterminated TFTP request field")
		}
		fields = append(fields, data[:end])
		data = data[end+1:]
	}
	return fields, nil
}

func asciiField(value string) bool {
	for _, char := range value {
		if char < 0x20 || char > 0x7e {
			return false
		}
	}
	return true
}
