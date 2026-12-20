package tftp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseRequestDecodesReadOptionsCaseInsensitively(t *testing.T) {
	packet := encodeRequest(requestRead, "boot/loader.efi", "OCTET", []Option{
		{Name: "BLKSIZE", Value: "4096"},
		{Name: "timeout", Value: "3"},
	})
	got, err := ParseRequest(packet)
	if err != nil {
		t.Fatal(err)
	}
	want := Request{
		Opcode:   requestRead,
		Filename: "boot/loader.efi",
		Mode:     "octet",
		Options:  []Option{{Name: "blksize", Value: "4096"}, {Name: "timeout", Value: "3"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseRequest() = %#v, want %#v", got, want)
	}
}

func TestParseRequestAcceptsRFC2347OptionsBeyond512Bytes(t *testing.T) {
	options := make([]Option, 32)
	for index := range options {
		options[index] = Option{Name: fmt.Sprintf("x%d", index), Value: strings.Repeat("v", 32)}
	}
	packet := encodeRequest(requestRead, "loader", "octet", options)
	if len(packet) <= 512 {
		t.Fatalf("request size = %d; test must exceed 512 bytes", len(packet))
	}
	request, err := ParseRequest(packet)
	if err != nil {
		t.Fatalf("ParseRequest() rejected %d-byte RFC 2347 request: %v", len(packet), err)
	}
	if len(request.Options) != len(options) {
		t.Fatalf("parsed %d options, want %d", len(request.Options), len(options))
	}
}

func TestParseRequestRejectsMalformedAndUnsupportedPackets(t *testing.T) {
	valid := encodeRequest(requestRead, "loader", "octet", nil)
	tests := map[string][]byte{
		"too short":             {0, 1, 0},
		"too large":             make([]byte, requestLimit+1),
		"unsupported op":        {0, 3, 'x', 0},
		"non-netascii filename": {0, 1, 0xff, 0, 'o', 'c', 't', 'e', 't', 0},
		"unterminated":          {0, 1, 'x', 0, 'o', 'c', 't', 'e', 't'},
		"empty filename":        {0, 1, 0, 'o', 'c', 't', 'e', 't', 0},
		"unsupported mode":      encodeRequest(requestRead, "loader", "mail", nil),
		"incomplete option":     append(valid, []byte("blksize\x004096")...),
		"duplicate option": encodeRequest(requestRead, "loader", "octet", []Option{
			{Name: "blksize", Value: "512"},
			{Name: "BLKSIZE", Value: "1024"},
		}),
	}
	for name, packet := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRequest(packet); err == nil {
				t.Fatal("ParseRequest succeeded; want an error")
			}
		})
	}
}

func TestNegotiateOptionsClampsSupportedValuesAndIgnoresUnknown(t *testing.T) {
	request := Request{Opcode: requestRead, Options: []Option{
		{Name: "blksize", Value: "12000"},
		{Name: "unknown", Value: "client-specific"},
		{Name: "timeout", Value: "3"},
		{Name: "tsize", Value: "0"},
		{Name: "windowsize", Value: "128"},
	}}
	got, err := NegotiateOptions(request, 123456, OptionLimits{BlockSize: 4096, WindowSize: 32})
	if err != nil {
		t.Fatal(err)
	}
	want := []Option{
		{Name: "blksize", Value: "4096"},
		{Name: "timeout", Value: "3"},
		{Name: "tsize", Value: "123456"},
		{Name: "windowsize", Value: "32"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NegotiateOptions() = %#v, want %#v", got, want)
	}
}

func TestNegotiateOptionsRejectsInvalidKnownOptions(t *testing.T) {
	tests := []Option{{Name: "blksize", Value: "7"}, {Name: "blksize", Value: "+512"}, {Name: "timeout", Value: "256"}, {Name: "tsize", Value: "1"}, {Name: "windowsize", Value: "0"}}
	for _, option := range tests {
		t.Run(option.Name, func(t *testing.T) {
			request := Request{Opcode: requestRead, Options: []Option{option}}
			if _, err := NegotiateOptions(request, 10, OptionLimits{}); !errors.Is(err, ErrOptionNegotiation) {
				t.Fatalf("NegotiateOptions() error = %v, want option negotiation error", err)
			}
		})
	}
	request := Request{Opcode: requestWrite, Options: []Option{{Name: "tsize", Value: "0"}}}
	if _, err := NegotiateOptions(request, 10, OptionLimits{}); !errors.Is(err, ErrOptionNegotiation) {
		t.Fatalf("WRQ tsize error = %v, want option negotiation error", err)
	}
}

func TestNegotiateOptionsBoundsWindowMemory(t *testing.T) {
	request := Request{Opcode: requestRead, Options: []Option{
		{Name: "windowsize", Value: "65535"},
		{Name: "blksize", Value: "8"},
	}}
	got, err := NegotiateOptions(request, 0, OptionLimits{BlockSize: 65464, WindowSize: 65535, WindowBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	want := []Option{{Name: "windowsize", Value: "64"}, {Name: "blksize", Value: "8"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NegotiateOptions() = %#v, want %#v", got, want)
	}
}

func TestNegotiateOptionsClampsBlockSizeToMemoryBudget(t *testing.T) {
	request := Request{Opcode: requestRead, Options: []Option{
		{Name: "blksize", Value: "65464"},
		{Name: "windowsize", Value: "65535"},
	}}
	got, err := NegotiateOptions(request, 0, OptionLimits{BlockSize: 65464, WindowSize: 65535, WindowBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	want := []Option{{Name: "blksize", Value: "512"}, {Name: "windowsize", Value: "1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NegotiateOptions() = %#v, want %#v", got, want)
	}
	if _, err := NegotiateOptions(request, 0, OptionLimits{BlockSize: 65464, WindowSize: 65535, WindowBytes: 511}); err == nil {
		t.Fatal("NegotiateOptions accepted a memory budget below the base TFTP block size")
	}
}

func TestEncodeOptionAcknowledgement(t *testing.T) {
	got, err := EncodeOptionAcknowledgement([]Option{{Name: "blksize", Value: "1024"}, {Name: "tsize", Value: "3"}})
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(got[:2]) != 6 || string(got[2:]) != "blksize\x001024\x00tsize\x003\x00" {
		t.Fatalf("unexpected OACK bytes %v", got)
	}
	if _, err := EncodeOptionAcknowledgement(nil); err == nil {
		t.Fatal("empty OACK succeeded")
	}
}

func encodeRequest(opcode uint16, filename, mode string, options []Option) []byte {
	packet := make([]byte, 2)
	binary.BigEndian.PutUint16(packet, opcode)
	packet = append(packet, filename...)
	packet = append(packet, 0)
	packet = append(packet, mode...)
	packet = append(packet, 0)
	for _, option := range options {
		packet = append(packet, option.Name...)
		packet = append(packet, 0)
		packet = append(packet, option.Value...)
		packet = append(packet, 0)
	}
	return packet
}
