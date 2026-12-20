package dhcpv4

import (
	"errors"
	"reflect"
	"testing"
)

func TestPXEArchitectureTypes(t *testing.T) {
	tests := []struct {
		name        string
		data        []byte
		present     bool
		want        []uint16
		wantInvalid bool
	}{
		{name: "option absent"},
		{name: "single BIOS architecture", data: []byte{0, 0}, present: true, want: []uint16{0}},
		{name: "ordered architecture preferences", data: []byte{0, 9, 0, 6, 0, 11}, present: true, want: []uint16{9, 6, 11}},
		{name: "empty option", present: true, wantInvalid: true},
		{name: "odd option length", data: []byte{0, 9, 0}, present: true, wantInvalid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options := map[byte][]byte{}
			if test.present {
				options[OptionClientSystemArchitecture] = test.data
			}
			got, present, err := PXEArchitectureTypes(options)
			if test.wantInvalid {
				if !errors.Is(err, ErrMalformedPacket) {
					t.Fatalf("PXEArchitectureTypes() error = %v, want malformed packet", err)
				}
				return
			}
			if err != nil || present != test.present || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("PXEArchitectureTypes() = (%v, %v, %v), want (%v, %v, nil)", got, present, err, test.want, test.present)
			}
		})
	}
}

func TestHasIPXEUserClass(t *testing.T) {
	tests := []struct {
		name        string
		data        []byte
		present     bool
		want        bool
		wantInvalid bool
	}{
		{name: "option absent"},
		{name: "iPXE class", data: []byte{4, 'i', 'P', 'X', 'E'}, present: true, want: true},
		{name: "class after another class", data: []byte{3, 'a', 'b', 'c', 4, 'i', 'P', 'X', 'E'}, present: true, want: true},
		{name: "different class", data: []byte{4, 'P', 'X', 'E', 'E'}, present: true},
		{name: "empty option", present: true, wantInvalid: true},
		{name: "zero length class", data: []byte{0}, present: true, wantInvalid: true},
		{name: "truncated class", data: []byte{4, 'i', 'P'}, present: true, wantInvalid: true},
		{name: "malformed data after iPXE", data: []byte{4, 'i', 'P', 'X', 'E', 0}, present: true, wantInvalid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options := map[byte][]byte{}
			if test.present {
				options[OptionUserClass] = test.data
			}
			got, err := HasIPXEUserClass(options)
			if test.wantInvalid {
				if !errors.Is(err, ErrMalformedPacket) {
					t.Fatalf("HasIPXEUserClass() error = %v, want malformed packet", err)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("HasIPXEUserClass() = (%v, %v), want (%v, nil)", got, err, test.want)
			}
		})
	}
}
