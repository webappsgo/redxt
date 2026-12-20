package dhcpv6

import (
	"errors"
	"reflect"
	"testing"
)

func TestPXEArchitectureTypes(t *testing.T) {
	tests := []struct {
		name        string
		options     []Option
		present     bool
		want        []uint16
		wantInvalid bool
	}{
		{name: "option absent"},
		{name: "single BIOS architecture", options: []Option{{Code: OptionClientArchitectureType, Data: []byte{0, 0}}}, present: true, want: []uint16{0}},
		{name: "ordered architecture preferences", options: []Option{{Code: OptionClientArchitectureType, Data: []byte{0, 9, 0, 6, 0, 12}}}, present: true, want: []uint16{9, 6, 12}},
		{name: "empty option", options: []Option{{Code: OptionClientArchitectureType}}, present: true, wantInvalid: true},
		{name: "odd option length", options: []Option{{Code: OptionClientArchitectureType, Data: []byte{0, 9, 0}}}, present: true, wantInvalid: true},
		{name: "duplicate option", options: []Option{{Code: OptionClientArchitectureType, Data: []byte{0, 9}}, {Code: OptionClientArchitectureType, Data: []byte{0, 12}}}, present: true, wantInvalid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, present, err := PXEArchitectureTypes(test.options)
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
		options     []Option
		want        bool
		wantInvalid bool
	}{
		{name: "option absent"},
		{name: "iPXE class", options: []Option{{Code: OptionUserClass, Data: []byte{0, 4, 'i', 'P', 'X', 'E'}}}, want: true},
		{name: "class after another class", options: []Option{{Code: OptionUserClass, Data: []byte{0, 3, 'a', 'b', 'c', 0, 4, 'i', 'P', 'X', 'E'}}}, want: true},
		{name: "empty option", options: []Option{{Code: OptionUserClass}}, wantInvalid: true},
		{name: "truncated length", options: []Option{{Code: OptionUserClass, Data: []byte{0}}}, wantInvalid: true},
		{name: "zero length class", options: []Option{{Code: OptionUserClass, Data: []byte{0, 0}}}},
		{name: "truncated class", options: []Option{{Code: OptionUserClass, Data: []byte{0, 4, 'i', 'P'}}}, wantInvalid: true},
		{name: "duplicate option", options: []Option{{Code: OptionUserClass, Data: []byte{0, 4, 'i', 'P', 'X', 'E'}}, {Code: OptionUserClass, Data: []byte{0, 4, 'i', 'P', 'X', 'E'}}}, wantInvalid: true},
		{name: "malformed data after iPXE", options: []Option{{Code: OptionUserClass, Data: []byte{0, 4, 'i', 'P', 'X', 'E', 0}}}, wantInvalid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := HasIPXEUserClass(test.options)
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
