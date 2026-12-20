package clioutput

import (
	"bytes"
	"testing"
)

func TestPrefixErrorOutput(t *testing.T) {
	var output bytes.Buffer
	writer := PrefixErrorOutput(&output)
	if _, err := writer.Write([]byte("flag provided but not defined: -unknown\n")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if got, want := output.String(), "Error: flag provided but not defined: -unknown\n"; got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}
