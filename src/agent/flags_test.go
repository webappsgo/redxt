package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseBasicFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want Options
	}{
		{
			name: "help short",
			args: []string{"-h"},
			want: Options{Help: true, Color: "auto"},
		},
		{
			name: "version long",
			args: []string{"--version"},
			want: Options{Version: true, Color: "auto"},
		},
		{
			name: "server and token file",
			args: []string{"--server", "https://example.com", "--token-file", "-"},
			want: Options{Server: "https://example.com", TokenFile: "-", Color: "auto"},
		},
		{
			name: "organization scope",
			args: []string{"--org", "acme-team"},
			want: Options{Org: "acme-team", Color: "auto"},
		},
		{
			name: "equals syntax",
			args: []string{"--server=https://example.com"},
			want: Options{Server: "https://example.com", Color: "auto"},
		},
		{
			name: "status flag",
			args: []string{"--status"},
			want: Options{Status: true, Color: "auto"},
		},
		{
			name: "update yes",
			args: []string{"--update", "yes"},
			want: Options{Update: "yes", Color: "auto"},
		},
		{
			name: "service install",
			args: []string{"--service", "--install"},
			want: Options{Service: "--install", Color: "auto"},
		},
		{
			name: "service start",
			args: []string{"--service", "start"},
			want: Options{Service: "start", Color: "auto"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var errOut bytes.Buffer
			got, err := Parse("redxt-agent", tt.args, &errOut)
			if err != nil {
				t.Fatalf("Parse() error: %v", err)
			}
			if got.Help != tt.want.Help || got.Version != tt.want.Version ||
				got.Server != tt.want.Server || got.TokenFile != tt.want.TokenFile ||
				got.Org != tt.want.Org ||
				got.Color != tt.want.Color || got.Status != tt.want.Status ||
				got.Update != tt.want.Update || got.Service != tt.want.Service {
				t.Errorf("Parse() = %+v, want %+v", *got, tt.want)
			}
		})
	}
}

func TestParseRejectsTokenArgument(t *testing.T) {
	var errOut bytes.Buffer
	if _, err := Parse("redxt-agent", []string{"--token", "secret"}, &errOut); err == nil {
		t.Fatal("Parse() accepted a credential in process arguments")
	}
}

func TestParseRejectsInvalidUpdateAction(t *testing.T) {
	var errOut bytes.Buffer
	if _, err := Parse("redxt-agent", []string{"--update", "later"}, &errOut); err == nil {
		t.Fatal("Parse() accepted an unsupported update action")
	}
}

func TestParseShellPositional(t *testing.T) {
	var errOut bytes.Buffer
	got, err := Parse("redxt-agent", []string{"--shell", "completions", "bash"}, &errOut)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if got.Shell != "completions" || got.ShellName != "bash" {
		t.Errorf("Parse() Shell=%q ShellName=%q, want completions/bash", got.Shell, got.ShellName)
	}
}

func TestDebugFlag(t *testing.T) {
	var errOut bytes.Buffer

	opts, err := Parse("redxt-agent", nil, &errOut)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if opts.DebugFlag() != nil {
		t.Error("DebugFlag() should be nil when --debug was never given")
	}

	opts, err = Parse("redxt-agent", []string{"--debug"}, &errOut)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if opts.DebugFlag() == nil || *opts.DebugFlag() != true {
		t.Error("DebugFlag() should be true when --debug was given")
	}
}

func TestParseInvalidFlag(t *testing.T) {
	var errOut bytes.Buffer
	if _, err := Parse("redxt-agent", []string{"--bogus"}, &errOut); err == nil {
		t.Fatal("Parse() expected error for unknown flag")
	}
	if !strings.HasPrefix(errOut.String(), "Error: ") {
		t.Fatalf("stderr = %q, want an Error: diagnostic", errOut.String())
	}
}

func TestBooleanFlagsUseSharedAliasesAndConfigFallback(t *testing.T) {
	var errOut bytes.Buffer
	set, err := Parse("redxt-agent", []string{"--debug=affirmative"}, &errOut)
	if err != nil || set.DebugFlag() == nil || !*set.DebugFlag() {
		t.Fatalf("extended debug flag = %#v, error = %v", set, err)
	}
	unset, err := Parse("redxt-agent", []string{"--debug=invalid"}, &errOut)
	if err != nil || unset.DebugFlag() != nil {
		t.Fatalf("invalid config debug flag did not fall through: %#v, error = %v", unset, err)
	}
	if _, err := Parse("redxt-agent", []string{"--status=none"}, &errOut); err == nil {
		t.Fatal("strict status flag accepted an invalid boolean")
	}
}

func TestParseCommandLeftover(t *testing.T) {
	var errOut bytes.Buffer
	got, err := Parse("redxt-agent", []string{"status"}, &errOut)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if len(got.Args) != 1 || got.Args[0] != "status" {
		t.Errorf("Parse() Args = %v, want [status]", got.Args)
	}
}

func TestBinaryName(t *testing.T) {
	if got := BinaryName(); got == "" {
		t.Error("BinaryName() returned empty string")
	}
}
