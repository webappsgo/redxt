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
			name: "server and token",
			args: []string{"--server", "https://example.com", "--token", "abc"},
			want: Options{Server: "https://example.com", Token: "abc", Color: "auto"},
		},
		{
			name: "equals syntax",
			args: []string{"--server=https://example.com", "--color=yes"},
			want: Options{Server: "https://example.com", Color: "yes"},
		},
		{
			name: "update check",
			args: []string{"--update", "check"},
			want: Options{Update: "check", Color: "auto"},
		},
		{
			name: "positional command",
			args: []string{"health"},
			want: Options{Color: "auto", Args: []string{"health"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var errBuf bytes.Buffer
			got, err := Parse("redxt-cli", tt.args, &errBuf)
			if err != nil {
				t.Fatalf("Parse() error: %v (stderr: %s)", err, errBuf.String())
			}
			if got.Help != tt.want.Help || got.Version != tt.want.Version ||
				got.Server != tt.want.Server || got.Token != tt.want.Token ||
				got.Color != tt.want.Color || got.Update != tt.want.Update {
				t.Errorf("Parse() = %+v, want %+v", *got, tt.want)
			}
			if len(got.Args) != len(tt.want.Args) {
				t.Errorf("Parse() Args = %v, want %v", got.Args, tt.want.Args)
			}
		})
	}
}

func TestParseUsageUsesBootstrapLanguage(t *testing.T) {
	var errOut bytes.Buffer
	_, err := Parse("redxt-cli", []string{"--unknown", "--lang", "ja"}, &errOut)
	if err == nil {
		t.Fatal("Parse() succeeded with an unknown flag")
	}
	if !strings.Contains(errOut.String(), "使用法:") {
		t.Fatalf("usage = %q, want Japanese help", errOut.String())
	}
}

func TestParseShellPositional(t *testing.T) {
	var errBuf bytes.Buffer
	got, err := Parse("redxt-cli", []string{"--shell", "completions", "bash"}, &errBuf)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if got.Shell != "completions" {
		t.Errorf("Shell = %q, want completions", got.Shell)
	}
	if got.ShellName != "bash" {
		t.Errorf("ShellName = %q, want bash", got.ShellName)
	}
}

func TestParseRejectsInvalidUpdateMode(t *testing.T) {
	var errBuf bytes.Buffer
	if _, err := Parse("redxt-cli", []string{"--update", "later"}, &errBuf); err == nil {
		t.Fatal("Parse() accepted an invalid --update value")
	}
	if !strings.Contains(errBuf.String(), `Error: Invalid --update value "later"; use check or yes.`) ||
		!strings.Contains(errBuf.String(), "Usage: redxt-cli [flags] [health|dns update]") {
		t.Fatalf("invalid update mode error = %q, want diagnostic and usage hint", errBuf.String())
	}
}

func TestParseInvalidUpdateModeUsesRequestedLanguage(t *testing.T) {
	var errBuf bytes.Buffer
	if _, err := Parse("redxt-cli", []string{"--lang", "ja", "--update", "later"}, &errBuf); err == nil {
		t.Fatal("Parse() accepted an invalid --update value")
	}
	if !strings.Contains(errBuf.String(), "エラー:") || !strings.Contains(errBuf.String(), "使用法:") || strings.Contains(errBuf.String(), "Invalid --update") {
		t.Fatalf("invalid update mode error = %q, want Japanese diagnostic and usage hint", errBuf.String())
	}
}

func TestDebugFlag(t *testing.T) {
	var errBuf bytes.Buffer

	unset, err := Parse("redxt-cli", nil, &errBuf)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if unset.DebugFlag() != nil {
		t.Error("DebugFlag() should be nil when --debug was never given")
	}

	set, err := Parse("redxt-cli", []string{"--debug"}, &errBuf)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	flag := set.DebugFlag()
	if flag == nil || *flag != true {
		t.Errorf("DebugFlag() = %v, want pointer to true", flag)
	}
}

func TestParseInvalidFlag(t *testing.T) {
	var errBuf bytes.Buffer
	if _, err := Parse("redxt-cli", []string{"--nope"}, &errBuf); err == nil {
		t.Fatal("Parse() expected error for unknown flag")
	}
	if !strings.HasPrefix(errBuf.String(), "Error: ") {
		t.Fatalf("stderr = %q, want an Error: diagnostic", errBuf.String())
	}
}

func TestBooleanFlagsUseSharedAliasesAndConfigFallback(t *testing.T) {
	var errBuf bytes.Buffer
	set, err := Parse("redxt-cli", []string{"--debug=affirmative"}, &errBuf)
	if err != nil || set.DebugFlag() == nil || !*set.DebugFlag() {
		t.Fatalf("extended debug flag = %#v, error = %v", set, err)
	}
	unset, err := Parse("redxt-cli", []string{"--debug=invalid"}, &errBuf)
	if err != nil || unset.DebugFlag() != nil {
		t.Fatalf("invalid config debug flag did not fall through: %#v, error = %v", unset, err)
	}
	if _, err := Parse("redxt-cli", []string{"--help=none"}, &errBuf); err == nil {
		t.Fatal("strict help flag accepted an invalid boolean")
	}
}

func TestBinaryName(t *testing.T) {
	if BinaryName() == "" {
		t.Error("BinaryName() returned empty string")
	}
}
