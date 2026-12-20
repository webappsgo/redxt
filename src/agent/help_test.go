package main

import (
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/version"
)

func TestHelpMentionsBinaryName(t *testing.T) {
	out := Help("myagent", "en")
	if !strings.Contains(out, "myagent") {
		t.Error("Help() does not mention the renamed binary name")
	}
	if !strings.Contains(out, "--server") || !strings.Contains(out, "--token-file") || strings.Contains(out, "--token TOKEN") {
		t.Error("Help() missing documented flags")
	}
	if !strings.Contains(out, "--status") {
		t.Error("Help() missing --status flag")
	}
}

func TestHelpIncludesServiceManagement(t *testing.T) {
	out := Help("redxt-agent", "en")
	if !strings.Contains(out, "--service CMD") {
		t.Error("Help() missing service management flag")
	}
	if !strings.Contains(out, "--update [CMD]") || !strings.Contains(out, "Check/perform self-update") {
		t.Error("Help() missing documented update command")
	}
}

func TestShellHelpMentionsShells(t *testing.T) {
	out := ShellHelp("redxt-agent", "en")
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		if !strings.Contains(out, shell) {
			t.Errorf("ShellHelp() missing shell %q", shell)
		}
	}
}

func TestVersionLineFormat(t *testing.T) {
	version.Set("1.2.3", "abc1234", "0", "redxt.us")
	line := VersionLine("redxt-agent")
	want := "redxt-agent 1.2.3 (abc1234) built unknown\n"
	if line != want {
		t.Errorf("VersionLine() = %q, want %q", line, want)
	}
}

func TestVersionLineRenamedBinary(t *testing.T) {
	version.Set("1.2.3", "abc1234", "0", "redxt.us")
	line := VersionLine("myagent")
	if !strings.HasPrefix(line, "myagent 1.2.3") {
		t.Errorf("VersionLine() = %q, want prefix %q", line, "myagent 1.2.3")
	}
}

func TestUserAgentIgnoresBinaryRename(t *testing.T) {
	version.Set("1.2.3", "abc1234", "0", "redxt.us")
	ua := UserAgent()
	if ua != "redxt-agent/1.2.3" {
		t.Errorf("UserAgent() = %q, want redxt-agent/1.2.3", ua)
	}
}

func TestHelpUsesLocaleAndPreservesProgramName(t *testing.T) {
	out := Help("renamed-agent", "ja")
	for _, want := range []string{"renamed-agent", "使用法:", "コマンド:", "--token-file PATH", "--status"} {
		if !strings.Contains(out, want) {
			t.Errorf("Japanese help missing %q", want)
		}
	}
}

func TestShellHelpUsesLocale(t *testing.T) {
	out := ShellHelp("renamed-agent", "ja")
	for _, want := range []string{"renamed-agent", "使用法:", "シェル:", "例:"} {
		if !strings.Contains(out, want) {
			t.Errorf("Japanese shell help missing %q", want)
		}
	}
}
