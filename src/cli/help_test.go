package cli

import (
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/i18n"
)

// TestHelpListsEveryFlag guards the PART 8 rule that the server command
// set is fixed: every flag the parser accepts must be documented.
func TestHelpListsEveryFlag(t *testing.T) {
	help := Help("redxt", "en")
	for _, flag := range completionFlags {
		if !strings.Contains(help, flag) {
			t.Fatalf("--help does not document %q", flag)
		}
	}
	for _, section := range []string{"Usage:", "Information:", "Shell Integration:", "Server Configuration:", "Service Management:"} {
		if !strings.Contains(help, section) {
			t.Fatalf("--help is missing the %q section", section)
		}
	}
}

// TestHelpUsesTheInvokedName covers the renaming rule for help output.
func TestHelpUsesTheInvokedName(t *testing.T) {
	help := Help("mydns", "en")
	if strings.Contains(help, "redxt") {
		t.Fatalf("--help leaked the project name: %q", help)
	}
	if !strings.Contains(help, "mydns [flags]") {
		t.Fatalf("--help usage line is missing the invoked name: %q", help)
	}
}

// TestMaintenanceHelp checks the PART 24 maintenance block documents
// every subcommand and resolves the real backup directory.
func TestMaintenanceHelp(t *testing.T) {
	out := MaintenanceHelp("redxt", "/var/backups/redxt/", "en")
	for _, subcommand := range []string{"backup [file]", "backup test [file]", "restore [file]", "update [cmd]", "mode <mode>", "setup", "pgp export private | import FILE | delete", "security export TRACKING_ID [--output FILE]", "token - Show masked server.operator_token (`adm_` plus its last 4 characters)", "scheduler list | show <id> | history <id> - Read-only scheduled task and history views", "config show - Print merged configuration with source; secrets are masked"} {
		if !strings.Contains(out, subcommand) {
			t.Fatalf("--maintenance help does not document %q: %q", subcommand, out)
		}
	}
	if !strings.Contains(out, "Default: /var/backups/redxt/redxt_backup_YYYY-MM-DD_HHMMSS.tar.gz[.enc]") {
		t.Fatalf("--maintenance help has the wrong default backup path: %q", out)
	}
	if !strings.Contains(out, "  redxt --maintenance setup\n") {
		t.Fatalf("--maintenance help is missing the examples block: %q", out)
	}
}

// TestUpdateHelp checks the PART 24 update block and its conditional
// "Latest" line.
func TestUpdateHelp(t *testing.T) {
	tests := []struct {
		name       string
		current    string
		latest     string
		wantLatest bool
	}{
		{name: "no check made", current: "1.0.0", latest: "", wantLatest: false},
		{name: "already current", current: "1.0.0", latest: "1.0.0", wantLatest: false},
		{name: "newer release", current: "1.0.0", latest: "1.1.0", wantLatest: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := UpdateHelp("redxt", tt.current, "stable", tt.latest, "en")
			if !strings.Contains(out, "branch <name>") {
				t.Fatalf("--update help does not document branch: %q", out)
			}
			if !strings.Contains(out, "devel") || !strings.Contains(out, "development") {
				t.Fatalf("--update help does not document the canonical rolling channel and aliases: %q", out)
			}
			if got := strings.Contains(out, "Latest:"); got != tt.wantLatest {
				t.Fatalf("Latest line present = %v, want %v: %q", got, tt.wantLatest, out)
			}
		})
	}
}

func TestShellHelp(t *testing.T) {
	out := ShellHelp("redxt", "en")
	for _, subcommand := range []string{"completions [SHELL]", "init [SHELL]"} {
		if !strings.Contains(out, subcommand) {
			t.Fatalf("--shell help does not document %q: %q", subcommand, out)
		}
	}
	for _, shell := range SupportedShells() {
		if !strings.Contains(out, shell) {
			t.Fatalf("--shell help does not list %q: %q", shell, out)
		}
	}
}

func TestServerHelpIsLocalized(t *testing.T) {
	for _, tt := range []struct {
		name string
		text string
		want string
	}{
		{name: "help", text: Help("redxt", "es"), want: "Configuración del servidor:"},
		{name: "maintenance", text: MaintenanceHelp("redxt", "/var/backups", "es"), want: "Comandos de mantenimiento:"},
		{name: "update", text: UpdateHelp("redxt", "1.0.0", "stable", "", "es"), want: "Administración de actualizaciones:"},
		{name: "shell", text: ShellHelp("redxt", "es"), want: "Comandos de integración con la shell:"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(tt.text, tt.want) {
				t.Fatalf("%s help is not localized: missing %q in %q", tt.name, tt.want, tt.text)
			}
		})
	}
}

func TestHelpCatalogsAreLocalizedForEverySupportedLanguage(t *testing.T) {
	english := Help("redxt", "en")
	for _, language := range i18n.Supported() {
		if language == "en" {
			continue
		}
		output := Help("redxt", language)
		if output == english {
			t.Errorf("server help for %q fell back to English", language)
		}
		for _, key := range []string{"cli.help_text", "cli.maintenance_help_text", "cli.update_help_text", "cli.shell_help_text"} {
			if got := i18n.Translate(language, key); got == "" || got == i18n.Translate("en", key) {
				t.Errorf("locale %q does not translate %s", language, key)
			}
		}
	}
}
