package main

import (
	"fmt"
	"strings"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/shellcomp"
	"github.com/webappsgo/redxt/src/common/version"
)

// shellSpec is the completion surface for redxt-agent, shared by the
// --shell completions/init subcommands and the --help renderer below,
// so the two can never drift apart.
var shellSpec = shellcomp.Spec{
	Flags: []string{
		"--help", "--version", "--shell", "--config", "--data", "--log",
		"--server", "--token-file", "--org", "--mode", "--debug", "--color", "--lang",
		"--status", "--service", "--update",
	},
	DirFlags:  []string{"--config", "--data", "--log"},
	FileFlags: []string{"--token-file"},
	EnumFlags: map[string][]string{
		"--shell":   {"completions", "init", "help"},
		"--service": {"start", "stop", "restart", "reload", "--install", "--uninstall", "--disable", "--help"},
		"--mode":    {"production", "development", "debug"},
		"--color":   {"auto", "on", "off"},
		"--update":  {"check", "yes"},
	},
}

// Help renders the localized redxt-agent --help output defined in AI.md PART 33.
func Help(name, lang string) string {
	return i18n.TranslateFormat(lang, "agent_help.text", map[string]string{
		"program": name,
		"version": version.Version(),
	}) + "\n"
}

// ShellHelp renders the localized --shell help output.
func ShellHelp(name, lang string) string {
	return i18n.TranslateFormat(lang, "agent_help.shell_text", map[string]string{
		"program": name,
		"shells":  strings.Join(shellcomp.Shells(), ", "),
	}) + "\n"
}

// VersionLine renders the redxt-agent --version output, matching the
// server and CLI binaries' shared format: "{name} {version} ({commit})
// built {build_date}".
func VersionLine(name string) string {
	return fmt.Sprintf("%s %s (%s) built %s\n", name, version.Version(), version.Commit(), version.BuildDate())
}

// UserAgent returns the outbound HTTP User-Agent. Per AI.md PART 33 the
// internal project name is hardcoded even though the binary is
// renameable, so the server can identify agents regardless of what the
// user named the file.
func UserAgent() string {
	return "redxt-agent/" + version.Version()
}
