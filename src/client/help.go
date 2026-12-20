package main

import (
	"fmt"
	"strings"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/shellcomp"
	"github.com/webappsgo/redxt/src/common/version"
)

// shellSpec is the completion surface for redxt-cli, shared by the
// --shell completions/init subcommands and the --help renderer below,
// so the two can never drift apart.
var shellSpec = shellcomp.Spec{
	Flags: []string{
		"--help", "--version", "--shell", "--server", "--token",
		"--token-file", "--user", "--config", "--update", "--debug", "--color", "--lang",
		"--zone", "--key-name", "--key-secret-file", "--sig0-private-key-file", "--sig0-public-key-file", "--algorithm", "--tcp", "--timeout",
	},
	FileFlags: []string{"--token-file", "--key-secret-file", "--sig0-private-key-file", "--sig0-public-key-file"},
	EnumFlags: map[string][]string{
		"--shell":     {"completions", "init", "help"},
		"--update":    {"check", "yes"},
		"--color":     {"auto", "on", "off"},
		"--algorithm": {"hmac-sha512", "hmac-sha384", "hmac-sha256", "hmac-sha224", "hmac-sha1", "hmac-md5"},
	},
}

// Help renders the redxt-cli --help output defined in AI.md PART 33
// "--help Output". name is the actual binary name, so a renamed binary
// documents itself correctly.
func Help(name string, language ...string) string {
	lang := i18n.ResolveOutputLanguage(firstLanguage(language), "")
	serverDefault := i18n.Translate(lang, "client_help.server_default")
	if site := version.OfficialSite(); site != "" {
		serverDefault = site
	}
	return i18n.TranslateFormat(lang, "client_help.text", map[string]string{
		"program":        name,
		"version":        version.Version(),
		"server_default": serverDefault,
		"shells":         strings.Join(shellcomp.Shells(), ", "),
	})
}

// ShellHelp renders the --shell help output.
func ShellHelp(name string, language ...string) string {
	lang := i18n.ResolveOutputLanguage(firstLanguage(language), "")
	return i18n.TranslateFormat(lang, "client_help.shell_text", map[string]string{
		"program": name,
		"shells":  strings.Join(shellcomp.Shells(), ", "),
	})
}

func firstLanguage(language []string) string {
	if len(language) == 0 {
		return ""
	}
	return language[0]
}

func clientBootstrapLanguage(args []string) string {
	flagLanguage := ""
	for i, arg := range args {
		if strings.HasPrefix(arg, "--lang=") {
			flagLanguage = strings.TrimPrefix(arg, "--lang=")
		} else if arg == "--lang" && i+1 < len(args) {
			flagLanguage = args[i+1]
		}
	}
	return i18n.ResolveOutputLanguage(flagLanguage, "")
}

// VersionLine renders the redxt-cli --version output defined in AI.md
// PART 33: "{project_name}-cli {project_version} ({commit_sha}) built
// {build_date}", using the actual (possibly renamed) binary name.
func VersionLine(name string) string {
	return fmt.Sprintf("%s %s (%s) built %s\n", name, version.Version(), version.Commit(), version.BuildDate())
}

// UserAgent returns the outbound HTTP User-Agent. Per AI.md PART 33 the
// internal project name is hardcoded even though the binary is
// renameable, so clients can be identified server-side regardless of
// what the user named the file.
func UserAgent() string {
	return "redxt-cli/" + version.Version()
}
