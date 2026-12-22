package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	outputcolor "github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/display"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/serverresolve"
	"github.com/webappsgo/redxt/src/common/shellcomp"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/paths"
)

// IO groups the streams Run reads from and writes to, so tests never
// touch the real stdio.
type IO struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
}

// Run parses args and executes the corresponding redxt-cli behavior,
// returning the process exit code.
func Run(args []string, io IO) int {
	name := BinaryName()
	completePendingCLIUpdate(io.Err)

	opts, err := Parse(name, args, io.Err)
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if opts.Help {
		_, _ = fmt.Fprint(io.Out, Help(name, clientBootstrapLanguage(args)))
		return 0
	}
	if opts.Version {
		_, _ = fmt.Fprint(io.Out, VersionLine(name))
		return 0
	}
	if opts.Shell != "" {
		if opts.Shell == "help" {
			_, _ = fmt.Fprint(io.Out, ShellHelp(name, clientBootstrapLanguage(args)))
			return 0
		}
		return runShell(opts, name, io, clientOutputLanguage(opts))
	}
	if len(opts.Args) > 0 && opts.Args[0] == "dns" {
		lang := i18n.ResolveOutputLanguage(opts.Lang, "")
		if !hasHelpFlag(opts.Args) {
			lang = clientOutputLanguage(opts)
		}
		return runDNSCommand(opts.Args[1:], io, lang)
	}
	if len(opts.Args) == 0 && opts.Update == "" && opts.TokenFile == "" && display.DetectDisplayEnv().Mode != display.DisplayModeTUI {
		_, _ = fmt.Fprint(io.Out, Help(name, clientBootstrapLanguage(args)))
		return 0
	}
	if len(opts.Args) > 0 && opts.Args[0] != "health" {
		writeClientUnknownCommand(io.Err, name, opts.Args[0], clientBootstrapLanguage(args))
		return 2
	}

	configPath := ConfigPath(opts.Config)
	cfg, cfgErr := LoadConfig(configPath)
	if cfgErr != nil {
		writeClientRunError(io.Err, i18n.ResolveOutputLanguage(opts.Lang, ""), "client_config_load_failed", map[string]string{"error": cfgErr.Error()})
		return 1
	}
	lang := i18n.ResolveOutputLanguage(opts.Lang, cfg.Lang)
	if len(opts.Args) == 0 && display.DetectDisplayEnv().Mode == display.DisplayModeTUI && !cfg.TUI.Enabled {
		_, _ = fmt.Fprint(io.Out, Help(name, clientOutputLanguage(opts)))
		return 0
	}
	forceColor, colorFlagErr := outputcolor.ParseColorFlag(opts.Color)
	if colorFlagErr != nil {
		message := i18n.TranslateFormat(lang, "cli.invalid_color_mode", map[string]string{"value": opts.Color})
		usage := i18n.TranslateFormat(lang, "cli.client_usage", map[string]string{"program": name})
		_, _ = fmt.Fprintf(io.Err, "%s: %s\n%s\n", i18n.Translate(lang, "common.error"), message, usage)
		return 2
	}
	configuredColor, _ := outputcolor.ParseOutputColor(cfg.Output.Color)

	tokenFromFile, tfErr := ResolveTokenFile(opts.TokenFile)
	if tfErr != nil {
		writeClientRunError(io.Err, lang, "client_token_file_failed", map[string]string{"error": tfErr.Error()})
		return 1
	}
	token := opts.Token
	if token == "" {
		token = tokenFromFile
	}
	envToken := os.Getenv("REDXT_TOKEN")
	if envToken == "" {
		envToken = os.Getenv("TOKEN")
	}
	token = ResolveToken(token, envToken, cfg)

	var candidates []serverresolve.Candidate
	if opts.Server != "" {
		candidates = append(candidates, serverresolve.Candidate{URL: opts.Server, Source: "--server", Explicit: true})
	}
	if envServer := os.Getenv("REDXT_SERVER_PRIMARY"); envServer != "" {
		candidates = append(candidates, serverresolve.Candidate{URL: envServer, Source: "REDXT_SERVER_PRIMARY", Explicit: true})
	}
	if os.Getenv("REDXT_SERVER_PRIMARY") == "" {
		domainURL, domainErr := serverresolve.DomainURL(os.Getenv("DOMAIN"), os.Getenv("PORT"))
		if domainErr != nil {
			writeClientRunError(io.Err, lang, "client_domain_candidate_invalid", map[string]string{"error": domainErr.Error()})
			return 2
		}
		if domainURL != "" {
			candidates = append(candidates, serverresolve.Candidate{URL: domainURL, Source: "DOMAIN", Explicit: true})
		}
	}
	if cfg.Server.URL != "" {
		candidates = append(candidates, serverresolve.Candidate{URL: cfg.Server.URL, Source: "server.primary"})
	}
	for _, node := range cfg.Server.Cluster {
		candidates = append(candidates, serverresolve.Candidate{URL: node, Source: "server.cluster"})
	}
	if site := version.OfficialSite(); site != "" {
		candidates = append(candidates, serverresolve.Candidate{URL: site, Source: "OfficialSite"})
	}
	resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 30*time.Second)
	server, tried, resolveErr := serverresolve.Resolve(resolveCtx, candidates, paths.ProjectName(), nil)
	resolveCancel()
	if resolveErr != nil {
		writeClientRunError(io.Err, lang, "client_server_resolution_failed", map[string]string{"error": resolveErr.Error()})
		return 1
	}
	if server == "" {
		if len(opts.Args) == 0 && opts.Update == "" && display.DetectDisplayEnv().Mode == display.DisplayModeTUI {
			setup, setupErr := inlineSetupWizard(io.In, io.Out, io.Err, configPath, ConfigPath(""), opts.Config != "", cfg, lang)
			if setupErr != nil {
				_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "client_setup.failed", map[string]string{"error": setupErr.Error()}))
				return 1
			}
			server = setup.server
			if setup.token != "" {
				token = setup.token
			}
		}
	}
	if server == "" {
		if len(tried) == 0 {
			writeClientRunError(io.Err, lang, "client_no_server_configured", nil)
		} else {
			writeClientRunError(io.Err, lang, "client_no_reachable_server", map[string]string{"servers": strings.Join(tried, ", ")})
		}
		return 2
	}
	if opts.Server != "" {
		if err := saveServerIfUnset(configPath, server); err != nil {
			writeClientRunError(io.Err, lang, "client_save_server_failed", map[string]string{"error": err.Error()})
			return 1
		}
	}

	client := NewHTTPClient(server, token)
	client.Language = lang
	client.retryPolicy = cfg.Server.retryPolicy()
	if timeout, parseErr := time.ParseDuration(cfg.Server.Timeout); parseErr == nil && timeout > 0 {
		client.client.Timeout = timeout
	}
	client.ConfigPath = configPath
	interactive := false
	if stdinInfo, statErr := os.Stdin.Stat(); statErr == nil {
		interactive = stdinInfo.Mode()&os.ModeCharDevice != 0
	}
	if proceed, code := maybeUpdateCLI(client, cfg, opts, io.In, io.Out, io.Err, interactive); !proceed {
		return code
	}

	if len(opts.Args) == 0 {
		if display.DetectDisplayEnv().Mode == display.DisplayModeTUI {
			return RunTUIWithConfig(client, io.In, io.Out, io.Err, forceColor, configuredColor, cfg.Output.Emoji, cfg.TUI)
		}
		_, _ = fmt.Fprint(io.Out, Help(name, clientOutputLanguage(opts)))
		return 0
	}

	switch opts.Args[0] {
	case "health":
		return RunHealthWithOutputPolicy(client, io.Out, io.Err, cfg.Output.Format, forceColor, configuredColor, cfg.Output.Emoji)
	default:
		writeClientUnknownCommand(io.Err, name, opts.Args[0], clientOutputLanguage(opts))
		return 2
	}
}

func writeClientUnknownCommand(output io.Writer, name, command, lang string) {
	message := i18n.TranslateFormat(lang, "cli.unknown_command", map[string]string{"command": command})
	usage := i18n.TranslateFormat(lang, "cli.client_usage", map[string]string{"program": name})
	_, _ = fmt.Fprintf(output, "%s: %s\n%s\n", i18n.Translate(lang, "common.error"), message, usage)
}

// runShell executes the --shell completions/init subcommand.
func runShell(opts *Options, name string, io IO, lang string) int {
	shellName := opts.ShellName
	if shellName == "" {
		shellName = shellcomp.DetectShell()
	}

	switch opts.Shell {
	case "completions":
		script, err := shellcomp.Completions(shellSpec, shellName, name)
		if err != nil {
			messageKey := "cli.shell_unsupported"
			if shellcomp.IsPOSIXShell(shellName) {
				messageKey = "cli.shell_completion_unavailable"
			}
			message := i18n.TranslateFormat(lang, messageKey, map[string]string{"shell": shellName})
			usage := i18n.TranslateFormat(lang, "cli.shell_usage_completions", map[string]string{"program": name})
			_, _ = fmt.Fprintf(io.Err, "%s: %s\n%s\n", i18n.Translate(lang, "common.error"), message, usage)
			return 2
		}
		_, _ = fmt.Fprint(io.Out, script)
		return 0
	case "init":
		line, err := shellcomp.Init(shellName, name)
		if err != nil {
			message := i18n.TranslateFormat(lang, "cli.shell_unsupported", map[string]string{"shell": shellName})
			usage := i18n.TranslateFormat(lang, "cli.shell_usage_init", map[string]string{"program": name})
			_, _ = fmt.Fprintf(io.Err, "%s: %s\n%s\n", i18n.Translate(lang, "common.error"), message, usage)
			return 2
		}
		_, _ = fmt.Fprint(io.Out, line)
		return 0
	default:
		message := i18n.TranslateFormat(lang, "cli.shell_unknown_command", map[string]string{"command": opts.Shell})
		usage := i18n.TranslateFormat(lang, "cli.shell_usage_command", map[string]string{"program": name})
		_, _ = fmt.Fprintf(io.Err, "%s: %s\n%s\n", i18n.Translate(lang, "common.error"), message, usage)
		return 2
	}
}

func clientOutputLanguage(opts *Options) string {
	configured := ""
	if cfg, err := LoadConfig(ConfigPath(opts.Config)); err == nil {
		configured = cfg.Lang
	}
	return i18n.ResolveOutputLanguage(opts.Lang, configured)
}

func writeClientRunError(output io.Writer, lang, key string, values map[string]string) {
	message := i18n.TranslateFormat(lang, "cli."+key, values)
	_, _ = fmt.Fprintf(output, "%s: %s\n", i18n.Translate(lang, "common.error"), message)
}

func hasHelpFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--help" || arg == "-h" {
			return true
		}
	}
	return false
}
