package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	outputcolor "github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/serverresolve"
	"github.com/webappsgo/redxt/src/common/shellcomp"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/paths"
)

// IO groups the streams Run reads from and writes to, so tests never
// touch the real stdio.
type IO struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
}

// Run parses args and executes the corresponding redxt-agent behavior,
// returning the process exit code.
//
// The foreground data-plane runtime ("run agent" with no flags, per
// AI.md PART 33 "Agent Commands") and the status/test/register
// subcommands use the server-side agent API.
func Run(args []string, io IO) int {
	return RunContext(context.Background(), args, io)
}

// RunContext executes the command with cancellation for orderly service stop.
func RunContext(ctx context.Context, args []string, io IO) int {
	name := BinaryName()

	opts, err := Parse(name, args, io.Err)
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if opts.Help {
		_, _ = fmt.Fprint(io.Out, Help(name, agentOutputLanguage(opts)))
		return 0
	}
	if opts.Version {
		_, _ = fmt.Fprint(io.Out, VersionLine(name))
		return 0
	}
	if opts.Shell != "" {
		if opts.Shell == "help" {
			_, _ = fmt.Fprint(io.Out, ShellHelp(name, agentOutputLanguage(opts)))
			return 0
		}
		return runShell(opts, name, io, agentOutputLanguage(opts))
	}
	if opts.Service != "" {
		return runService(opts, name, io, agentHelpLanguage(args))
	}
	if len(opts.Args) > 1 || len(opts.Args) == 1 && opts.Args[0] != "status" && opts.Args[0] != "test" && opts.Args[0] != "register" {
		lang := agentHelpLanguage(args)
		message := i18n.Translate(lang, "cli.agent_subcommand_error")
		usage := i18n.TranslateFormat(lang, "cli.agent_usage", map[string]string{"program": name})
		_, _ = fmt.Fprintf(io.Err, "%s: %s\n%s\n", i18n.Translate(lang, "common.error"), message, usage)
		return 2
	}
	lang := i18n.ResolveOutputLanguage(opts.Lang, "")
	var relaySockets agentDHCPRelaySockets
	var relayBindErrors []error
	if opts.Update != "yes" {
		var privilegeErr error
		relaySockets, relayBindErrors, privilegeErr = prepareAgentPrivileges(opts, len(opts.Args) == 0 && !opts.Status && opts.Update == "")
		if privilegeErr != nil {
			_ = relaySockets.Close()
			_, _ = fmt.Fprintln(io.Err, formatAgentStartupError(lang, "agent_status.startup_privilege_failed", privilegeErr))
			return 1
		}
		defer func() {
			if closeErr := relaySockets.Close(); closeErr != nil {
				_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "agent_status.startup_listener_close_failed", map[string]string{"error": closeErr.Error()}))
			}
		}()
	}

	cfg, cfgErr := LoadConfig(ConfigPath(opts.Config))
	if cfgErr != nil {
		_, _ = fmt.Fprintln(io.Err, formatAgentStartupError(lang, "agent_status.startup_config_load_failed", cfgErr))
		return 1
	}
	if opts.Org != "" {
		cfg.Auth.Org = opts.Org
	}
	lang = i18n.ResolveOutputLanguage(opts.Lang, cfg.Lang)
	forceColor, colorFlagErr := outputcolor.ParseColorFlag(opts.Color)
	if colorFlagErr != nil {
		_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "agent_status.startup_color_invalid", map[string]string{"error": colorFlagErr.Error()}))
		return 2
	}
	configuredColor, _ := outputcolor.ParseOutputColor(cfg.Output.Color)
	if len(opts.Args) == 1 && opts.Args[0] == "status" {
		return RunAgentDetailStatus(cfg, agentDataDir(opts.Data), opts.Server, lang, io.Out, io.Err)
	}

	if io.In == nil {
		io.In = os.Stdin
	}
	envToken := os.Getenv("REDXT_AGENT_TOKEN")
	if envToken == "" {
		envToken = os.Getenv("TOKEN")
	}
	token, tokenErr := ResolveToken(opts.TokenFile, envToken, io.In, cfg)
	_ = os.Unsetenv("REDXT_AGENT_TOKEN")
	if tokenErr != nil {
		_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "agent_status.startup_token_read_failed", map[string]string{"error": tokenErr.Error()}))
		return 1
	}
	if strings.HasPrefix(token, "org_") && strings.TrimSpace(cfg.Auth.Org) == "" {
		_, _ = fmt.Fprintln(io.Err, i18n.Translate(lang, "agent_status.startup_org_flag_required"))
		return 2
	}

	var candidates []serverresolve.Candidate
	if opts.Server != "" {
		candidates = append(candidates, serverresolve.Candidate{URL: opts.Server, Source: "--server", Explicit: true})
	}
	if envServer := os.Getenv("REDXT_AGENT_SERVER_PRIMARY"); envServer != "" {
		candidates = append(candidates, serverresolve.Candidate{URL: envServer, Source: "REDXT_AGENT_SERVER_PRIMARY", Explicit: true})
	}
	if os.Getenv("REDXT_AGENT_SERVER_PRIMARY") == "" {
		domainURL, domainErr := serverresolve.DomainURL(os.Getenv("DOMAIN"), os.Getenv("PORT"))
		if domainErr != nil {
			_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "agent_status.startup_domain_candidate_invalid", map[string]string{"error": domainErr.Error()}))
			return 2
		}
		if domainURL != "" {
			candidates = append(candidates, serverresolve.Candidate{URL: domainURL, Source: "DOMAIN", Explicit: true})
		}
	}
	if cfg.Server.Primary != "" {
		candidates = append(candidates, serverresolve.Candidate{URL: cfg.Server.Primary, Source: "server.primary"})
	}
	for _, node := range cfg.Server.Cluster {
		candidates = append(candidates, serverresolve.Candidate{URL: node, Source: "server.cluster"})
	}
	if site := version.OfficialSite(); site != "" {
		candidates = append(candidates, serverresolve.Candidate{URL: site, Source: "OfficialSite"})
	}
	resolveCtx, resolveCancel := context.WithTimeout(ctx, 30*time.Second)
	server, tried, resolveErr := serverresolve.ResolveWithLanguage(resolveCtx, candidates, paths.ProjectName(), nil, lang)
	resolveCancel()
	if resolveErr != nil {
		_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "agent_status.startup_server_resolution_failed", map[string]string{"error": resolveErr.Error()}))
		return 1
	}
	if server == "" {
		if len(tried) == 0 {
			_, _ = fmt.Fprintln(io.Err, i18n.Translate(lang, "agent_status.startup_no_server"))
		} else {
			_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "agent_status.startup_no_reachable_server", map[string]string{"servers": strings.Join(tried, ", ")}))
		}
		return 1
	}

	client := NewHTTPClient(server, token)
	client.Language = lang
	client.retryPolicy.Retries = cfg.Server.Retry
	if retryDelay, parseErr := time.ParseDuration(cfg.Server.RetryDelay); parseErr == nil && retryDelay > 0 {
		client.retryPolicy.Delay = retryDelay
	}

	if opts.Status {
		return RunStatusWithOutputPolicy(client, io.Out, io.Err, forceColor, configuredColor, cfg.Output.Emoji, lang)
	}
	if opts.Update != "" {
		return maybeUpdateAgent(client, opts.Update, io.Out, io.Err)
	}

	if len(opts.Args) > 0 {
		switch opts.Args[0] {
		case "status":
			return RunStatusWithOutputPolicy(client, io.Out, io.Err, forceColor, configuredColor, cfg.Output.Emoji, lang)
		case "test":
			return testAgent(ctx, client, cfg, lang, io.Out, io.Err)
		case "register":
			if err := registerAgent(ctx, client, cfg, ConfigPath(opts.Config)); err != nil {
				_, _ = fmt.Fprintf(io.Err, "%s: %s\n", i18n.Translate(lang, "common.error"), i18n.TranslateFormat(lang, "agent_status.register_error", map[string]string{"error": err.Error()}))
				return 1
			}
			_, _ = fmt.Fprintln(io.Out, i18n.Translate(lang, "agent_status.register_saved"))
			return 0
		}
	}

	return runAgent(ctx, client, cfg, agentModeState(opts, cfg), lang, forceColor, ConfigPath(opts.Config), agentDataDir(opts.Data), relaySockets, relayBindErrors, io.Out, io.Err)
}

func formatAgentStartupError(lang, key string, err error) string {
	var diagnostic *agentConfigDiagnostic
	if errors.As(err, &diagnostic) {
		err = errors.New(i18n.TranslateFormat(lang, diagnostic.key, diagnostic.values))
	}
	return i18n.TranslateFormat(lang, key, map[string]string{"error": err.Error()})
}

func agentModeState(opts *Options, cfg *Config) mode.State {
	modeValue := opts.Mode
	if modeValue == "" && os.Getenv("MODE") == "" {
		modeValue = cfg.Mode
	}
	debugFlag := opts.DebugFlag()
	if debugFlag == nil && os.Getenv("DEBUG") == "" && cfg.Debug {
		debugEnabled := true
		debugFlag = &debugEnabled
	}
	return mode.Resolve(modeValue, debugFlag)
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

func agentHelpLanguage(args []string) string {
	opts := &Options{}
	for i, arg := range args {
		if strings.HasPrefix(arg, "--lang=") {
			opts.Lang = strings.TrimPrefix(arg, "--lang=")
		} else if arg == "--lang" && i+1 < len(args) {
			opts.Lang = args[i+1]
		} else if strings.HasPrefix(arg, "--config=") {
			opts.Config = strings.TrimPrefix(arg, "--config=")
		} else if arg == "--config" && i+1 < len(args) {
			opts.Config = args[i+1]
		}
	}
	return agentOutputLanguage(opts)
}

func agentOutputLanguage(opts *Options) string {
	configured := ""
	if cfg, err := LoadConfig(ConfigPath(opts.Config)); err == nil {
		configured = cfg.Lang
	}
	return i18n.ResolveOutputLanguage(opts.Lang, configured)
}
