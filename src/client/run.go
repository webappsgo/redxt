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
		_, _ = fmt.Fprint(io.Out, Help(name))
		return 0
	}
	if opts.Version {
		_, _ = fmt.Fprint(io.Out, VersionLine(name))
		return 0
	}
	if opts.Shell != "" {
		if opts.Shell == "help" {
			_, _ = fmt.Fprint(io.Out, ShellHelp(name))
			return 0
		}
		return runShell(opts, name, io)
	}
	if len(opts.Args) == 0 && opts.Update == "" && opts.TokenFile == "" && display.DetectDisplayEnv().Mode != display.DisplayModeTUI {
		_, _ = fmt.Fprint(io.Out, Help(name))
		return 0
	}
	if len(opts.Args) > 0 && opts.Args[0] != "health" {
		_, _ = fmt.Fprintf(io.Err, "unknown command %q\n", opts.Args[0])
		return 2
	}

	configPath := ConfigPath(opts.Config)
	cfg, cfgErr := LoadConfig(configPath)
	if cfgErr != nil {
		_, _ = fmt.Fprintf(io.Err, "load config: %s\n", cfgErr)
		return 1
	}
	forceColor, colorFlagErr := outputcolor.ParseColorFlag(opts.Color)
	if colorFlagErr != nil {
		_, _ = fmt.Fprintf(io.Err, "invalid --color value: %s\n", colorFlagErr)
		return 2
	}
	configuredColor, _ := outputcolor.ParseOutputColor(cfg.Output.Color)

	tokenFromFile, tfErr := ResolveTokenFile(opts.TokenFile)
	if tfErr != nil {
		_, _ = fmt.Fprintf(io.Err, "read token file: %s\n", tfErr)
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
			_, _ = fmt.Fprintf(io.Err, "invalid DOMAIN/PORT server candidate: %s\n", domainErr)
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
		_, _ = fmt.Fprintf(io.Err, "%s\n", resolveErr)
		return 1
	}
	if server == "" {
		if len(opts.Args) == 0 && opts.Update == "" && display.DetectDisplayEnv().Mode == display.DisplayModeTUI {
			setup, setupErr := inlineSetupWizard(io.In, io.Out, io.Err, configPath, ConfigPath(""), opts.Config != "", cfg)
			if setupErr != nil {
				_, _ = fmt.Fprintf(io.Err, "setup wizard: %s\n", setupErr)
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
			_, _ = fmt.Fprintln(io.Err, "no server configured (use --server or set server.primary in cli.yml)")
		} else {
			_, _ = fmt.Fprintf(io.Err, "no reachable redxt server; checked %s\n", strings.Join(tried, ", "))
		}
		return 2
	}
	if opts.Server != "" {
		if err := saveServerIfUnset(configPath, server); err != nil {
			_, _ = fmt.Fprintf(io.Err, "save server.primary: %s\n", err)
			return 1
		}
	}

	client := NewHTTPClient(server, token)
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
			return RunTUIWithOutputPolicy(client, io.In, io.Out, io.Err, forceColor, configuredColor, cfg.Output.Emoji)
		}
		_, _ = fmt.Fprint(io.Out, Help(name))
		return 0
	}

	switch opts.Args[0] {
	case "health":
		return RunHealthWithOutputPolicy(client, io.Out, io.Err, cfg.Output.Format, forceColor, configuredColor, cfg.Output.Emoji)
	default:
		_, _ = fmt.Fprintf(io.Err, "unknown command %q\n", opts.Args[0])
		return 2
	}
}

// runShell executes the --shell completions/init subcommand.
func runShell(opts *Options, name string, io IO) int {
	shellName := opts.ShellName
	if shellName == "" {
		shellName = shellcomp.DetectShell()
	}

	switch opts.Shell {
	case "completions":
		script, err := shellcomp.Completions(shellSpec, shellName, name)
		if err != nil {
			_, _ = fmt.Fprintf(io.Err, "%s\n", err)
			return 1
		}
		_, _ = fmt.Fprint(io.Out, script)
		return 0
	case "init":
		line, err := shellcomp.Init(shellName, name)
		if err != nil {
			_, _ = fmt.Fprintf(io.Err, "%s\n", err)
			return 1
		}
		_, _ = fmt.Fprint(io.Out, line)
		return 0
	default:
		_, _ = fmt.Fprintf(io.Err, "unknown --shell command %q (use completions, init, or help)\n", opts.Shell)
		return 1
	}
}
