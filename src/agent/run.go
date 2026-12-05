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
	if len(opts.Args) > 1 || len(opts.Args) == 1 && opts.Args[0] != "status" && opts.Args[0] != "test" && opts.Args[0] != "register" {
		_, _ = fmt.Fprintln(io.Err, "agent commands accept one subcommand: status, test, or register")
		return 2
	}

	cfg, cfgErr := LoadConfig(ConfigPath(opts.Config))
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
		_, _ = fmt.Fprintf(io.Err, "read token file: %s\n", tokenErr)
		return 1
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
			_, _ = fmt.Fprintf(io.Err, "invalid DOMAIN/PORT server candidate: %s\n", domainErr)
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
	server, tried, resolveErr := serverresolve.Resolve(resolveCtx, candidates, paths.ProjectName(), nil)
	resolveCancel()
	if resolveErr != nil {
		_, _ = fmt.Fprintln(io.Err, resolveErr)
		return 1
	}
	if server == "" {
		if len(tried) == 0 {
			_, _ = fmt.Fprintln(io.Err, "no server configured (use --server or set server.primary in agent.yml)")
		} else {
			_, _ = fmt.Fprintf(io.Err, "no reachable redxt server; checked %s\n", strings.Join(tried, ", "))
		}
		return 1
	}

	client := NewHTTPClient(server, token)

	if opts.Status {
		return RunStatusWithOutputPolicy(client, io.Out, io.Err, forceColor, configuredColor, cfg.Output.Emoji)
	}
	if opts.Update != "" {
		return maybeUpdateAgent(client, opts.Update, io.Out, io.Err)
	}

	if len(opts.Args) > 0 {
		switch opts.Args[0] {
		case "status":
			return RunStatusWithOutputPolicy(client, io.Out, io.Err, forceColor, configuredColor, cfg.Output.Emoji)
		case "test":
			return testAgent(ctx, client, cfg, io.Out, io.Err)
		case "register":
			if err := registerAgent(ctx, client, cfg, ConfigPath(opts.Config)); err != nil {
				_, _ = fmt.Fprintln(io.Err, err)
				return 1
			}
			_, _ = fmt.Fprintln(io.Out, "Agent registered and configuration saved")
			return 0
		}
	}

	return runAgent(ctx, client, cfg, agentModeState(opts, cfg), forceColor, ConfigPath(opts.Config), agentDataDir(opts.Data), io.Out, io.Err)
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
