package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/webappsgo/redxt/src/common/banner"
	"github.com/webappsgo/redxt/src/common/version"
)

// RunTUI is the interactive mode launched when redxt-cli is invoked
// with no arguments, per AI.md PART 33 "Commands": "No 'tui' command -
// TUI launches automatically when no arguments provided." It is a
// minimal line-based menu rather than a full styled interface; the
// richer themed TUI (PART 33 "CLI/TUI/GUI Theming") is tracked as a
// follow-up in TODO.AI.md.
func RunTUI(client *HTTPClient, in io.Reader, out, errOut io.Writer) int {
	return RunTUIWithOutputPolicy(client, in, out, errOut, nil, nil, nil)
}

// RunTUIWithOutputPolicy applies the configured terminal output preferences
// whenever the interactive menu renders server health.
func RunTUIWithOutputPolicy(client *HTTPClient, in io.Reader, out, errOut io.Writer, forceColor, configuredColor, configuredEmoji *bool) int {
	banner.Print(clientStartupBanner(client, forceColor, configuredColor, configuredEmoji, out))
	scanner := bufio.NewScanner(in)

	for {
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintln(out, "Interactive mode")
		_, _ = fmt.Fprintln(out, "  1) health   - show server health")
		_, _ = fmt.Fprintln(out, "  2) quit     - exit")
		_, _ = fmt.Fprint(out, "> ")

		if !scanner.Scan() {
			_, _ = fmt.Fprintln(out)
			return 0
		}

		switch strings.TrimSpace(scanner.Text()) {
		case "1", "health":
			RunHealthWithOutputPolicy(client, out, errOut, "table", forceColor, configuredColor, configuredEmoji)
		case "2", "quit", "exit", "q":
			return 0
		case "":
			// blank line: redisplay the menu
		default:
			_, _ = fmt.Fprintln(errOut, "unknown choice")
		}
	}
}

func clientStartupBanner(client *HTTPClient, forceColor, configuredColor, configuredEmoji *bool, out io.Writer) banner.Banner {
	name := BinaryName()
	serverURL := client.BaseURL
	groups := [][]banner.Line{
		{{Plain: name + " · " + version.Version(), Fancy: "🚀 " + name + " · 📦 " + version.Version()}},
		{{Icon: "📡", Plain: "Server: " + serverURL}},
	}
	micro := name
	if serverURL != "" {
		micro += " " + serverURL
	}
	return banner.Banner{
		Groups:      groups,
		Micro:       micro,
		ForceColor:  forceColor,
		ConfigColor: configuredColor,
		Emoji:       configuredEmoji,
		Out:         out,
	}
}
