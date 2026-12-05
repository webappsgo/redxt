// Command redxt-agent is the agent binary for redxt (see IDEA.md),
// implementing the flag set, help/version output, shell completions,
// configuration, registration, reporting, and collection defined in
// AI.md PART 33 "Agent Binary".
package main

import (
	"os"

	"github.com/webappsgo/redxt/src/common/version"
)

// Version, CommitID, BuildEpoch, and OfficialSite are stamped at build
// time via -ldflags (see Makefile), matching the root server binary's
// and redxt-cli's contract so a single LDFLAGS variable stamps every
// binary.
var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
)

func main() {
	version.Set(Version, CommitID, BuildEpoch, OfficialSite)
	ctx, cancel := agentSignalContext()
	code := RunContext(ctx, os.Args[1:], IO{In: os.Stdin, Out: os.Stdout, Err: os.Stderr})
	cancel()
	os.Exit(code)
}
