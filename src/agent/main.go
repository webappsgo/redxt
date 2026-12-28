// Command redxt-agent is the agent binary for redxt (see IDEA.md),
// implementing the flag set, help/version output, shell completions,
// configuration, registration, reporting, and collection defined in
// AI.md PART 33 "Agent Binary".
package main

import (
	"os"

	"github.com/webappsgo/redxt/src/common/version"
)

func main() {
	version.Set(Version, CommitID, BuildEpoch, OfficialSite)
	ctx, cancel := agentSignalContext()
	code := RunContext(ctx, os.Args[1:], IO{In: os.Stdin, Out: os.Stdout, Err: os.Stderr})
	cancel()
	os.Exit(code)
}
