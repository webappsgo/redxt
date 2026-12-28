package main

import (
	"os"

	"github.com/webappsgo/redxt/src/common/version"
)

func main() {
	version.Set(Version, CommitID, BuildEpoch, OfficialSite)
	os.Exit(Run(os.Args[1:], IO{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}))
}
