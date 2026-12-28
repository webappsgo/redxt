package main

import (
	"strconv"
	"time"
)

// Build info is set via -ldflags at build time.
var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildDate    = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
)

func init() {
	BuildDate = formatBuildDate(buildEpoch())
}

func buildEpoch() int64 {
	n, err := strconv.ParseInt(BuildEpoch, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func formatBuildDate(epoch int64) string {
	if epoch <= 0 {
		return "N/A"
	}
	return time.Unix(epoch, 0).UTC().Format("2006-01-02T15:04:05Z")
}
