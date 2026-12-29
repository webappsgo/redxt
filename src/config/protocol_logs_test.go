package config

import "testing"

func TestDefaultProtocolLogStreams(t *testing.T) {
	logs := DefaultConfig().Logs
	want := []string{"queries", "query-errors", "xfer-in", "xfer-out", "update", "notify", "security", "dnssec", "resolver"}
	if len(logs.Protocol["dns"]) != len(want) {
		t.Fatalf("DNS protocol streams = %d, want %d", len(logs.Protocol["dns"]), len(want))
	}
	seen := make(map[string]string, len(want))
	for _, logID := range want {
		file, ok := logs.Protocol["dns"][logID]
		if !ok {
			t.Fatalf("DNS stream %q is missing", logID)
		}
		if file.Format != "json" || file.Rotate != logs.Rotate || file.Keep != logs.Keep {
			t.Fatalf("DNS stream %q defaults = %+v", logID, file)
		}
		if previous, exists := seen[file.Filename]; exists {
			t.Fatalf("DNS streams %q and %q share filename %q", previous, logID, file.Filename)
		}
		seen[file.Filename] = logID
	}
}

func TestValidateLogSettingsRejectsUnsafeProtocolFileWithoutMutatingInput(t *testing.T) {
	logs := DefaultConfig().Logs
	logs.Protocol["dns"]["queries"] = ProtocolLogFile{Filename: "../outside.log", Format: "json"}
	_, err := ValidateLogSettings(logs)
	if err == nil {
		t.Fatal("ValidateLogSettings accepted a protocol path traversal")
	}
	if logs.Protocol["dns"]["queries"].Filename != "../outside.log" {
		t.Fatalf("ValidateLogSettings changed its input to %q", logs.Protocol["dns"]["queries"].Filename)
	}
}

func TestValidateLogSettingsRejectsProtocolFilenameCollision(t *testing.T) {
	logs := DefaultConfig().Logs
	file := logs.Protocol["dns"]["queries"]
	file.Filename = logs.Access.Filename
	logs.Protocol["dns"]["queries"] = file
	if _, err := ValidateLogSettings(logs); err == nil {
		t.Fatal("ValidateLogSettings accepted a protocol filename collision")
	}
}

func TestValidateLogsKeepsProtocolFilenamesUniqueAcrossDefaultCollisions(t *testing.T) {
	defaults := DefaultConfig()
	for attempt := 0; attempt < 100; attempt++ {
		logs := DefaultConfig().Logs
		queries := logs.Protocol["dns"]["queries"]
		queries.Filename = defaults.Logs.Protocol["dns"]["xfer-out"].Filename
		logs.Protocol["dns"]["queries"] = queries
		xferOut := logs.Protocol["dns"]["xfer-out"]
		xferOut.Filename = defaults.Logs.Protocol["dns"]["xfer-out"].Filename
		logs.Protocol["dns"]["xfer-out"] = xferOut

		candidate := &Config{Logs: logs}
		candidate.validateLogs(DefaultConfig())
		seen := make(map[string]string)
		for serviceID, streams := range candidate.Logs.Protocol {
			for logID, file := range streams {
				if previous, exists := seen[file.Filename]; exists {
					t.Fatalf("attempt %d: %s and %s share %q", attempt, previous, serviceID+"."+logID, file.Filename)
				}
				seen[file.Filename] = serviceID + "." + logID
			}
		}
	}
}
