package startup

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/cli"
)

func TestUpdateCommandFailureNamesServerBinary(t *testing.T) {
	args := testArgs(t, "--update", "unknown")
	opts, err := cli.Parse("redxt-test", args, io.Discard)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := updateCommand(context.Background(), opts, "redxt-test", IO{Out: &stdout, Err: &stderr})
	if code != ExitUsage {
		t.Fatalf("updateCommand() = %d, want %d", code, ExitUsage)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.HasPrefix(stderr.String(), "redxt-test: update: unknown command") {
		t.Fatalf("stderr = %q, want program-prefixed diagnostic", stderr.String())
	}
}
