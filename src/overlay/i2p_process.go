package overlay

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func reapStaleI2PD(pidPath, binary, configPath, dataDir string) error {
	contents, err := os.ReadFile(pidPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read i2pd pid file %s: %w", pidPath, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(contents)))
	if err != nil || pid < 1 {
		return fmt.Errorf("invalid i2pd pid file %s", pidPath)
	}
	command, err := i2pdProcessCommandLine(pid)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect i2pd process from %s: %w", pidPath, err)
	}
	if err == nil && isManagedI2PDCommand(command, binary, configPath, dataDir, pidPath) {
		if err := terminateStaleI2PD(pid); err != nil {
			return fmt.Errorf("terminate stale i2pd process %d from %s: %w", pid, pidPath, err)
		}
	}
	if err := os.Remove(pidPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale i2pd pid file %s: %w", pidPath, err)
	}
	return nil
}

func isManagedI2PDCommand(command []byte, binary, configPath, dataDir, pidPath string) bool {
	text := strings.ReplaceAll(string(command), `"`, "")
	name := binary
	if index := strings.LastIndexAny(name, `/\`); index >= 0 {
		name = name[index+1:]
	}
	return strings.Contains(text, name) &&
		strings.Contains(text, "--conf "+configPath) &&
		strings.Contains(text, "--datadir "+dataDir) &&
		strings.Contains(text, "--pidfile "+pidPath)
}
