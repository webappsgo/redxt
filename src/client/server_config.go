package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/webappsgo/redxt/src/common/serverresolve"
	"github.com/webappsgo/redxt/src/paths"
	"gopkg.in/yaml.v3"
)

// saveServerIfUnset stores a checked flag value only when the file's current
// primary is empty or fails project autodiscovery.
func saveServerIfUnset(path, server string) error {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if cfg.Server.URL != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		_, verifyErr := serverresolve.Verify(ctx, cfg.Server.URL, paths.ProjectName(), nil)
		cancel()
		if verifyErr == nil {
			return nil
		}
	}
	cfg.Server.URL = server
	return SaveConfig(path, cfg)
}
