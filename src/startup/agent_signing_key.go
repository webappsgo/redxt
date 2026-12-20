package startup

import (
	"context"
	"errors"
	"strings"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

func ensureAgentSigningKey(_ context.Context, db *database.DB, cfg *config.Config, generate func() (string, error)) (bool, error) {
	if db == nil || cfg == nil || generate == nil {
		return false, errors.New("startup: agent signing key dependencies are unavailable")
	}
	if strings.TrimSpace(cfg.Server.Agents.SigningKey) != "" {
		return false, nil
	}
	return config.EnsureAgentSigningKey(cfg, generate)
}
