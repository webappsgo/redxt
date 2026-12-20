package startup

import (
	"sort"
	"strings"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/security"
)

const (
	healthSecretsUnreadable  = "secrets_unreadable"
	healthServerTokenInvalid = "server_token_invalid"
	healthConfigConflict     = "config_conflict"
)

func (s *Server) registerCredentialHealth(cfg *config.Config) {
	health.Unregister(healthSecretsUnreadable)
	health.Unregister(healthServerTokenInvalid)
	if cfg.SecretsUnavailable() {
		if err := health.Register(healthSecretsUnreadable, false, func() string {
			return health.CheckDegraded
		}); err != nil && s.Log != nil {
			s.Log.Errorf("Could not register the secrets health check: %v", err)
		}
	}
	token := strings.TrimSpace(cfg.Server.Token)
	if token == "" {
		return
	}
	info, err := security.ParseToken(token)
	if err == nil && info.OwnerType == security.OwnerAdmin {
		return
	}
	if s.Log != nil {
		s.Log.Errorf("Invalid server.token; operator authentication is disabled")
	}
	if err := health.Register(healthServerTokenInvalid, false, func() string {
		return health.CheckDegraded
	}); err != nil && s.Log != nil {
		s.Log.Errorf("Could not register the operator-token health check: %v", err)
	}
}

func credentialHealthReasons(cfg *config.Config) []string {
	var reasons []string
	if cfg.SecretsUnavailable() {
		reasons = append(reasons, healthSecretsUnreadable)
	}
	if cfg.ConfigConflict() {
		reasons = append(reasons, healthConfigConflict)
	}
	token := strings.TrimSpace(cfg.Server.Token)
	if token != "" {
		info, err := security.ParseToken(token)
		if err != nil || info.OwnerType != security.OwnerAdmin {
			reasons = append(reasons, healthServerTokenInvalid)
		}
	}
	sort.Strings(reasons)
	return reasons
}
