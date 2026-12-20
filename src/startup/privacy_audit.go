package startup

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

func (s *Server) recordPrivacyAudit(ctx context.Context, event string, details map[string]any) error {
	if s.ServerDB == nil {
		return errors.New("startup: server audit database is unavailable")
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	requestID, _ := details["request_id"].(string)
	_, err = database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`INSERT INTO audit_log (event, actor_type, actor_id, target_type, target_id, details, created_at)
		 VALUES (?, 'system', '', 'privacy_request', ?, ?, ?)`,
		event, requestID, string(encoded), time.Now().UTC())
	return err
}
