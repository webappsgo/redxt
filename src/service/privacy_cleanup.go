package service

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/webappsgo/redxt/src/server/store"
)

// CleanupPrivacyRequests expires seven-day export files before pruning
// terminal request metadata after its 30-day retention window.
func (s *Service) CleanupPrivacyRequests(ctx context.Context) error {
	if s.dataDir == "" {
		return errors.New("service: privacy export storage is unavailable")
	}
	now := s.now()
	requests, err := s.store.PrivacyExportsDueForExpiry(ctx, now)
	if err != nil {
		return err
	}
	for _, request := range requests {
		if filepath.Base(request.ID) != request.ID || request.ID == "." || request.ID == ".." {
			return errors.New("service: invalid privacy export identifier")
		}
		path := filepath.Join(s.dataDir, "exports", "users", request.ID+".json.enc")
		if request.ExportPath != path {
			return errors.New("service: privacy export path does not match its request")
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := s.store.ExpirePrivacyExport(ctx, request.ID, now); errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
	}
	_, err = s.store.DeleteTerminalPrivacyRequests(ctx, now)
	return err
}
