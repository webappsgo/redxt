package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
)

// ProcessPrivacyExport claims and processes at most one export. It returns
// false when no eligible export is queued.
func (s *Service) ProcessPrivacyExport(ctx context.Context, worker string) (bool, error) {
	if s.dataDir == "" || s.cipher == nil {
		return false, errors.New("service: privacy export storage is unavailable")
	}
	now := s.now().UTC().Truncate(time.Second)
	_, failed, err := s.store.RecoverAbandonedPrivacyRequests(ctx, now)
	if err != nil {
		return false, err
	}
	for _, request := range failed {
		s.auditPrivacyRequest(ctx, "compliance.data_request_failed", request, "failed")
	}
	request, err := s.store.ClaimPrivacyExportRequest(ctx, worker, now)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	payload, err := s.store.PrivacyExport(ctx, request.UserID)
	if err != nil {
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	encrypted, err := s.cipher.Encrypt(payload)
	if err != nil {
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	directory := filepath.Join(s.dataDir, "exports", "users")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	temporary, err := os.CreateTemp(directory, ".privacy-export-*")
	if err != nil {
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	if _, err := temporary.WriteString(encrypted); err != nil {
		_ = temporary.Close()
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	if err := temporary.Close(); err != nil {
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	if filepath.Base(request.ID) != request.ID || request.ID == "." || request.ID == ".." {
		return true, s.retryPrivacyExport(ctx, request, worker, errors.New("invalid privacy request identifier"))
	}
	finalPath := filepath.Join(directory, request.ID+".json.enc")
	if err := os.Rename(temporaryPath, finalPath); err != nil {
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	if err := os.Chmod(finalPath, 0o600); err != nil {
		_ = os.Remove(finalPath)
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	ready, err := s.store.CompletePrivacyExport(ctx, request.ID, worker, finalPath, int64(len(encrypted)), now)
	if err != nil {
		_ = os.Remove(finalPath)
		return true, s.retryPrivacyExport(ctx, request, worker, err)
	}
	s.auditPrivacyRequest(ctx, "compliance.data_export_ready", ready, "ready")
	return true, nil
}

func (s *Service) retryPrivacyExport(ctx context.Context, request store.PrivacyRequest, worker string, cause error) error {
	if _, err := s.store.RetryPrivacyExport(ctx, request.ID, worker, s.now()); err != nil {
		return errors.Join(cause, fmt.Errorf("release privacy export for retry: %w", err))
	}
	return cause
}

// UserDataExport returns decrypted bytes only for a ready request owned by
// the authenticated account. The path is recomputed from the request UUID so
// database corruption cannot redirect a download outside the export directory.
func (s *Service) UserDataExport(ctx context.Context, userID int64, id string) ([]byte, error) {
	if userID < 1 || id == "" || filepath.Base(id) != id || id == "." || id == ".." || s.cipher == nil || s.dataDir == "" {
		return nil, ErrNotFound
	}
	request, err := s.store.PrivacyRequestByID(ctx, userID, id)
	if err != nil || request.Kind != "export" || request.Status != "ready" {
		return nil, ErrNotFound
	}
	path := filepath.Join(s.dataDir, "exports", "users", id+".json.enc")
	if request.ExportPath != path {
		return nil, ErrNotFound
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrNotFound
	}
	return s.cipher.Decrypt(string(encoded))
}
