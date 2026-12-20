package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/store"
)

// PrivacyDataRequest contains a request row and, for a newly created deletion
// request, the one-time status capability that must be shown exactly once.
type PrivacyDataRequest struct {
	Request    store.PrivacyRequest
	Capability string
}

// OrgOwnershipTransferError lists organizations that must be transferred
// before the account can be queued for deletion.
type OrgOwnershipTransferError struct {
	Slugs []string
}

func (e *OrgOwnershipTransferError) Error() string {
	return "service: organization ownership transfer required"
}

// RequestUserData queues an export or deletion after consuming the caller's
// fresh identity proof. Deletion cannot proceed while the account owns a
// shared organization.
func (s *Service) RequestUserData(ctx context.Context, userID int64, binding, kind string, confirm bool) (PrivacyDataRequest, error) {
	if kind != "export" && kind != "delete" {
		return PrivacyDataRequest{}, ErrValidation
	}
	if kind == "delete" && !confirm {
		return PrivacyDataRequest{}, ErrValidation
	}
	proof, err := s.store.HasFreshReauthProof(ctx, userID, binding, s.now())
	if err != nil {
		return PrivacyDataRequest{}, err
	}
	if !proof {
		return PrivacyDataRequest{}, ErrInvalidCredentials
	}
	if kind == "delete" {
		orgs, err := s.store.OrgsForUser(ctx, userID)
		if err != nil {
			return PrivacyDataRequest{}, err
		}
		var owned []string
		for _, org := range orgs {
			if org.OwnerID == userID && !org.Personal {
				owned = append(owned, org.Slug)
			}
		}
		if len(owned) > 0 {
			return PrivacyDataRequest{}, &OrgOwnershipTransferError{Slugs: owned}
		}
	}
	capabilityHash := ""
	capability := ""
	if kind == "delete" {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return PrivacyDataRequest{}, err
		}
		capability = base64.RawURLEncoding.EncodeToString(raw)
		capabilityHash = security.HashToken(capability)
	}
	request, created, err := s.store.CreatePrivacyRequest(ctx, userID, binding, kind, capabilityHash, s.now())
	if errors.Is(err, store.ErrProofRequired) {
		return PrivacyDataRequest{}, ErrInvalidCredentials
	}
	if err != nil {
		return PrivacyDataRequest{}, mapStoreErr(err)
	}
	if !created {
		capability = ""
	} else {
		s.auditPrivacyRequest(ctx, "compliance.data_request_created", request, "queued")
	}
	return PrivacyDataRequest{Request: request, Capability: capability}, nil
}

// UserDataRequest returns only a caller-owned request.
func (s *Service) UserDataRequest(ctx context.Context, userID int64, id string) (store.PrivacyRequest, error) {
	request, err := s.store.PrivacyRequestByID(ctx, userID, id)
	if err != nil {
		return store.PrivacyRequest{}, mapStoreErr(err)
	}
	return request, nil
}

func (s *Service) auditPrivacyRequest(ctx context.Context, event string, request store.PrivacyRequest, state string) {
	if s.privacyAudit == nil {
		return
	}
	details := map[string]any{
		"request_id": request.ID,
		"subject_id": request.SubjectID,
		"kind":       request.Kind,
		"state":      state,
		"created_at": request.CreatedAt.UTC().Format(time.RFC3339),
		"updated_at": s.now().UTC().Format(time.RFC3339),
	}
	if request.ExportSize > 0 {
		details["export_size"] = request.ExportSize
	}
	_ = s.privacyAudit(ctx, event, details)
}

// CancelUserDataDeletion cancels a queued deletion with a fresh proof bound
// to the same authenticated credential.
func (s *Service) CancelUserDataDeletion(ctx context.Context, userID int64, binding, id string) (store.PrivacyRequest, error) {
	proof, err := s.store.HasFreshReauthProof(ctx, userID, binding, s.now())
	if err != nil {
		return store.PrivacyRequest{}, err
	}
	if !proof {
		return store.PrivacyRequest{}, ErrInvalidCredentials
	}
	request, err := s.store.CancelPrivacyDeletion(ctx, userID, binding, id, s.now())
	if errors.Is(err, store.ErrProofRequired) {
		return store.PrivacyRequest{}, ErrInvalidCredentials
	}
	if err != nil {
		return store.PrivacyRequest{}, mapStoreErr(err)
	}
	s.auditPrivacyRequest(ctx, "compliance.data_request_cancelled", request, "cancelled")
	return request, nil
}

// ConsumeUserDataStatusCapability reveals one terminal deletion result once.
func (s *Service) ConsumeUserDataStatusCapability(ctx context.Context, id, capability string) (store.PrivacyRequest, error) {
	decoded, decodeErr := base64.RawURLEncoding.DecodeString(capability)
	if len(decoded) != 32 || decodeErr != nil {
		return store.PrivacyRequest{}, store.ErrNotFound
	}
	request, err := s.store.ConsumePrivacyStatusCapability(ctx, id, security.HashToken(capability), s.now())
	if err != nil {
		return store.PrivacyRequest{}, mapStoreErr(err)
	}
	return request, nil
}
