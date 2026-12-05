package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
)

// SaveUserConsents appends the authenticated account's optional consent
// choices with server-controlled policy and source metadata.
func (s *Service) SaveUserConsents(ctx context.Context, userID int64, values map[string]bool) error {
	if userID < 1 || len(values) == 0 {
		return ErrValidation
	}
	for category := range values {
		if category != "preferences" && category != "analytics" {
			return ErrValidation
		}
	}
	return mapStoreErr(s.store.AppendUserConsents(ctx, userID, values, s.config.Server.Privacy.Consent.Policy.Version, "account_update", s.now()))
}

// ImportUserConsent imports the current percent-encoded browser consent
// snapshot as the authenticated account's assertion, not as proof of its age.
func (s *Service) ImportUserConsent(ctx context.Context, userID int64, encoded string) error {
	if userID < 1 || encoded == "" {
		return ErrValidation
	}
	decoded, err := url.PathUnescape(encoded)
	if err != nil {
		return ErrValidation
	}
	var cookie struct {
		Essential   *bool  `json:"essential"`
		Preferences *bool  `json:"preferences"`
		Analytics   *bool  `json:"analytics"`
		Timestamp   *int64 `json:"timestamp"`
	}
	decoder := json.NewDecoder(bytes.NewBufferString(decoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cookie); err != nil {
		return ErrValidation
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrValidation
	}
	if cookie.Essential == nil || !*cookie.Essential || cookie.Preferences == nil || cookie.Analytics == nil || cookie.Timestamp == nil {
		return ErrValidation
	}
	canonical, err := json.Marshal(struct {
		Essential   bool  `json:"essential"`
		Preferences bool  `json:"preferences"`
		Analytics   bool  `json:"analytics"`
		Timestamp   int64 `json:"timestamp"`
	}{*cookie.Essential, *cookie.Preferences, *cookie.Analytics, *cookie.Timestamp})
	if err != nil || string(canonical) != decoded || url.PathEscape(decoded) != encoded {
		return ErrValidation
	}
	values := map[string]bool{"preferences": *cookie.Preferences, "analytics": *cookie.Analytics}
	return mapStoreErr(s.store.AppendUserConsents(ctx, userID, values, s.config.Server.Privacy.Consent.Policy.Version, "user_import", s.now().UTC().Truncate(time.Second)))
}

// UserConsentHistory returns the caller's append-only decisions and latest
// optional choice for each category.
func (s *Service) UserConsentHistory(ctx context.Context, userID int64) ([]store.UserConsent, map[string]bool, error) {
	history, latest, err := s.store.UserConsentHistory(ctx, userID)
	if err != nil {
		return nil, nil, mapStoreErr(err)
	}
	return history, latest, nil
}
