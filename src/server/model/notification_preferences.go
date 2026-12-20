package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

var (
	requiredUserNotificationEvents = []string{
		"password_changed",
		"two_factor_changed",
		"login_alert",
		"recovery_key_used",
		"recovery_keys_low",
	}
	optionalUserNotificationEvents = []string{
		"api_token_created",
		"api_token_revoked",
		"profile_updated",
	}
)

// UserNotificationPreferences holds per-event channel choices. Required
// security events are synthesized as enabled and are never persisted.
type UserNotificationPreferences struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

// DefaultUserNotificationPreferences returns the documented channel defaults.
func DefaultUserNotificationPreferences() UserNotificationPreferences {
	prefs := UserNotificationPreferences{
		WebUI: make(map[string]bool, len(requiredUserNotificationEvents)+len(optionalUserNotificationEvents)),
		Email: make(map[string]bool, len(requiredUserNotificationEvents)),
	}
	for _, event := range requiredUserNotificationEvents {
		prefs.WebUI[event] = true
		prefs.Email[event] = true
	}
	for _, event := range optionalUserNotificationEvents {
		prefs.WebUI[event] = true
	}
	return prefs
}

// MergeUserNotificationPreferences applies stored optional choices to the
// synthesized defaults and rejects event/channel keys outside the schema.
func MergeUserNotificationPreferences(raw []byte) (UserNotificationPreferences, error) {
	prefs := DefaultUserNotificationPreferences()
	if len(raw) == 0 || string(raw) == "{}" {
		return prefs, nil
	}
	var stored map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&stored); err != nil {
		return UserNotificationPreferences{}, err
	}
	if stored == nil {
		return UserNotificationPreferences{}, errors.New("model: invalid notification preferences")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return UserNotificationPreferences{}, errors.New("model: trailing notification preference data")
	}
	for channel := range stored {
		if channel != "webui" && channel != "email" {
			return UserNotificationPreferences{}, errors.New("model: invalid notification preference channel")
		}
	}
	if rawWebUI, exists := stored["webui"]; exists {
		var webui map[string]json.RawMessage
		if err := json.Unmarshal(rawWebUI, &webui); err != nil || webui == nil {
			return UserNotificationPreferences{}, errors.New("model: invalid WebUI notification preferences")
		}
		for event, rawValue := range webui {
			if !optionalUserNotificationEvent(event) {
				return UserNotificationPreferences{}, errors.New("model: invalid WebUI notification preference")
			}
			var enabled *bool
			if err := json.Unmarshal(rawValue, &enabled); err != nil || enabled == nil {
				return UserNotificationPreferences{}, errors.New("model: WebUI notification preference must be boolean")
			}
			prefs.WebUI[event] = *enabled
		}
	}
	if rawEmail, exists := stored["email"]; exists {
		var email map[string]json.RawMessage
		if err := json.Unmarshal(rawEmail, &email); err != nil || email == nil || len(email) != 0 {
			return UserNotificationPreferences{}, errors.New("model: invalid email notification preference")
		}
	}
	return prefs, nil
}

// PersistedUserNotificationPreferences returns only user-controllable values.
func PersistedUserNotificationPreferences(prefs UserNotificationPreferences) ([]byte, error) {
	stored := UserNotificationPreferences{WebUI: make(map[string]bool), Email: map[string]bool{}}
	for event, enabled := range prefs.WebUI {
		if requiredUserNotificationEvent(event) {
			if !enabled {
				return nil, errors.New("model: required security notification cannot be disabled")
			}
			continue
		}
		if !optionalUserNotificationEvent(event) {
			return nil, errors.New("model: invalid WebUI notification preference")
		}
		stored.WebUI[event] = enabled
	}
	for event, enabled := range prefs.Email {
		if !requiredUserNotificationEvent(event) || !enabled {
			return nil, errors.New("model: email preferences are unavailable for user events")
		}
	}
	return json.Marshal(stored)
}

func requiredUserNotificationEvent(event string) bool {
	for _, required := range requiredUserNotificationEvents {
		if event == required {
			return true
		}
	}
	return false
}

func optionalUserNotificationEvent(event string) bool {
	for _, allowed := range optionalUserNotificationEvents {
		if event == allowed {
			return true
		}
	}
	return false
}
