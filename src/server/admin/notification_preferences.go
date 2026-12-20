package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

var requiredAdminNotificationEvents = map[string]bool{
	"login_alert":        true,
	"two_factor_changed": true,
	"password_changed":   true,
	"token_regenerated":  true,
	"security_alert":     true,
}

var optionalAdminNotificationEvents = map[string]adminNotificationEvent{
	"ssl_expiring":         {category: "server", webUI: true, email: true},
	"disk_low":             {category: "server", webUI: true, email: true},
	"update_available":     {category: "server", webUI: true},
	"ssl_renewed":          {category: "server", webUI: true},
	"ssl_renewal_failed":   {category: "server", webUI: true, email: true},
	"update_installed":     {category: "server", webUI: true, email: true},
	"update_failed":        {category: "server", webUI: true, email: true},
	"update_staged":        {category: "server", webUI: true, email: true},
	"startup":              {category: "server"},
	"shutdown":             {category: "server"},
	"database_error":       {category: "server", webUI: true, email: true},
	"database_recovered":   {category: "server", webUI: true},
	"backup_complete":      {category: "backup", webUI: true},
	"backup_failed":        {category: "backup", webUI: true, email: true},
	"scheduler_error":      {category: "scheduler", webUI: true, email: true},
	"scheduler_manual_run": {category: "scheduler", webUI: true},
	"security_alert":       {category: "security", webUI: true, email: true},
	"admin_login":          {category: "other_admins", webUI: true},
	"admin_logout":         {category: "other_admins", webUI: true},
}

type adminNotificationEvent struct {
	category string
	webUI    bool
	email    bool
}

// NotificationPreferences contains an admin's optional per-event delivery choices.
type NotificationPreferences struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

// NotificationPreferenceRow is one event rendered by the admin settings page.
type NotificationPreferenceRow struct {
	Event    string
	Label    string
	Category string
	WebUI    bool
	Email    bool
	Required bool
}

// DefaultAdminNotificationPreferences creates event choices from PART 17 defaults and server email defaults.
func DefaultAdminNotificationPreferences(emailDefaults map[string]bool) NotificationPreferences {
	prefs := NotificationPreferences{
		WebUI: make(map[string]bool, len(optionalAdminNotificationEvents)),
		Email: make(map[string]bool, len(optionalAdminNotificationEvents)),
	}
	for event := range requiredAdminNotificationEvents {
		prefs.WebUI[event] = true
		prefs.Email[event] = true
	}
	for event, definition := range optionalAdminNotificationEvents {
		prefs.WebUI[event] = definition.webUI
		value := definition.email
		if configured, exists := emailDefaults[event]; exists {
			value = configured
		}
		prefs.Email[event] = value
	}
	return prefs
}

// MergeAdminNotificationPreferences overlays stored optional values on defaults and rejects unknown schema keys.
func MergeAdminNotificationPreferences(raw []byte, emailDefaults map[string]bool) (NotificationPreferences, error) {
	prefs := DefaultAdminNotificationPreferences(emailDefaults)
	if len(raw) == 0 || string(raw) == "{}" {
		return prefs, nil
	}
	var stored map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&stored); err != nil {
		return NotificationPreferences{}, err
	}
	if stored == nil {
		return NotificationPreferences{}, errors.New("admin: invalid notification preferences")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return NotificationPreferences{}, errors.New("admin: trailing notification preference data")
	}
	for channel := range stored {
		if channel != "webui" && channel != "email" {
			return NotificationPreferences{}, errors.New("admin: invalid notification preference channel")
		}
	}
	for channel, destination := range map[string]map[string]bool{"webui": prefs.WebUI, "email": prefs.Email} {
		rawChannel, exists := stored[channel]
		if !exists {
			continue
		}
		var values map[string]json.RawMessage
		if err := json.Unmarshal(rawChannel, &values); err != nil || values == nil {
			return NotificationPreferences{}, errors.New("admin: invalid notification preference map")
		}
		for event, rawValue := range values {
			if requiredAdminNotificationEvents[event] {
				return NotificationPreferences{}, errors.New("admin: required security preferences cannot be stored")
			}
			if _, allowed := optionalAdminNotificationEvents[event]; !allowed {
				return NotificationPreferences{}, errors.New("admin: unknown notification event")
			}
			var enabled *bool
			if err := json.Unmarshal(rawValue, &enabled); err != nil || enabled == nil {
				return NotificationPreferences{}, errors.New("admin: notification preference must be boolean")
			}
			destination[event] = *enabled
		}
	}
	return prefs, nil
}

// PersistedAdminNotificationPreferences serializes only optional choices.
func PersistedAdminNotificationPreferences(prefs NotificationPreferences) ([]byte, error) {
	stored := NotificationPreferences{WebUI: make(map[string]bool), Email: make(map[string]bool)}
	for channel, values := range map[string]map[string]bool{"webui": prefs.WebUI, "email": prefs.Email} {
		for event, enabled := range values {
			if requiredAdminNotificationEvents[event] {
				if !enabled {
					return nil, errors.New("admin: required security notification cannot be disabled")
				}
				continue
			}
			if _, allowed := optionalAdminNotificationEvents[event]; !allowed {
				return nil, errors.New("admin: unknown notification event")
			}
			if channel == "webui" {
				stored.WebUI[event] = enabled
			} else {
				stored.Email[event] = enabled
			}
		}
	}
	return json.Marshal(stored)
}

// ApplyAdminNotificationPreferencePatch applies a partial channel/event update.
func ApplyAdminNotificationPreferencePatch(current NotificationPreferences, patch map[string]map[string]*bool) (NotificationPreferences, error) {
	updated := NotificationPreferences{WebUI: cloneBoolMap(current.WebUI), Email: cloneBoolMap(current.Email)}
	for channel, values := range patch {
		var destination map[string]bool
		switch channel {
		case "webui":
			destination = updated.WebUI
		case "email":
			destination = updated.Email
		default:
			return NotificationPreferences{}, errors.New("admin: invalid notification preference channel")
		}
		for event, enabled := range values {
			if enabled == nil {
				return NotificationPreferences{}, errors.New("admin: notification preference must be boolean")
			}
			if requiredAdminNotificationEvents[event] {
				if !*enabled {
					return NotificationPreferences{}, errors.New("admin: required security notification cannot be disabled")
				}
				continue
			}
			if _, allowed := optionalAdminNotificationEvents[event]; !allowed {
				return NotificationPreferences{}, errors.New("admin: unknown notification event")
			}
			destination[event] = *enabled
		}
	}
	return updated, nil
}

func cloneBoolMap(input map[string]bool) map[string]bool {
	output := make(map[string]bool, len(input))
	for key, value := range input {
		output[key] = value
	}
	return output
}
