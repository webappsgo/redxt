package model

import (
	"encoding/json"
	"testing"
)

func TestUserNotificationPreferenceDefaultsKeepSecurityEventsEnabled(t *testing.T) {
	prefs := DefaultUserNotificationPreferences()
	for _, event := range requiredUserNotificationEvents {
		if !prefs.WebUI[event] || !prefs.Email[event] {
			t.Errorf("required event %q defaults to WebUI=%t Email=%t", event, prefs.WebUI[event], prefs.Email[event])
		}
	}
	for _, event := range optionalUserNotificationEvents {
		if !prefs.WebUI[event] {
			t.Errorf("optional event %q should default to WebUI enabled", event)
		}
		if _, ok := prefs.Email[event]; ok {
			t.Errorf("WebUI-only event %q unexpectedly has an Email choice", event)
		}
	}
}

func TestUserNotificationPreferencesPersistOnlyOptionalEvents(t *testing.T) {
	prefs := DefaultUserNotificationPreferences()
	prefs.WebUI["profile_updated"] = false
	encoded, err := PersistedUserNotificationPreferences(prefs)
	if err != nil {
		t.Fatalf("persist preferences: %v", err)
	}
	var stored UserNotificationPreferences
	if err := json.Unmarshal(encoded, &stored); err != nil {
		t.Fatalf("decode preferences: %v", err)
	}
	if _, ok := stored.WebUI["password_changed"]; ok {
		t.Fatal("required security choice was persisted")
	}
	if stored.WebUI["profile_updated"] {
		t.Fatal("disabled optional preference was not preserved")
	}
	merged, err := MergeUserNotificationPreferences(encoded)
	if err != nil {
		t.Fatalf("merge preferences: %v", err)
	}
	if merged.WebUI["profile_updated"] || !merged.WebUI["password_changed"] || !merged.Email["password_changed"] {
		t.Fatalf("merged preferences lost optional or required choices: %+v", merged)
	}
}

func TestUserNotificationPreferencesRejectUnknownEventsAndEmailChoices(t *testing.T) {
	for _, raw := range []string{
		`{"webui":{"mentions":true}}`,
		`{"email":{"profile_updated":false}}`,
		`{"webui":{"profile_updated":null}}`,
		`{"push":{"profile_updated":true}}`,
		`{"unexpected":{}}`,
	} {
		if _, err := MergeUserNotificationPreferences([]byte(raw)); err == nil {
			t.Errorf("MergeUserNotificationPreferences(%s) accepted an unsupported choice", raw)
		}
	}
	if _, err := PersistedUserNotificationPreferences(UserNotificationPreferences{WebUI: map[string]bool{"mentions": true}}); err == nil {
		t.Fatal("persisting an unknown event succeeded")
	}
}
