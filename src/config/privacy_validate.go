package config

import (
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"unicode/utf8"
)

// ValidatePrivacy checks persisted and operator-edited privacy settings.
func ValidatePrivacy(value Privacy) error {
	fields := []struct {
		path  string
		value string
		limit int
	}{
		{"server.privacy.consent.message", value.Consent.Message, 2000},
		{"server.privacy.consent.message_if_sold", value.Consent.MessageIfSold, 2000},
		{"server.privacy.retention.period", value.Retention.Period, 2000},
		{"server.privacy.consent.buttons_accept", value.Consent.ButtonsAccept, 40},
		{"server.privacy.consent.buttons_decline", value.Consent.ButtonsDecline, 40},
		{"server.privacy.consent.preferences_text", value.Consent.PreferencesText, 40},
		{"server.privacy.consent.policy_text", value.Consent.PolicyText, 80},
	}
	for _, field := range fields {
		if err := validatePrivacyText(field.path, field.value, field.limit); err != nil {
			return err
		}
	}
	if err := validatePrivacyText("server.privacy.consent.policy_version", value.Consent.PolicyVersion, 32); err != nil {
		return err
	}
	if !validPrivacyPolicyVersion(value.Consent.PolicyVersion) {
		return fmt.Errorf("server.privacy.consent.policy_version must contain 1-32 letters, numbers, dots, underscores, or hyphens")
	}
	if value.Consent.PolicyURL != "" && !validPrivacyPolicyURL(value.Consent.PolicyURL) {
		return fmt.Errorf("server.privacy.consent.policy_url must be HTTPS or a local path")
	}
	if len(value.Data.Sharing) > 20 {
		return fmt.Errorf("server.privacy.data.sharing allows at most 20 entries")
	}
	for index, entry := range value.Data.Sharing {
		for _, field := range []struct{ name, value string }{{"condition", entry.Condition}, {"when", entry.When}, {"data", entry.Data}} {
			if err := validatePrivacyText(fmt.Sprintf("server.privacy.data.sharing[%d].%s", index, field.name), field.value, 500); err != nil {
				return err
			}
		}
	}
	if len(value.ThirdParty.Services) > 50 {
		return fmt.Errorf("server.privacy.third_party.services allows at most 50 entries")
	}
	for index, service := range value.ThirdParty.Services {
		for _, field := range []struct{ name, value string }{{"name", service.Name}, {"purpose", service.Purpose}, {"data_sent", service.DataSent}} {
			if err := validatePrivacyText(fmt.Sprintf("server.privacy.third_party.services[%d].%s", index, field.name), field.value, 200); err != nil {
				return err
			}
		}
		if !validPrivacyHTTPSURL(service.PolicyURL) {
			return fmt.Errorf("server.privacy.third_party.services[%d].policy_url must be an HTTPS URL", index)
		}
	}
	return nil
}

func validateConfigValue(path string, value reflect.Value) error {
	if strings.HasPrefix(path, "server.scheduler.tasks.") && strings.HasSuffix(path, ".timeout") &&
		value.Kind() == reflect.Int64 && value.Int() <= 0 {
		return fmt.Errorf("scheduler task timeout must be positive")
	}
	if !strings.HasPrefix(path, "server.privacy.") {
		return nil
	}
	if value.Kind() == reflect.String {
		limit, constrained := privacyStringLimit(path)
		if constrained {
			return validatePrivacyText(path, value.String(), limit)
		}
		if path == "server.privacy.consent.policy_version" && !validPrivacyPolicyVersion(value.String()) {
			return fmt.Errorf("invalid policy version")
		}
		if path == "server.privacy.consent.policy_url" && value.String() != "" && !validPrivacyPolicyURL(value.String()) {
			return fmt.Errorf("invalid policy URL")
		}
		return nil
	}
	switch path {
	case "server.privacy.data.sharing":
		entries, ok := value.Interface().([]SharingCondition)
		if !ok || len(entries) > 20 {
			return fmt.Errorf("sharing list allows at most 20 entries")
		}
		for i, entry := range entries {
			for _, field := range []struct{ name, value string }{{"condition", entry.Condition}, {"when", entry.When}, {"data", entry.Data}} {
				if err := validatePrivacyText(fmt.Sprintf("%s[%d].%s", path, i, field.name), field.value, 500); err != nil {
					return err
				}
			}
		}
	case "server.privacy.third_party.services":
		entries, ok := value.Interface().([]ThirdPartyService)
		if !ok || len(entries) > 50 {
			return fmt.Errorf("third-party service list allows at most 50 entries")
		}
		for i, service := range entries {
			for _, field := range []struct{ name, value string }{{"name", service.Name}, {"purpose", service.Purpose}, {"data_sent", service.DataSent}} {
				if err := validatePrivacyText(fmt.Sprintf("%s[%d].%s", path, i, field.name), field.value, 200); err != nil {
					return err
				}
			}
			if !validPrivacyHTTPSURL(service.PolicyURL) {
				return fmt.Errorf("%s[%d].policy_url must be an HTTPS URL", path, i)
			}
		}
	}
	return nil
}

func privacyStringLimit(path string) (int, bool) {
	limits := map[string]int{
		"server.privacy.consent.message": 2000, "server.privacy.consent.message_if_sold": 2000,
		"server.privacy.retention.period": 2000, "server.privacy.consent.buttons_accept": 40,
		"server.privacy.consent.buttons_decline": 40, "server.privacy.consent.preferences_text": 40,
		"server.privacy.consent.policy_text": 80, "server.privacy.consent.policy_version": 32,
		"server.privacy.data.sharing.condition": 500,
		"server.privacy.data.sharing.when":      500, "server.privacy.data.sharing.data": 500,
		"server.privacy.third_party.services.name": 200, "server.privacy.third_party.services.purpose": 200,
		"server.privacy.third_party.services.data_sent": 200, "server.privacy.third_party.services.policy_url": 2048,
	}
	limit, ok := limits[path]
	return limit, ok
}

func validatePrivacyText(path, value string, limit int) error {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > limit {
		return fmt.Errorf("%s must be valid text no longer than %d characters", path, limit)
	}
	return nil
}

func validPrivacyPolicyVersion(value string) bool {
	if len(value) < 1 || len(value) > 32 {
		return false
	}
	for _, char := range value {
		switch {
		case char >= 'A' && char <= 'Z', char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '.', char == '_', char == '-':
		default:
			return false
		}
	}
	return true
}

func validPrivacyPolicyURL(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	if err != nil {
		return false
	}
	if parsed.IsAbs() {
		return validPrivacyHTTPSURL(value)
	}
	return strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//")
}

func validPrivacyHTTPSURL(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil
}
