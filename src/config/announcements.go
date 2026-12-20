package config

import (
	"fmt"
	"strings"
	"time"
)

// ValidateAnnouncements checks the complete public announcement value before
// it is stored or rendered.
func ValidateAnnouncements(value SiteAnnouncements) error {
	seen := make(map[string]struct{}, len(value.Messages))
	for index, message := range value.Messages {
		id := strings.TrimSpace(message.ID)
		if id == "" || id != message.ID {
			return fmt.Errorf("message %d requires an id", index+1)
		}
		if _, exists := seen[id]; exists {
			return fmt.Errorf("announcement id %q is duplicated", id)
		}
		seen[id] = struct{}{}
		switch message.Type {
		case "warning", "info", "error", "success":
		default:
			return fmt.Errorf("announcement %q has an unsupported type", id)
		}
		start, err := time.Parse(time.RFC3339, message.Start)
		if err != nil {
			return fmt.Errorf("announcement %q start must be an ISO 8601 timestamp", id)
		}
		end, err := time.Parse(time.RFC3339, message.End)
		if err != nil {
			return fmt.Errorf("announcement %q end must be an ISO 8601 timestamp", id)
		}
		if !end.After(start) {
			return fmt.Errorf("announcement %q end must be after start", id)
		}
	}
	return nil
}
