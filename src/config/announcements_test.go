package config

import "testing"

func TestValidateAnnouncements(t *testing.T) {
	valid := Announcement{
		ID: "maintenance-2026-01", Type: "warning", Title: "Maintenance",
		Message: "Scheduled work", Start: "2026-01-10T02:00:00Z",
		End: "2026-01-10T04:00:00Z", Dismissible: true,
	}
	tests := []struct {
		name     string
		messages []Announcement
		wantErr  bool
	}{
		{name: "empty list is valid"},
		{name: "valid announcement", messages: []Announcement{valid}},
		{name: "all supported types", messages: []Announcement{
			valid,
			{ID: "info", Type: "info", Start: valid.Start, End: valid.End},
			{ID: "error", Type: "error", Start: valid.Start, End: valid.End},
			{ID: "success", Type: "success", Start: valid.Start, End: valid.End},
		}},
		{name: "missing id", messages: []Announcement{{Type: "info", Start: valid.Start, End: valid.End}}, wantErr: true},
		{name: "duplicate id", messages: []Announcement{valid, valid}, wantErr: true},
		{name: "unsupported type", messages: []Announcement{{ID: "notice", Type: "critical", Start: valid.Start, End: valid.End}}, wantErr: true},
		{name: "invalid start", messages: []Announcement{{ID: "notice", Type: "info", Start: "tomorrow", End: valid.End}}, wantErr: true},
		{name: "ISO 8601 offset", messages: []Announcement{{ID: "notice", Type: "info", Start: "2026-01-10T02:00:00+01:00", End: valid.End}}},
		{name: "invalid end", messages: []Announcement{{ID: "notice", Type: "info", Start: valid.Start, End: "tomorrow"}}, wantErr: true},
		{name: "end before start", messages: []Announcement{{ID: "notice", Type: "info", Start: valid.End, End: valid.Start}}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateAnnouncements(SiteAnnouncements{Enabled: true, Messages: test.messages})
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidateAnnouncements() error = %v, want error %v", err, test.wantErr)
			}
		})
	}
}

func TestValidateWebFallsBackForInvalidAnnouncements(t *testing.T) {
	cfg := DefaultConfig()
	defaults := DefaultConfig()
	cfg.Web.Announcements.Messages = []Announcement{{ID: "broken", Type: "unknown"}}
	cfg.validateWeb(defaults)
	if cfg.Web.Announcements.Enabled != defaults.Web.Announcements.Enabled || len(cfg.Web.Announcements.Messages) != 0 {
		t.Fatalf("invalid announcements = %+v, want defaults %+v", cfg.Web.Announcements, defaults.Web.Announcements)
	}
}
