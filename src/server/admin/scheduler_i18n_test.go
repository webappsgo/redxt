package admin

import "testing"

func TestSchedulerStatusTranslationKey(t *testing.T) {
	tests := []struct {
		status string
		want   string
	}{
		{status: "success", want: "admin_scheduler.result_success"},
		{status: "failed", want: "admin_scheduler.result_failed"},
		{status: "future-status", want: "admin_scheduler.result_unknown"},
	}
	for _, test := range tests {
		t.Run(test.status, func(t *testing.T) {
			if got := schedulerStatusTranslationKey(test.status); got != test.want {
				t.Fatalf("schedulerStatusTranslationKey(%q) = %q, want %q", test.status, got, test.want)
			}
		})
	}
}
