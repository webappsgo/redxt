package metrics

import "testing"

func TestRecordTaskRunOK(t *testing.T) {
	r := New("redxt")
	r.RecordTaskRun("ssl_renewal", "success", 1.5)

	r.mu.Lock()
	runs := r.counters["scheduler_tasks_total"]
	lastRun := r.gauges["scheduler_last_run_timestamp"]
	r.mu.Unlock()

	key := seriesKey(map[string]string{"task": "ssl_renewal", "status": "success"})
	if got := runs.series[key].get(); got != 1 {
		t.Fatalf("scheduler_tasks_total = %v, want 1", got)
	}
	if got := lastRun.series[seriesKey(map[string]string{"task": "ssl_renewal"})].get(); got <= 0 {
		t.Fatalf("scheduler_last_run_timestamp = %v, want a Unix timestamp", got)
	}
}

func TestRecordTaskRunFailure(t *testing.T) {
	r := New("redxt")
	r.RecordTaskRun("ssl_renewal", "failed", 0.5)

	r.mu.Lock()
	runs := r.counters["scheduler_tasks_total"]
	r.mu.Unlock()

	key := seriesKey(map[string]string{"task": "ssl_renewal", "status": "error"})
	if got := runs.series[key].get(); got != 1 {
		t.Fatalf("scheduler_tasks_total error series = %v, want 1", got)
	}
}

func TestSetTaskRunning(t *testing.T) {
	r := New("redxt")
	r.SetTaskRunning("backup_daily", true)
	r.SetTaskRunning("backup_daily", false)
	r.mu.Lock()
	running := r.gauges["scheduler_tasks_running"]
	r.mu.Unlock()
	if got := running.series[seriesKey(map[string]string{"task": "backup_daily"})].get(); got != 0 {
		t.Fatalf("scheduler_tasks_running = %v, want 0 after task completion", got)
	}
}

func TestRecordAuthAttemptAndActiveSessions(t *testing.T) {
	r := New("redxt")
	r.RecordAuthAttempt("password", "success")
	r.SetActiveSessions(7)

	r.mu.Lock()
	attempts := r.counters["auth_attempts_total"]
	sessions := r.gauges["auth_sessions_active"]
	r.mu.Unlock()

	key := seriesKey(map[string]string{"method": "password", "status": "success"})
	if got := attempts.series[key].get(); got != 1 {
		t.Fatalf("auth_attempts_total = %v, want 1", got)
	}
	if got := sessions.series[seriesKey(nil)].get(); got != 7 {
		t.Fatalf("auth_sessions_active = %v, want 7", got)
	}
}
