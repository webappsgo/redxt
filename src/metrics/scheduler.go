package metrics

import "time"

// RecordTaskRun records one scheduler task execution, per AI.md
// PART 19/21's scheduler metrics category. A completed error is
// exposed as status="error" so the PART 21 alert rules can select it.
func (r *Registry) RecordTaskRun(task, status string, durationSeconds float64) {
	metricStatus := "success"
	if status != "success" {
		metricStatus = "error"
	}
	r.Counter("scheduler_tasks_total", "Total scheduled task executions.",
		map[string]string{"task": task, "status": metricStatus}, 1)
	r.Histogram("scheduler_task_duration_seconds", "Scheduler task execution latency.",
		[]float64{0.01, 0.1, 0.5, 1, 5, 30, 60, 300, 900}, map[string]string{"task": task}, durationSeconds)
	r.Gauge("scheduler_last_run_timestamp", "Unix timestamp of the last task execution.", map[string]string{"task": task}, float64(time.Now().Unix()))
}

// SetTaskRunning reports whether a scheduler task is currently executing.
func (r *Registry) SetTaskRunning(task string, running bool) {
	value := 0.0
	if running {
		value = 1
	}
	r.Gauge("scheduler_tasks_running", "Currently running scheduled tasks.", map[string]string{"task": task}, value)
}

// RecordAuthAttempt records one authentication attempt, per AI.md
// PART 21's required auth metrics. method is e.g. "password" or
// "token"; status is "success" or "failure".
func (r *Registry) RecordAuthAttempt(method, status string) {
	r.Counter("auth_attempts_total", "Total authentication attempts.",
		map[string]string{"method": method, "status": status}, 1)
}

// SetActiveSessions sets the current active-session gauge.
func (r *Registry) SetActiveSessions(n float64) {
	r.Gauge("auth_sessions_active", "Currently active sessions.", nil, n)
}
