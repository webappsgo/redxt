package scheduler

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

type noopLogger struct{}

func (noopLogger) Infof(string, ...any)  {}
func (noopLogger) Warnf(string, ...any)  {}
func (noopLogger) Errorf(string, ...any) {}

type recordedRun struct {
	task, status string
	duration     float64
}

type fakeMetrics struct {
	runs []recordedRun
}

func (f *fakeMetrics) RecordTaskRun(task, status string, durationSeconds float64) {
	f.runs = append(f.runs, recordedRun{task, status, durationSeconds})
}

func (f *fakeMetrics) SetTaskRunning(string, bool) {}

func openTestDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	if err := database.EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestReadOnlyTaskViewsReadPersistedTasksAndHistory(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	started := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	finished := started.Add(1500 * time.Millisecond)
	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite, `
		INSERT INTO scheduler_tasks (name, schedule, enabled, last_run_at, next_run_at)
		VALUES (?, ?, ?, ?, ?)`, "test_task", "@every 1h", 1, started, finished.Add(time.Hour)); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite, `
		INSERT INTO scheduler_history (task_name, node_id, status, message, duration_ms, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, "test_task", "node-a", "success", "completed", 1500, started, finished); err != nil {
		t.Fatalf("insert history: %v", err)
	}
	tasks, err := ReadOnlyTasks(ctx, db, map[string]string{"test_task": "Test task"})
	if err != nil || len(tasks) != 1 {
		t.Fatalf("ReadOnlyTasks() = (%#v, %v), want one task", tasks, err)
	}
	if tasks[0].Description != "Test task" || tasks[0].LastStatus != "success" || tasks[0].LastRunAt == nil || !tasks[0].LastRunAt.Equal(started) {
		t.Fatalf("ReadOnlyTasks() returned incomplete status: %#v", tasks[0])
	}
	history, err := ReadOnlyHistory(ctx, db, "test_task", 0)
	if err != nil || len(history) != 1 {
		t.Fatalf("ReadOnlyHistory() = (%#v, %v), want one record", history, err)
	}
	if history[0].Duration != 1500*time.Millisecond || history[0].Message != "completed" {
		t.Fatalf("ReadOnlyHistory() returned incomplete record: %#v", history[0])
	}
}

func TestSchedulerHistoryPageUsesNewestFirstOffset(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	sched := New(db, "node-a", time.UTC, time.Hour, nil, noopLogger{})
	if err := sched.Register(Task{Name: "paged", Schedule: "@every 1h", Enabled: true}); err != nil {
		t.Fatalf("register task: %v", err)
	}
	for index := 0; index < 3; index++ {
		started := time.Date(2026, time.December, 18, 12+index, 0, 0, 0, time.UTC)
		if _, err := database.ExecContext(ctx, db, database.TimeoutWrite, `
			INSERT INTO scheduler_history (task_name, node_id, status, message, duration_ms, started_at)
			VALUES (?, ?, ?, ?, ?, ?)`, "paged", "node-a", "success", "done", int64(index), started); err != nil {
			t.Fatalf("insert history: %v", err)
		}
	}
	page, err := sched.HistoryPage(ctx, "paged", 1, 1)
	if err != nil || len(page) != 1 {
		t.Fatalf("HistoryPage() = (%#v, %v), want one record", page, err)
	}
	if !page[0].StartedAt.Equal(time.Date(2026, time.December, 18, 13, 0, 0, 0, time.UTC)) {
		t.Fatalf("HistoryPage() returned %s, want middle newest-first record", page[0].StartedAt)
	}
	if _, err := sched.HistoryPage(ctx, "missing", 0, 1); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("HistoryPage() unknown task error = %v, want ErrTaskNotFound", err)
	}
}

func TestSchedulerRunsDueTask(t *testing.T) {
	db := openTestDB(t)
	metrics := &fakeMetrics{}

	var calls int32
	sched := New(db, "node-a", time.UTC, time.Hour, metrics, noopLogger{})
	if err := sched.Register(Task{
		Name:     "test_task",
		Schedule: "@every 1h",
		Enabled:  true,
		Run: func(ctx context.Context) error {
			atomic.AddInt32(&calls, 1)
			return nil
		},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Force the task due immediately by starting from a fixed clock
	// and then pretending it's already past the computed next run.
	sched.nowFn = func() time.Time { return time.Date(2026, 8, 25, 0, 0, 0, 0, time.UTC) }
	if err := sched.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sched.Stop(ctx)
	}()

	sched.mu.Lock()
	sched.entries["test_task"].next = sched.nowFn()
	sched.mu.Unlock()

	sched.tick()

	deadline := time.Now().Add(3 * time.Second)
	for atomic.LoadInt32(&calls) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("handler called %d times, want 1", got)
	}
}

func TestSchedulerReconfigureDefersTaskChangesUntilRunningTaskFinishes(t *testing.T) {
	db := openTestDB(t)
	started := make(chan struct{})
	finish := make(chan struct{})
	sched := New(db, "node-a", time.UTC, time.Hour, nil, noopLogger{})
	if err := sched.Register(Task{
		Name: "reloadable", Schedule: "@every 1h", Enabled: true,
		Run: func(context.Context) error {
			close(started)
			<-finish
			return nil
		},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := sched.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := sched.Stop(ctx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	sched.mu.Lock()
	sched.entries["reloadable"].next = sched.nowFn()
	sched.mu.Unlock()
	sched.tick()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("task did not start")
	}
	zone, err := time.LoadLocation("Asia/Tokyo")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}
	if err := sched.Reconfigure(context.Background(), zone, 2*time.Hour, []TaskSettings{{
		Name: "reloadable", Schedule: "@every 2h", Enabled: false,
		RetryOnFail: true, RetryDelay: 3 * time.Minute, Timeout: 2 * time.Hour,
	}}); err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	row, err := loadTask(context.Background(), db, "reloadable")
	if err != nil || row.schedule != "@every 2h" || row.enabled {
		t.Fatalf("persisted task after reconfigure = (%#v, %v), want disabled @every 2h", row, err)
	}
	sched.mu.Lock()
	if sched.timezone.String() != "Asia/Tokyo" || sched.catchUpWindow != 2*time.Hour ||
		sched.entries["reloadable"].task.Schedule != "@every 1h" || sched.entries["reloadable"].pendingTask == nil {
		sched.mu.Unlock()
		t.Fatal("in-flight task did not retain its active settings and queue the reload")
	}
	sched.mu.Unlock()
	close(finish)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		sched.mu.Lock()
		task := sched.entries["reloadable"].task
		running := sched.entries["reloadable"].running
		sched.mu.Unlock()
		if !running && task.Schedule == "@every 2h" && !task.Enabled && task.RetryOnFail &&
			task.RetryDelay == 3*time.Minute && task.Timeout == 2*time.Hour {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("new task settings were not applied after the in-flight task finished")
}

func TestSchedulerReconfigureCatchUpWindowKeepsNextRun(t *testing.T) {
	db := openTestDB(t)
	sched := New(db, "node-a", time.UTC, time.Hour, nil, noopLogger{})
	if err := sched.Register(Task{Name: "reloadable", Schedule: "@every 1h", Enabled: true}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := sched.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := sched.Stop(ctx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	sched.mu.Lock()
	nextRun := sched.entries["reloadable"].next
	sched.mu.Unlock()
	if err := sched.Reconfigure(context.Background(), time.UTC, 2*time.Hour, nil); err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	sched.mu.Lock()
	gotNextRun := sched.entries["reloadable"].next
	sched.mu.Unlock()
	if !gotNextRun.Equal(nextRun) {
		t.Fatalf("next run changed from %s to %s when only the catch-up window changed", nextRun, gotNextRun)
	}
}

func TestSchedulerHealthUsesFreshHeartbeatAndShortestEnabledTask(t *testing.T) {
	db := openTestDB(t)
	now := time.Date(2026, time.August, 25, 0, 0, 0, 0, time.UTC)
	sched := New(db, "node-health", time.UTC, time.Hour, nil, noopLogger{})
	sched.nowFn = func() time.Time { return now }
	if err := sched.Register(Task{Name: "health", Schedule: "@every 30s", Enabled: true}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := sched.Register(Task{Name: "disabled", Schedule: "@every 1s", Enabled: false}); err != nil {
		t.Fatalf("Register disabled: %v", err)
	}
	if sched.Healthy(now) {
		t.Fatal("scheduler reported healthy before Start")
	}
	if err := sched.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := sched.Stop(ctx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}
	t.Cleanup(stop)
	if !sched.Healthy(now) {
		t.Fatal("fresh scheduler heartbeat reported unhealthy")
	}
	if sched.Healthy(now.Add(61 * time.Second)) {
		t.Fatal("heartbeat older than twice the shortest enabled interval reported healthy")
	}
	if err := sched.Update(context.Background(), "health", "@every 5s", true); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if sched.Healthy(now.Add(11 * time.Second)) {
		t.Fatal("health threshold did not follow the updated shortest interval")
	}
	stop()
	if sched.Healthy(now) {
		t.Fatal("stopped scheduler reported healthy")
	}
}

func TestSchedulerRetriesOnFailure(t *testing.T) {
	db := openTestDB(t)
	metrics := &fakeMetrics{}

	var attempts int32
	sched := New(db, "node-a", time.UTC, time.Hour, metrics, noopLogger{})
	if err := sched.Register(Task{
		Name:        "retry_task",
		Schedule:    "@every 1h",
		Enabled:     true,
		RetryOnFail: true,
		RetryDelay:  10 * time.Millisecond,
		Run: func(ctx context.Context) error {
			n := atomic.AddInt32(&attempts, 1)
			if n == 1 {
				return errors.New("first attempt fails")
			}
			return nil
		},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	fixed := time.Date(2026, 8, 25, 0, 0, 0, 0, time.UTC)
	sched.nowFn = func() time.Time { return fixed }
	if err := sched.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sched.Stop(ctx)
	}()

	sched.mu.Lock()
	sched.entries["retry_task"].next = fixed
	sched.mu.Unlock()

	sched.tick()

	deadline := time.Now().Add(3 * time.Second)
	for atomic.LoadInt32(&attempts) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("handler ran %d times, want 2 (initial + retry)", got)
	}
}

func TestSchedulerClusterAwareSkipsWhenLockHeld(t *testing.T) {
	db := openTestDB(t)
	now := time.Date(2026, 8, 25, 0, 0, 0, 0, time.UTC)

	got, err := acquireLock(context.Background(), db, "scheduler:cluster_task", "other-node", now, time.Hour)
	if err != nil {
		t.Fatalf("acquireLock: %v", err)
	}
	if !got {
		t.Fatalf("expected other-node to win the lock")
	}

	metrics := &fakeMetrics{}
	var calls int32
	sched := New(db, "node-a", time.UTC, time.Hour, metrics, noopLogger{})
	if err := sched.Register(Task{
		Name:         "cluster_task",
		Schedule:     "@every 1h",
		Enabled:      true,
		ClusterAware: true,
		Run: func(ctx context.Context) error {
			atomic.AddInt32(&calls, 1)
			return nil
		},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	sched.nowFn = func() time.Time { return now }
	if err := sched.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sched.Stop(ctx)
	}()

	sched.mu.Lock()
	sched.entries["cluster_task"].next = now
	sched.mu.Unlock()

	sched.runEntry(sched.entries["cluster_task"])

	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("handler ran %d times, want 0 (lock held by another node)", got)
	}
}

func TestTaskLockTTLUsesTwiceTaskTimeoutWithTenMinuteMinimum(t *testing.T) {
	if got := taskLockTTL(time.Hour); got != 2*time.Hour {
		t.Fatalf("taskLockTTL(1h) = %s, want 2h", got)
	}
	if got := taskLockTTL(3 * time.Minute); got != 10*time.Minute {
		t.Fatalf("taskLockTTL(3m) = %s, want 10m", got)
	}
}

func TestResumeNextHonorsCatchUpWindow(t *testing.T) {
	db := openTestDB(t)
	sched := New(db, "node-a", time.UTC, time.Hour, nil, noopLogger{})
	e := &entry{}
	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

	recent := taskRow{nextRunAt: sqlNullTime(now.Add(-30 * time.Minute))}
	next, err := sched.resumeNext(e, recent, now)
	if err != nil {
		t.Fatalf("resumeNext: %v", err)
	}
	if !next.Equal(now.Add(-30 * time.Minute)) {
		t.Fatalf("expected the missed run to be honored, got %s", next)
	}

	sched2, err := ParseSchedule("@every 1h")
	if err != nil {
		t.Fatalf("ParseSchedule: %v", err)
	}
	e.sched = sched2
	stale := taskRow{nextRunAt: sqlNullTime(now.Add(-3 * time.Hour))}
	next2, err := sched.resumeNext(e, stale, now)
	if err != nil {
		t.Fatalf("resumeNext: %v", err)
	}
	if !next2.After(now) {
		t.Fatalf("expected a stale run to be skipped forward, got %s", next2)
	}
}

func TestExecutePersistsCanonicalSuccessStatus(t *testing.T) {
	db := openTestDB(t)
	sched := New(db, "node-a", time.UTC, time.Hour, nil, noopLogger{})
	sched.execute(context.Background(), Task{
		Name: "test_task",
		Run:  func(context.Context) error { return nil },
	})

	var status string
	if err := db.QueryRowContext(context.Background(), `SELECT status FROM scheduler_history WHERE task_name = ?`, "test_task").Scan(&status); err != nil {
		t.Fatalf("read scheduler history: %v", err)
	}
	if status != "success" {
		t.Fatalf("scheduler history status = %q, want %q", status, "success")
	}
}

func TestExecuteReportsOnlyFinalTaskFailures(t *testing.T) {
	db := openTestDB(t)
	sched := New(db, "node-a", time.UTC, time.Hour, nil, noopLogger{})
	type reportedFailure struct {
		name string
		err  error
	}
	var failures []reportedFailure
	sched.SetErrorHandler(func(_ context.Context, name string, err error) {
		failures = append(failures, reportedFailure{name: name, err: err})
	})
	wantErr := errors.New("task failed")
	sched.execute(context.Background(), Task{
		Name: "task_failure",
		Run:  func(context.Context) error { return wantErr },
	})
	var attempts int
	sched.execute(context.Background(), Task{
		Name: "task_retry_success", RetryOnFail: true, RetryDelay: time.Nanosecond,
		Run: func(context.Context) error {
			attempts++
			if attempts == 1 {
				return wantErr
			}
			return nil
		},
	})
	if len(failures) != 1 || failures[0].name != "task_failure" || !errors.Is(failures[0].err, wantErr) {
		t.Fatalf("reported failures = %#v, want only task_failure", failures)
	}
	if attempts != 2 {
		t.Fatalf("retry attempts = %d, want 2", attempts)
	}
}

func TestExecuteUsesBoundedRetryScheduleAndPredicate(t *testing.T) {
	db := openTestDB(t)
	sched := New(db, "node-a", time.UTC, time.Hour, nil, noopLogger{})
	var attempts int
	sched.execute(context.Background(), Task{
		Name: "task_bounded_retries", RetryOnFail: true,
		RetryDelays: []time.Duration{time.Nanosecond, time.Nanosecond, time.Nanosecond},
		RetryIf:     func(error) bool { return true },
		Run:         func(context.Context) error { attempts++; return errors.New("transient") },
	})
	if attempts != 4 {
		t.Fatalf("attempts = %d, want initial attempt plus three retries", attempts)
	}
	attempts = 0
	sched.execute(context.Background(), Task{
		Name: "task_retry_predicate", RetryOnFail: true,
		RetryDelays: []time.Duration{time.Nanosecond, time.Nanosecond},
		RetryIf:     func(error) bool { return false },
		Run:         func(context.Context) error { attempts++; return errors.New("permanent") },
	})
	if attempts != 1 {
		t.Fatalf("non-retryable attempts = %d, want 1", attempts)
	}
}

func TestExecutePassesConfiguredTaskDeadline(t *testing.T) {
	db := openTestDB(t)
	sched := New(db, "node-a", time.UTC, time.Hour, nil, noopLogger{})
	finished := make(chan error, 1)
	sched.execute(context.Background(), Task{
		Name: "task_timeout", Timeout: 10 * time.Millisecond,
		Run: func(ctx context.Context) error {
			<-ctx.Done()
			finished <- ctx.Err()
			return ctx.Err()
		},
	})
	if err := <-finished; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("task context error = %v, want deadline exceeded", err)
	}
}

func TestAdminControlsUpdateAndRunDisabledTask(t *testing.T) {
	db := openTestDB(t)
	calls := make(chan struct{}, 1)
	sched := New(db, "node-a", time.UTC, time.Hour, &fakeMetrics{}, noopLogger{})
	if err := sched.Register(Task{
		Name: "test_task", Schedule: "@hourly", Enabled: true,
		Run: func(context.Context) error {
			calls <- struct{}{}
			return nil
		},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := sched.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t.Cleanup(func() { _ = sched.Stop(context.Background()) })

	if err := sched.Update(ctx, "test_task", "@every 1h", false); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if err := sched.Update(ctx, "test_task", "invalid", true); err == nil {
		t.Fatal("Update accepted an invalid schedule")
	}
	if err := sched.RunNow("missing"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("RunNow unknown task error = %v, want %v", err, ErrTaskNotFound)
	}
	if err := sched.RunNow("test_task"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	select {
	case <-calls:
	case <-ctx.Done():
		t.Fatal("manual task run did not start")
	}
	deadline := time.Now().Add(time.Second)
	foundHistory := false
	for time.Now().Before(deadline) {
		history, err := sched.History(ctx, "test_task", 5)
		if err == nil && len(history) == 1 {
			if history[0].Status != "success" {
				t.Fatalf("history status = %q, want success", history[0].Status)
			}
			foundHistory = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !foundHistory {
		t.Fatal("manual task run was not written to scheduler history")
	}
	deadline = time.Now().Add(time.Second)
	var tasks []TaskStatus
	var err error
	for time.Now().Before(deadline) {
		tasks, err = sched.Tasks(ctx)
		if err != nil {
			t.Fatalf("Tasks: %v", err)
		}
		if len(tasks) == 1 && !tasks[0].Running {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(tasks) != 1 || tasks[0].Enabled || tasks[0].Schedule != "@every 1h" || tasks[0].Running {
		t.Fatalf("Tasks() = %+v, want one disabled idle task with the updated schedule", tasks)
	}
}
