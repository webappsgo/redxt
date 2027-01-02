package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

var (
	ErrTaskNotFound = errors.New("scheduler: task is not registered")
	ErrTaskRunning  = errors.New("scheduler: task is already running")
	ErrStopped      = errors.New("scheduler: scheduler is stopped")
)

// TaskStatus is the administrative view of a registered task.
type TaskStatus struct {
	Name        string
	Description string
	Schedule    string
	Enabled     bool
	Running     bool
	LastRunAt   *time.Time
	LastStatus  string
	NextRunAt   *time.Time
}

// RunRecord is one persisted scheduler execution.
type RunRecord struct {
	TaskName   string
	NodeID     string
	Status     string
	Message    string
	Duration   time.Duration
	StartedAt  time.Time
	FinishedAt *time.Time
}

// ReadOnlyTasks returns persisted task state without requiring a running
// scheduler instance. descriptions supplies the operator-facing labels loaded
// from the merged configuration.
func ReadOnlyTasks(ctx context.Context, db *database.DB, descriptions map[string]string) ([]TaskStatus, error) {
	rows, cancel, err := database.QueryContext(ctx, db, database.TimeoutComplex,
		`SELECT name, schedule, enabled, last_run_at, next_run_at,
			COALESCE((SELECT status FROM scheduler_history WHERE task_name = scheduler_tasks.name ORDER BY started_at DESC, id DESC LIMIT 1), '')
		 FROM scheduler_tasks ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var tasks []TaskStatus
	for rows.Next() {
		var task TaskStatus
		var enabled int
		var lastRun, nextRun sql.NullTime
		if err := rows.Scan(&task.Name, &task.Schedule, &enabled, &lastRun, &nextRun, &task.LastStatus); err != nil {
			return nil, err
		}
		task.Enabled = enabled != 0
		task.Description = descriptions[task.Name]
		if lastRun.Valid {
			t := lastRun.Time
			task.LastRunAt = &t
		}
		if nextRun.Valid {
			t := nextRun.Time
			task.NextRunAt = &t
		}
		tasks = append(tasks, task)
	}
	return tasks, rows.Err()
}

// ReadOnlyHistory returns persisted executions without requiring the task to
// be registered in a running scheduler instance.
func ReadOnlyHistory(ctx context.Context, db *database.DB, name string, limit int) ([]RunRecord, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, cancel, err := database.QueryContext(ctx, db, database.TimeoutComplex, `
		SELECT task_name, node_id, status, message, duration_ms, started_at, finished_at
		FROM scheduler_history WHERE task_name = ? ORDER BY started_at DESC, id DESC LIMIT ?`, name, limit)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var history []RunRecord
	for rows.Next() {
		var record RunRecord
		var duration int64
		var finished sql.NullTime
		if err := rows.Scan(&record.TaskName, &record.NodeID, &record.Status, &record.Message, &duration, &record.StartedAt, &finished); err != nil {
			return nil, err
		}
		record.Duration = time.Duration(duration) * time.Millisecond
		if finished.Valid {
			t := finished.Time
			record.FinishedAt = &t
		}
		history = append(history, record)
	}
	return history, rows.Err()
}

// Tasks lists persisted tasks with the live running state for this node.
func (s *Scheduler) Tasks(ctx context.Context) ([]TaskStatus, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT name, schedule, enabled, last_run_at, next_run_at,
			COALESCE((SELECT status FROM scheduler_history WHERE task_name = scheduler_tasks.name ORDER BY started_at DESC, id DESC LIMIT 1), '')
		 FROM scheduler_tasks ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()

	s.mu.Lock()
	running := make(map[string]bool, len(s.entries))
	descriptions := make(map[string]string, len(s.entries))
	for name, entry := range s.entries {
		running[name] = entry.running
		descriptions[name] = entry.task.Description
	}
	s.mu.Unlock()

	var tasks []TaskStatus
	for rows.Next() {
		var task TaskStatus
		var enabled int
		var lastRun, nextRun sql.NullTime
		if err := rows.Scan(&task.Name, &task.Schedule, &enabled, &lastRun, &nextRun, &task.LastStatus); err != nil {
			return nil, err
		}
		task.Enabled = enabled != 0
		task.Running = running[task.Name]
		task.Description = descriptions[task.Name]
		if lastRun.Valid {
			t := lastRun.Time
			task.LastRunAt = &t
		}
		if nextRun.Valid {
			t := nextRun.Time
			task.NextRunAt = &t
		}
		tasks = append(tasks, task)
	}
	return tasks, rows.Err()
}

// History returns the newest runs for one registered task.
func (s *Scheduler) History(ctx context.Context, name string, limit int) ([]RunRecord, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	s.mu.Lock()
	_, registered := s.entries[name]
	s.mu.Unlock()
	if !registered {
		return nil, ErrTaskNotFound
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex, `
		SELECT task_name, node_id, status, message, duration_ms, started_at, finished_at
		FROM scheduler_history WHERE task_name = ? ORDER BY started_at DESC, id DESC LIMIT ?`, name, limit)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()

	var history []RunRecord
	for rows.Next() {
		var record RunRecord
		var duration int64
		var finished sql.NullTime
		if err := rows.Scan(&record.TaskName, &record.NodeID, &record.Status, &record.Message, &duration, &record.StartedAt, &finished); err != nil {
			return nil, err
		}
		record.Duration = time.Duration(duration) * time.Millisecond
		if finished.Valid {
			t := finished.Time
			record.FinishedAt = &t
		}
		history = append(history, record)
	}
	return history, rows.Err()
}

// HistoryPage returns one bounded page of newest-first runs for a registered task.
func (s *Scheduler) HistoryPage(ctx context.Context, name string, offset, limit int) ([]RunRecord, error) {
	if offset < 0 {
		return nil, errors.New("scheduler: invalid history offset")
	}
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	s.mu.Lock()
	_, registered := s.entries[name]
	s.mu.Unlock()
	if !registered {
		return nil, ErrTaskNotFound
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex, `
		SELECT task_name, node_id, status, message, duration_ms, started_at, finished_at
		FROM scheduler_history WHERE task_name = ? ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?`, name, limit, offset)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var history []RunRecord
	for rows.Next() {
		var record RunRecord
		var duration int64
		var finished sql.NullTime
		if err := rows.Scan(&record.TaskName, &record.NodeID, &record.Status, &record.Message, &duration, &record.StartedAt, &finished); err != nil {
			return nil, err
		}
		record.Duration = time.Duration(duration) * time.Millisecond
		if finished.Valid {
			value := finished.Time
			record.FinishedAt = &value
		}
		history = append(history, record)
	}
	return history, rows.Err()
}

// Update changes a registered task's schedule and enabled state in the
// database and the live scheduler as one serialized operation.
func (s *Scheduler) Update(ctx context.Context, name, expression string, enabled bool) error {
	parsed, err := ParseSchedule(expression)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stop == nil || s.stopping {
		return ErrStopped
	}
	entry, ok := s.entries[name]
	if !ok {
		return ErrTaskNotFound
	}
	if entry.running {
		return ErrTaskRunning
	}
	now := s.nowFn()
	next, err := parsed.Next(now, s.timezone)
	if err != nil {
		return err
	}
	_, err = database.ExecContext(ctx, s.db, database.TimeoutWrite, `
		UPDATE scheduler_tasks SET schedule = ?, enabled = ?, next_run_at = ?, updated_at = ? WHERE name = ?`,
		expression, boolToInt(enabled), next, now, name)
	if err != nil {
		return err
	}
	entry.task.Schedule = expression
	entry.task.Enabled = enabled
	entry.sched = parsed
	entry.next = next
	s.refreshHealthMaxAgeLocked(now)
	return nil
}

// RunNow starts one registered task immediately, including when its regular
// schedule is disabled. It returns without waiting for task completion.
func (s *Scheduler) RunNow(name string) error {
	s.mu.Lock()
	if s.stop == nil || s.stopping {
		s.mu.Unlock()
		return ErrStopped
	}
	entry, ok := s.entries[name]
	if !ok {
		s.mu.Unlock()
		return ErrTaskNotFound
	}
	if entry.running {
		s.mu.Unlock()
		return ErrTaskRunning
	}
	entry.running = true
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		s.runEntry(entry)
	}()
	return nil
}
