package scheduler

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// TaskSettings contains the configuration-controlled fields of a built-in task.
type TaskSettings struct {
	Name        string
	Schedule    string
	Enabled     bool
	RetryOnFail bool
	RetryDelay  time.Duration
	Timeout     time.Duration
}

type taskReconfiguration struct {
	entry   *entry
	task    Task
	sched   *schedule
	next    time.Time
	changed bool
}

// Reconfigure applies changed task settings and scheduler timing without
// interrupting tasks already in flight.
func (s *Scheduler) Reconfigure(ctx context.Context, timezone *time.Location, catchUpWindow time.Duration, updates []TaskSettings) error {
	if timezone == nil {
		return fmt.Errorf("scheduler: timezone is required")
	}
	if catchUpWindow < 0 {
		return fmt.Errorf("scheduler: catch-up window cannot be negative")
	}
	requested := make(map[string]TaskSettings, len(updates))
	for _, update := range updates {
		if update.Name == "" {
			return fmt.Errorf("scheduler: task name is required")
		}
		if _, duplicate := requested[update.Name]; duplicate {
			return fmt.Errorf("scheduler: duplicate task settings for %s", update.Name)
		}
		_, err := ParseSchedule(update.Schedule)
		if err != nil {
			return fmt.Errorf("scheduler: invalid schedule for %s: %w", update.Name, err)
		}
		if update.RetryDelay < 0 {
			return fmt.Errorf("scheduler: retry delay for %s cannot be negative", update.Name)
		}
		if update.Timeout <= 0 {
			return fmt.Errorf("scheduler: timeout for %s must be positive", update.Name)
		}
		requested[update.Name] = update
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stop == nil || s.stopping {
		return ErrStopped
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := s.nowFn()
	timezoneChanged := timezone.String() != s.timezone.String()
	reconfigured := make([]taskReconfiguration, 0, len(s.entries))
	for name, entry := range s.entries {
		settings, changed := requested[name]
		if !changed && !timezoneChanged {
			continue
		}
		task := entry.task
		parsed := entry.sched
		if changed {
			task.Schedule = settings.Schedule
			task.Enabled = settings.Enabled
			task.RetryOnFail = settings.RetryOnFail
			task.RetryDelay = settings.RetryDelay
			task.Timeout = settings.Timeout
			var err error
			parsed, err = ParseSchedule(settings.Schedule)
			if err != nil {
				return fmt.Errorf("scheduler: invalid schedule for %s: %w", name, err)
			}
		}
		next, err := parsed.Next(now, timezone)
		if err != nil {
			return fmt.Errorf("scheduler: calculate next run for %s: %w", name, err)
		}
		reconfigured = append(reconfigured, taskReconfiguration{
			entry: entry, task: task, sched: parsed, next: next, changed: changed,
		})
		delete(requested, name)
	}
	if len(reconfigured) > 0 {
		if err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
			for _, item := range reconfigured {
				if !item.changed && !timezoneChanged {
					continue
				}
				if _, err := tx.ExecContext(ctx, `
					UPDATE scheduler_tasks SET schedule = ?, enabled = ?, next_run_at = ?, updated_at = ? WHERE name = ?`,
					item.task.Schedule, boolToInt(item.task.Enabled), item.next, now, item.task.Name); err != nil {
					return fmt.Errorf("update scheduler task %s: %w", item.task.Name, err)
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}

	s.timezone = timezone
	s.catchUpWindow = catchUpWindow
	for _, item := range reconfigured {
		if item.entry.running && item.changed {
			pending := item.task
			item.entry.pendingTask = &pending
			continue
		}
		item.entry.task = item.task
		item.entry.sched = item.sched
		item.entry.next = item.next
	}
	s.refreshHealthMaxAgeLocked(now)
	return nil
}
