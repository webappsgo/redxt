package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/scheduler"
)

type schedulerPageData struct {
	Tasks       []schedulerTaskPageItem
	HistoryTask string
	History     []schedulerHistoryPageItem
}

type schedulerTaskPageItem struct {
	scheduler.TaskStatus
	HasLastRun        bool
	LastRunDisplay    string
	LastRunRFC3339    string
	HasNextRun        bool
	NextRunDisplay    string
	NextRunRFC3339    string
	LastStatusDisplay string
}

type schedulerHistoryPageItem struct {
	scheduler.RunRecord
	StartedAtDisplay  string
	StartedAtRFC3339  string
	HasFinishedAt     bool
	FinishedAtDisplay string
	FinishedAtRFC3339 string
	DurationDisplay   string
	StatusDisplay     string
}

func schedulerStatusTranslationKey(status string) string {
	switch status {
	case "success":
		return "admin_scheduler.result_success"
	case "failed":
		return "admin_scheduler.result_failed"
	default:
		return "admin_scheduler.result_unknown"
	}
}

func (h *Handler) schedulerPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	manager := h.schedulerManager()
	if manager == nil {
		h.renderErr(w, r, http.StatusServiceUnavailable, "adminscheduler", h.translate(w, r, "admin_scheduler.title"), schedulerPageData{}, h.translate(w, r, "admin_scheduler.unavailable"))
		return
	}
	data, err := h.loadSchedulerPage(w, r, manager, admin.ID)
	if err != nil {
		h.renderErr(w, r, http.StatusInternalServerError, "adminscheduler", h.translate(w, r, "admin_scheduler.title"), schedulerPageData{}, h.translate(w, r, "admin_scheduler.load_error"))
		return
	}
	p := h.page(w, r, h.translate(w, r, "admin_scheduler.title"), data)
	switch r.URL.Query().Get("result") {
	case "saved":
		p.Notice = h.translate(w, r, "admin_scheduler.saved")
	case "started":
		p.Notice = h.translate(w, r, "admin_scheduler.started")
	}
	if err := h.templates.Render(w, http.StatusOK, "adminscheduler", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) loadSchedulerPage(w http.ResponseWriter, r *http.Request, manager *scheduler.Scheduler, adminID int64) (schedulerPageData, error) {
	data := schedulerPageData{}
	tasks, err := manager.Tasks(r.Context())
	if err != nil {
		return data, err
	}
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, adminID)
	data.Tasks = make([]schedulerTaskPageItem, 0, len(tasks))
	for _, task := range tasks {
		item := schedulerTaskPageItem{TaskStatus: task, HasLastRun: task.LastRunAt != nil, HasNextRun: task.NextRunAt != nil}
		if task.LastStatus != "" {
			item.LastStatusDisplay = h.translate(w, r, schedulerStatusTranslationKey(task.LastStatus))
		}
		if task.LastRunAt != nil {
			view := formatAdminAgentTime(*task.LastRunAt, lang, zone, dateFormat, timeFormat)
			item.LastRunDisplay, item.LastRunRFC3339 = view.Display, view.RFC3339
		}
		if task.NextRunAt != nil {
			view := formatAdminAgentTime(*task.NextRunAt, lang, zone, dateFormat, timeFormat)
			item.NextRunDisplay, item.NextRunRFC3339 = view.Display, view.RFC3339
		}
		data.Tasks = append(data.Tasks, item)
	}
	selected := r.URL.Query().Get("task")
	if selected == "" {
		return data, nil
	}
	for _, task := range tasks {
		if task.Name == selected {
			data.HistoryTask = selected
			history, historyErr := manager.History(r.Context(), selected, 100)
			if historyErr != nil {
				return data, historyErr
			}
			data.History = make([]schedulerHistoryPageItem, 0, len(history))
			for _, record := range history {
				started := formatAdminAgentTime(record.StartedAt, lang, zone, dateFormat, timeFormat)
				item := schedulerHistoryPageItem{
					RunRecord: record, StartedAtDisplay: started.Display, StartedAtRFC3339: started.RFC3339,
					HasFinishedAt: record.FinishedAt != nil, DurationDisplay: commonformat.DurationInLanguage(record.Duration, lang),
					StatusDisplay: h.translate(w, r, schedulerStatusTranslationKey(record.Status)),
				}
				if record.FinishedAt != nil {
					finished := formatAdminAgentTime(*record.FinishedAt, lang, zone, dateFormat, timeFormat)
					item.FinishedAtDisplay, item.FinishedAtRFC3339 = finished.Display, finished.RFC3339
				}
				data.History = append(data.History, item)
			}
			return data, nil
		}
	}
	return data, nil
}

func (h *Handler) updateScheduledTask(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	manager := h.schedulerManager()
	if manager == nil {
		h.renderSchedulerError(w, r, http.StatusServiceUnavailable, "admin_scheduler.unavailable")
		return
	}
	if err := parseForm(r); err != nil {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_panel.form_error")
		return
	}
	name := r.PathValue("id")
	schedule := strings.TrimSpace(formValue(r, "scheduler."+name+".schedule"))
	if name == "" || schedule == "" {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_scheduler.validation_error")
		return
	}
	if _, err := scheduler.ParseSchedule(schedule); err != nil {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_scheduler.validation_error")
		return
	}
	task, err := h.scheduledTaskStatus(r, manager, name)
	if err != nil {
		status, key := schedulerError(err)
		h.renderSchedulerError(w, r, status, key)
		return
	}
	enabled := task.Enabled
	backupTask := name == "backup_daily" || name == "backup_hourly"
	if name == "backup_daily" && !validFiveFieldCron(schedule) {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_scheduler.validation_error")
		return
	}
	previous := h.backupTaskConfig(name, task)
	if err := manager.Update(r.Context(), name, schedule, enabled); err != nil {
		status, key := schedulerError(err)
		h.renderSchedulerError(w, r, status, key)
		return
	}
	if backupTask {
		if h.config.Server.Scheduler.Tasks == nil {
			h.config.Server.Scheduler.Tasks = make(map[string]config.SchedulerTask)
		}
		if err := h.saveBackupTaskConfig(name, schedule, enabled, previous); err != nil {
			_ = manager.Update(r.Context(), name, previous.Schedule, previous.Enabled)
			h.renderSchedulerError(w, r, http.StatusInternalServerError, "admin_scheduler.update_error")
			return
		}
	}
	redirect(w, r, h.config.AdminBasePath()+"/scheduler?result=saved&task="+url.QueryEscape(name))
}

func (h *Handler) runScheduledTask(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	manager := h.schedulerManager()
	if manager == nil {
		h.renderSchedulerError(w, r, http.StatusServiceUnavailable, "admin_scheduler.unavailable")
		return
	}
	if err := parseForm(r); err != nil {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_panel.form_error")
		return
	}
	name := r.PathValue("id")
	if name == "" {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_scheduler.validation_error")
		return
	}
	if err := manager.RunNow(name); err != nil {
		status, key := schedulerError(err)
		h.renderSchedulerError(w, r, status, key)
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/scheduler?result=started&task="+url.QueryEscape(name))
}

func (h *Handler) enableScheduledTask(w http.ResponseWriter, r *http.Request) {
	h.setScheduledTaskEnabled(w, r, true)
}

func (h *Handler) disableScheduledTask(w http.ResponseWriter, r *http.Request) {
	h.setScheduledTaskEnabled(w, r, false)
}

func (h *Handler) setScheduledTaskEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	manager := h.schedulerManager()
	if manager == nil {
		h.renderSchedulerError(w, r, http.StatusServiceUnavailable, "admin_scheduler.unavailable")
		return
	}
	if err := parseForm(r); err != nil {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_panel.form_error")
		return
	}
	name := r.PathValue("id")
	task, err := h.scheduledTaskStatus(r, manager, name)
	if err != nil {
		status, key := schedulerError(err)
		h.renderSchedulerError(w, r, status, key)
		return
	}
	previous := h.backupTaskConfig(name, task)
	if err := manager.Update(r.Context(), name, task.Schedule, enabled); err != nil {
		status, key := schedulerError(err)
		h.renderSchedulerError(w, r, status, key)
		return
	}
	if name == "backup_daily" || name == "backup_hourly" {
		if err := h.saveBackupTaskConfig(name, task.Schedule, enabled, previous); err != nil {
			_ = manager.Update(r.Context(), name, previous.Schedule, previous.Enabled)
			h.renderSchedulerError(w, r, http.StatusInternalServerError, "admin_scheduler.update_error")
			return
		}
	}
	redirect(w, r, h.config.AdminBasePath()+"/scheduler?result=saved&task="+url.QueryEscape(name))
}

func (h *Handler) scheduledTaskStatus(r *http.Request, manager *scheduler.Scheduler, name string) (scheduler.TaskStatus, error) {
	tasks, err := manager.Tasks(r.Context())
	if err != nil {
		return scheduler.TaskStatus{}, err
	}
	for _, task := range tasks {
		if task.Name == name {
			return task, nil
		}
	}
	return scheduler.TaskStatus{}, scheduler.ErrTaskNotFound
}

func (h *Handler) backupTaskConfig(name string, task scheduler.TaskStatus) config.SchedulerTask {
	previous := h.config.Server.Scheduler.Tasks[name]
	if previous.Schedule == "" {
		previous = config.DefaultConfig().Server.Scheduler.Tasks[name]
	}
	if previous.Schedule == "" {
		previous.Schedule = task.Schedule
	}
	previous.Enabled = task.Enabled
	return previous
}

func (h *Handler) saveBackupTaskConfig(name, schedule string, enabled bool, previous config.SchedulerTask) error {
	if h.config.Server.Scheduler.Tasks == nil {
		h.config.Server.Scheduler.Tasks = make(map[string]config.SchedulerTask)
	}
	updated := previous
	updated.Schedule = schedule
	updated.Enabled = enabled
	h.config.Server.Scheduler.Tasks[name] = updated
	if err := h.config.Save(); err != nil {
		h.config.Server.Scheduler.Tasks[name] = previous
		return err
	}
	return nil
}

func (h *Handler) schedulerManager() *scheduler.Scheduler {
	if h.scheduler == nil {
		return nil
	}
	return h.scheduler()
}

func schedulerError(err error) (int, string) {
	switch {
	case errors.Is(err, scheduler.ErrTaskNotFound):
		return http.StatusNotFound, "admin_scheduler.task_not_found"
	case errors.Is(err, scheduler.ErrTaskRunning):
		return http.StatusConflict, "admin_scheduler.task_running"
	case errors.Is(err, scheduler.ErrStopped):
		return http.StatusServiceUnavailable, "admin_scheduler.unavailable"
	default:
		return http.StatusInternalServerError, "admin_scheduler.update_error"
	}
}

func (h *Handler) renderSchedulerError(w http.ResponseWriter, r *http.Request, status int, key string) {
	manager := h.schedulerManager()
	data := schedulerPageData{}
	if manager != nil {
		admin, ok := h.requireAdmin(w, r)
		if !ok {
			return
		}
		loaded, err := h.loadSchedulerPage(w, r, manager, admin.ID)
		if err == nil {
			data = loaded
		}
	}
	h.renderErr(w, r, status, "adminscheduler", h.translate(w, r, "admin_scheduler.title"), data, h.translate(w, r, key))
}
