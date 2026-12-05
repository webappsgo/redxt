package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/scheduler"
)

type schedulerPageData struct {
	Tasks       []scheduler.TaskStatus
	HistoryTask string
	History     []scheduler.RunRecord
}

func (h *Handler) schedulerPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	manager := h.schedulerManager()
	if manager == nil {
		h.renderErr(w, r, http.StatusServiceUnavailable, "adminscheduler", h.translate(w, r, "admin_scheduler.title"), schedulerPageData{}, h.translate(w, r, "admin_scheduler.unavailable"))
		return
	}
	data, err := h.loadSchedulerPage(r, manager)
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

func (h *Handler) loadSchedulerPage(r *http.Request, manager *scheduler.Scheduler) (schedulerPageData, error) {
	data := schedulerPageData{}
	tasks, err := manager.Tasks(r.Context())
	if err != nil {
		return data, err
	}
	data.Tasks = tasks
	selected := r.URL.Query().Get("task")
	if selected == "" {
		return data, nil
	}
	for _, task := range tasks {
		if task.Name == selected {
			data.HistoryTask = selected
			data.History, err = manager.History(r.Context(), selected, 100)
			return data, err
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
	name := strings.TrimSpace(formValue(r, "task"))
	mode := formValue(r, "schedule_preset")
	schedule := mode
	if mode == "custom" {
		schedule = strings.TrimSpace(formValue(r, "schedule_custom"))
	}
	if name == "" || schedule == "" {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_scheduler.validation_error")
		return
	}
	if _, err := scheduler.ParseSchedule(schedule); err != nil {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_scheduler.validation_error")
		return
	}
	enabled := formValue(r, "enabled") == "1"
	backupTask := name == "backup_daily" || name == "backup_hourly"
	if name == "backup_daily" && !validFiveFieldCron(schedule) {
		h.renderSchedulerError(w, r, http.StatusBadRequest, "admin_scheduler.validation_error")
		return
	}
	previous := h.config.Server.Scheduler.Tasks[name]
	if previous.Schedule == "" {
		previous = config.DefaultConfig().Server.Scheduler.Tasks[name]
	}
	if err := manager.Update(r.Context(), name, schedule, enabled); err != nil {
		status, key := schedulerError(err)
		h.renderSchedulerError(w, r, status, key)
		return
	}
	if backupTask {
		if h.config.Server.Scheduler.Tasks == nil {
			h.config.Server.Scheduler.Tasks = make(map[string]config.SchedulerTask)
		}
		updatedTask := previous
		updatedTask.Schedule = schedule
		updatedTask.Enabled = enabled
		h.config.Server.Scheduler.Tasks[name] = updatedTask
		if err := h.config.Save(); err != nil {
			h.config.Server.Scheduler.Tasks[name] = previous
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
	name := strings.TrimSpace(formValue(r, "task"))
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
		loaded, err := h.loadSchedulerPage(r, manager)
		if err == nil {
			data = loaded
		}
	}
	h.renderErr(w, r, status, "adminscheduler", h.translate(w, r, "admin_scheduler.title"), data, h.translate(w, r, key))
}
