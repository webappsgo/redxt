package admin

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
)

type schedulerTaskAPI struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Schedule    string `json:"schedule"`
	Enabled     bool   `json:"enabled"`
	Running     bool   `json:"running"`
	LastRunAt   any    `json:"last_run_at"`
	LastStatus  string `json:"last_status"`
	NextRunAt   any    `json:"next_run_at"`
}

type schedulerRunAPI struct {
	TaskName   string `json:"task_name"`
	NodeID     string `json:"node_id"`
	Status     string `json:"status"`
	Message    string `json:"message"`
	DurationMS int64  `json:"duration_ms"`
	StartedAt  any    `json:"started_at"`
	FinishedAt any    `json:"finished_at"`
}

func schedulerTaskView(task scheduler.TaskStatus) schedulerTaskAPI {
	return schedulerTaskAPI{ID: task.Name, Name: task.Name, Description: task.Description, Schedule: task.Schedule, Enabled: task.Enabled, Running: task.Running, LastRunAt: task.LastRunAt, LastStatus: task.LastStatus, NextRunAt: task.NextRunAt}
}

func schedulerRunView(record scheduler.RunRecord) schedulerRunAPI {
	return schedulerRunAPI{TaskName: record.TaskName, NodeID: record.NodeID, Status: record.Status, Message: record.Message, DurationMS: record.Duration.Milliseconds(), StartedAt: record.StartedAt, FinishedAt: record.FinishedAt}
}

func (h *Handler) apiScheduler(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	manager := h.schedulerManager()
	if manager == nil {
		_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeServerError, Message: "scheduler is unavailable", HTTPStatusCode: http.StatusServiceUnavailable})
		return
	}
	name := strings.TrimSpace(r.PathValue("id"))
	if r.URL.Path == h.config.APIBasePath()+h.config.AdminBasePath()+"/scheduler" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		tasks, err := manager.Tasks(r.Context())
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		result := make([]schedulerTaskAPI, 0, len(tasks))
		for _, task := range tasks {
			result = append(result, schedulerTaskView(task))
		}
		_ = apierror.SendOK(w, result)
		return
	}
	if name == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/history") {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
		page, limit, valid := schedulerPageQuery(r)
		if !valid {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		records, err := manager.HistoryPage(r.Context(), name, (page-1)*limit, limit)
		if err != nil {
			status, _ := schedulerError(err)
			if status == http.StatusNotFound {
				_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
			} else {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			}
			return
		}
		result := make([]schedulerRunAPI, 0, len(records))
		for _, record := range records {
			result = append(result, schedulerRunView(record))
		}
		_ = apierror.SendOKWithPagination(w, result, map[string]int{"page": page, "limit": limit})
		return
	}
	tasks, err := manager.Tasks(r.Context())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	var task scheduler.TaskStatus
	found := false
	for _, candidate := range tasks {
		if candidate.Name == name {
			task, found = candidate, true
			break
		}
	}
	if !found {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	if r.Method == http.MethodGet {
		_ = apierror.SendOK(w, schedulerTaskView(task))
		return
	}
	if !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	var errUpdate error
	previous := h.backupTaskConfig(name, task)
	switch r.Method {
	case http.MethodPatch:
		var input struct {
			Schedule string `json:"schedule"`
		}
		if !decodePageJSON(w, r, &input) {
			return
		}
		if strings.TrimSpace(input.Schedule) == "" {
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
			return
		}
		errUpdate = manager.Update(r.Context(), name, strings.TrimSpace(input.Schedule), task.Enabled)
	case http.MethodPost:
		switch {
		case strings.HasSuffix(r.URL.Path, "/run"):
			errUpdate = manager.RunNow(name)
		case strings.HasSuffix(r.URL.Path, "/enable"):
			errUpdate = manager.Update(r.Context(), name, task.Schedule, true)
		case strings.HasSuffix(r.URL.Path, "/disable"):
			errUpdate = manager.Update(r.Context(), name, task.Schedule, false)
		default:
			w.Header().Set("Allow", "GET, PATCH")
			_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
			return
		}
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if errUpdate != nil {
		status, _ := schedulerError(errUpdate)
		switch status {
		case http.StatusNotFound:
			_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		case http.StatusConflict:
			_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		case http.StatusServiceUnavailable:
			_ = apierror.SendError(w, &apierror.Error{Code: apierror.CodeServerError, Message: "scheduler is unavailable", HTTPStatusCode: http.StatusServiceUnavailable})
		default:
			_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		}
		return
	}
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/run") {
		if name == "backup_daily" || name == "backup_hourly" {
			if err := h.saveBackupTaskConfig(name, task.Schedule, task.Enabled, previous); err != nil {
				_ = manager.Update(r.Context(), name, previous.Schedule, previous.Enabled)
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
		}
	}
	h.auditAPI(r.Context(), "scheduler.task.updated", auth.actor, map[string]any{"task": name, "action": r.Method}, true)
	updated, err := manager.Tasks(r.Context())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	for _, candidate := range updated {
		if candidate.Name == name {
			_ = apierror.SendOK(w, schedulerTaskView(candidate))
			return
		}
	}
	_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
}

func schedulerPageQuery(r *http.Request) (int, int, bool) {
	page, limit := 1, 50
	if raw := r.URL.Query().Get("page"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 1000000 {
			return 0, 0, false
		}
		page = value
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			return 0, 0, false
		}
		limit = value
	}
	return page, limit, true
}
