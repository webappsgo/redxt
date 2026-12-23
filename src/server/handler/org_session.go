package handler

import (
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
)

const maxOrgSessionPage = 100

type orgSessionView struct {
	ID         string    `json:"session_id"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
}
type listPagination struct {
	Page  int `json:"page"`
	Limit int `json:"limit"`
	Total int `json:"total"`
	Pages int `json:"pages"`
}

// apiListOrgSessions lists active sessions held by organization members.
func (h *Handler) apiListOrgSessions(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, ok := orgSessionPage(r)
	if !ok {
		badRequest(w)
		return
	}
	if page > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	items, total, err := h.svc.ListOrgSessions(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	views := make([]orgSessionView, 0, len(items))
	for _, item := range items {
		views = append(views, orgSessionView{
			ID: item.ID, UserID: item.UserID, Username: item.Username,
			CreatedAt: item.CreatedAt, LastSeenAt: item.LastSeenAt,
			IP: item.IP, UserAgent: item.UserAgent,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = apierror.SendOKWithPagination(w, views, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

// apiRevokeOrgSession ends one active session. The service and store both
// enforce the owner/admin restriction and protect the organization owner.
func (h *Handler) apiRevokeOrgSession(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if err := h.svc.RevokeOrgSession(r.Context(), access.Org.ID, c.UserID, r.PathValue("session_id")); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]bool{"deleted": true})
}

func orgSessionPage(r *http.Request) (int, int, bool) {
	page, limit := 1, 25
	query := r.URL.Query()
	for _, key := range []string{"page", "limit"} {
		values, exists := query[key]
		if !exists {
			continue
		}
		if len(values) != 1 {
			return 0, 0, false
		}
		value, err := strconv.Atoi(values[0])
		if err != nil || value < 1 {
			return 0, 0, false
		}
		if key == "page" {
			page = value
		} else {
			limit = value
		}
	}
	if limit > maxOrgSessionPage {
		return 0, 0, false
	}
	return page, limit, true
}
