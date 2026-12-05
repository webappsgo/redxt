package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

type privacyRequestAccepted struct {
	RequestID        string `json:"request_id"`
	StatusURL        string `json:"status_url"`
	Status           string `json:"status"`
	StatusCapability string `json:"status_capability,omitempty"`
}

type privacyRequestStatus struct {
	RequestID string `json:"request_id"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
	ErrorCode string `json:"error_code"`
}

func (h *Handler) apiRequestDataExport(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	result, err := h.svc.RequestUserData(r.Context(), c.UserID, c.Binding, "export", false)
	if err != nil {
		writePrivacyRequestError(w, err)
		return
	}
	h.writeAcceptedPrivacyRequest(w, result, "")
}

func (h *Handler) apiDownloadDataExport(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	data, err := h.svc.UserDataExport(r.Context(), c.UserID, strings.TrimSpace(r.PathValue("export_id")))
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="redxt-data-export.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (h *Handler) apiGetUserConsents(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	history, latest, err := h.svc.UserConsentHistory(r.Context(), c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	views := make([]map[string]any, 0, len(history))
	for _, record := range history {
		views = append(views, map[string]any{
			"category": record.Category, "value": record.Value, "policy_version": record.PolicyVersion,
			"source": record.Source, "created_at": record.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{"latest": latest, "history": views})
}

func (h *Handler) apiPatchUserConsents(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	var body struct {
		Consents map[string]json.RawMessage `json:"consents"`
	}
	if _, err := bind(r, &body); err != nil || len(body.Consents) == 0 {
		badRequest(w)
		return
	}
	values := make(map[string]bool, len(body.Consents))
	for category, raw := range body.Consents {
		if category != "preferences" && category != "analytics" {
			badRequest(w)
			return
		}
		value := strings.TrimSpace(string(raw))
		if value != "true" && value != "false" {
			badRequest(w)
			return
		}
		values[category] = value == "true"
	}
	if err := h.svc.SaveUserConsents(r.Context(), c.UserID, values); err != nil {
		if errors.Is(err, service.ErrValidation) {
			badRequest(w)
			return
		}
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{"updated": values})
}

func (h *Handler) apiImportUserConsents(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	var body struct {
		CookieConsent string `json:"cookie_consent"`
	}
	if _, err := bind(r, &body); err != nil || body.CookieConsent == "" {
		badRequest(w)
		return
	}
	if err := h.svc.ImportUserConsent(r.Context(), c.UserID, body.CookieConsent); err != nil {
		if errors.Is(err, service.ErrValidation) {
			badRequest(w)
			return
		}
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]bool{"imported": true})
}

func (h *Handler) apiRequestDataDeletion(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if _, err := bind(r, &body); err != nil || !body.Confirm {
		badRequest(w)
		return
	}
	result, err := h.svc.RequestUserData(r.Context(), c.UserID, c.Binding, "delete", body.Confirm)
	if err != nil {
		writePrivacyRequestError(w, err)
		return
	}
	h.writeAcceptedPrivacyRequest(w, result, result.Capability)
}

func (h *Handler) apiGetDataRequest(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	requestID := strings.TrimSpace(r.PathValue("request_id"))
	request, err := h.svc.UserDataRequest(r.Context(), c.UserID, requestID)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, privacyRequestStatusView(request))
}

func (h *Handler) apiCancelDataDeletion(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	request, err := h.svc.CancelUserDataDeletion(r.Context(), c.UserID, c.Binding, strings.TrimSpace(r.PathValue("request_id")))
	if err != nil {
		writePrivacyRequestError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, privacyRequestStatusView(request))
}

func (h *Handler) writeAcceptedPrivacyRequest(w http.ResponseWriter, result service.PrivacyDataRequest, capability string) {
	w.Header().Set("Cache-Control", "no-store")
	statusURL := "/users/data/requests/" + result.Request.ID
	if result.Request.Kind == "delete" {
		statusURL += "/status"
	} else {
		statusURL = h.apiBase() + statusURL
	}
	w.WriteHeader(http.StatusAccepted)
	sendOK(w, privacyRequestAccepted{
		RequestID:        result.Request.ID,
		StatusURL:        statusURL,
		Status:           result.Request.Status,
		StatusCapability: capability,
	})
}

func privacyRequestStatusView(request store.PrivacyRequest) privacyRequestStatus {
	view := privacyRequestStatus{
		RequestID: request.ID,
		Kind:      request.Kind,
		Status:    request.Status,
		CreatedAt: request.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt: request.UpdatedAt.UTC().Format(time.RFC3339),
		ErrorCode: request.ErrorCode,
	}
	return view
}

func writePrivacyRequestError(w http.ResponseWriter, err error) {
	if errors.Is(err, service.ErrInvalidCredentials) {
		writeReauthenticationError(w, err)
		return
	}
	sendErr(w, err)
}
