package handler

import (
	"html/template"
	"net/http"
	"strings"
)

var privacyStatusForm = template.Must(template.New("privacy-status").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Deletion request status</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/runtime.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css"></head>
<body><main><h1>Deletion request status</h1>{{if .Terminal}}<p>Request {{.RequestID}} finished with status: {{.Status}}.</p>{{if .ErrorCode}}<p>Result code: {{.ErrorCode}}</p>{{end}}{{else}}<p>Enter the one-time status capability you received when requesting account deletion.</p><form method="post" action="/users/data/requests/{{.RequestID}}/status"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="capability">Status capability</label><input id="capability" name="capability" type="password" autocomplete="off" required><button type="submit">Check status</button></form>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{end}}</main></body></html>`))

type privacyStatusPage struct {
	RequestID string
	CSRF      string
	Terminal  bool
	Status    string
	ErrorCode string
	Error     string
}

func (h *Handler) webPrivacyStatus(w http.ResponseWriter, r *http.Request) {
	h.renderPrivacyStatus(w, r, privacyStatusPage{RequestID: r.PathValue("request_id"), CSRF: h.csrfToken(w, r)})
}

func (h *Handler) webPrivacyStatusSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	requestID := r.PathValue("request_id")
	capability := strings.TrimSpace(r.FormValue("capability"))
	if len(capability) != 43 {
		h.renderPrivacyStatus(w, r, privacyStatusPage{RequestID: requestID, CSRF: h.csrfToken(w, r), Error: "The capability is invalid or expired."})
		return
	}
	result, err := h.svc.ConsumeUserDataStatusCapability(r.Context(), requestID, capability)
	if err != nil {
		h.renderPrivacyStatus(w, r, privacyStatusPage{RequestID: requestID, CSRF: h.csrfToken(w, r), Error: "The capability is invalid, expired, or already used."})
		return
	}
	h.renderPrivacyStatus(w, r, privacyStatusPage{
		RequestID: result.ID, Terminal: true, Status: result.Status, ErrorCode: result.ErrorCode,
	})
}

func (h *Handler) renderPrivacyStatus(w http.ResponseWriter, r *http.Request, page privacyStatusPage) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := privacyStatusForm.Execute(w, page); err != nil {
		return
	}
}
