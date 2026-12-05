package admin

import (
	"net/http"
	"strings"
)

func (h *Handler) privacySignal(r *http.Request) string {
	if strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1" {
		return "sec_gpc"
	}
	if h.config.Web.Headers.HonorDNT && strings.TrimSpace(r.Header.Get("DNT")) == "1" {
		return "dnt"
	}
	return ""
}

func (h *Handler) withPrivacySignal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if signal := h.privacySignal(r); signal != "" && h.audit != nil {
			h.audit("compliance.gpc_honored", "", map[string]any{"signal": signal}, true)
		}
		next.ServeHTTP(w, r)
	})
}
