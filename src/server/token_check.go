package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/server/middleware"
)

// NewTokenCheckHandler returns the machine-only token validation endpoint.
// The authenticated identity is resolved by the shared auth middleware.
func NewTokenCheckHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		identity, ok := middleware.AuthFromContext(r.Context())
		if !ok || !identity.IsToken() {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		kind := "owner"
		switch identity.TokenOwnerType {
		case "admin":
			kind = "operator"
		case "user":
			kind = "user"
		default:
			switch identity.Kind {
			case middleware.SubjectAdmin:
				kind = "operator"
			case middleware.SubjectUser:
				kind = "user"
			}
		}
		data := map[string]string{"kind": kind}
		if identity.TokenScope == "agent" {
			data["scope"] = "agent"
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(apierror.Response{OK: true, Data: data})
	})
}
