package admin

import (
	"net/http"
)

// jsonAPIForTest models an automation client that explicitly requests JSON.
func jsonAPIForTest(handler *Handler) http.Handler {
	api := handler.API(nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "" {
			request := r.Clone(r.Context())
			request.Header.Set("Accept", "application/json")
			r = request
		}
		api.ServeHTTP(w, r)
	})
}
