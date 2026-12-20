package server

import (
	"net/http"
	"strconv"
	"strings"
)

func headResponse(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}

		response := &headResponseWriter{header: w.Header().Clone()}
		next.ServeHTTP(response, r)
		for name := range w.Header() {
			delete(w.Header(), name)
		}
		for name, values := range response.header {
			if strings.EqualFold(name, "Set-Cookie") {
				continue
			}
			w.Header()[name] = append([]string(nil), values...)
		}
		if response.status == 0 {
			response.status = http.StatusOK
		}
		if w.Header().Get("Content-Length") == "" && response.status != http.StatusNoContent && response.status != http.StatusNotModified {
			w.Header().Set("Content-Length", httpContentLength(response.bytesWritten))
		}
		w.WriteHeader(response.status)
	})
}

type headResponseWriter struct {
	header       http.Header
	status       int
	bytesWritten int64
}

func (w *headResponseWriter) Header() http.Header { return w.header }

func (w *headResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *headResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.bytesWritten += int64(len(body))
	return len(body), nil
}

func httpContentLength(size int64) string {
	return strconv.FormatInt(size, 10)
}
