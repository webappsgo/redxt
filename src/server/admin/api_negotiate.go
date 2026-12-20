package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/common/httputil"
)

// negotiateAPI applies PART 14's API response rules to the operator API.
// The API is bearer authenticated, but its response representation follows
// the same rules as every other versioned API route.
func negotiateAPI(next http.Handler, authorizeBinaryText func(http.ResponseWriter, *http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		textSuffix := strings.HasSuffix(path, httputil.TextExtension)
		if textSuffix {
			path = strings.TrimSuffix(path, httputil.TextExtension)
			if r.Method == http.MethodGet && strings.HasSuffix(path, "/download") {
				if authorizeBinaryText != nil {
					recorder := &adminAPIRecorder{destination: w, header: make(http.Header), method: r.Method}
					if !authorizeBinaryText(recorder, r) {
						flushAdminText(w, recorder)
						return
					}
				}
				writeAdminTextError(w, http.StatusNotFound, "NOT_FOUND", "Resource not found")
				return
			}
			clone := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = path
			urlCopy.RawPath = ""
			clone.URL = &urlCopy
			clone.RequestURI = clone.URL.RequestURI()
			r = clone
		}

		format := httputil.NegotiateAPI(r)
		if textSuffix {
			format = httputil.FormatText
		}
		if format != httputil.FormatText {
			next.ServeHTTP(w, r)
			return
		}

		recorder := &adminAPIRecorder{destination: w, header: make(http.Header), method: r.Method}
		next.ServeHTTP(recorder, r)
		if recorder.streaming {
			return
		}
		flushAdminText(w, recorder)
	})
}

func flushAdminText(w http.ResponseWriter, recorder *adminAPIRecorder) {
	if recorder.status == 0 {
		recorder.status = http.StatusOK
	}
	copyAdminHeaders(w.Header(), recorder.header)
	if recorder.method == http.MethodHead {
		if isAdminJSON(recorder.header.Get("Content-Type")) {
			w.Header().Set("Content-Type", httputil.FormatText.ContentType())
			w.Header().Del("Content-Length")
		}
		w.WriteHeader(recorder.status)
		return
	}
	if isAdminJSON(recorder.header.Get("Content-Type")) {
		w.Header().Set("Content-Type", httputil.FormatText.ContentType())
		w.Header().Del("Content-Length")
		w.WriteHeader(recorder.status)
		_, _ = w.Write(serializeAdminAPIText(recorder.status, recorder.method, recorder.body.Bytes()))
		return
	}
	w.WriteHeader(recorder.status)
	_, _ = w.Write(recorder.body.Bytes())
}

type adminAPIRecorder struct {
	destination http.ResponseWriter
	header      http.Header
	body        bytes.Buffer
	status      int
	streaming   bool
	method      string
}

func (w *adminAPIRecorder) Header() http.Header { return w.header }

func (w *adminAPIRecorder) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	if !isAdminJSON(w.header.Get("Content-Type")) {
		w.commit()
	}
}

func (w *adminAPIRecorder) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
		if !isAdminJSON(w.header.Get("Content-Type")) {
			w.commit()
		}
	}
	if w.streaming {
		return w.destination.Write(data)
	}
	return w.body.Write(data)
}

func (w *adminAPIRecorder) commit() {
	copyAdminHeaders(w.destination.Header(), w.header)
	w.destination.WriteHeader(w.status)
	w.streaming = true
	if w.body.Len() > 0 {
		_, _ = w.destination.Write(w.body.Bytes())
		w.body.Reset()
	}
}

func copyAdminHeaders(destination, source http.Header) {
	for name, values := range source {
		for _, value := range values {
			destination.Add(name, value)
		}
	}
}

func isAdminJSON(contentType string) bool {
	return strings.HasPrefix(strings.ToLower(contentType), "application/json")
}

type orderedObject []orderedField

type orderedField struct {
	name  string
	value any
}

func serializeAdminAPIText(status int, method string, body []byte) []byte {
	var envelope struct {
		OK      bool            `json:"ok"`
		Error   string          `json:"error"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return []byte("ERROR: SERVER_ERROR: Response could not be serialized\n")
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices || !envelope.OK {
		code, message := envelope.Error, envelope.Message
		if code == "" {
			code = "SERVER_ERROR"
		}
		if message == "" {
			message = "Request failed"
		}
		return []byte(fmt.Sprintf("ERROR: %s: %s\n", code, message))
	}

	message := envelope.Message
	if message == "" {
		switch method {
		case http.MethodGet:
			message = "Retrieved successfully"
		case http.MethodPost:
			message = "Created successfully"
		case http.MethodPut, http.MethodPatch:
			message = "Updated successfully"
		case http.MethodDelete:
			message = "Deleted successfully"
		default:
			message = "OK"
		}
	}
	if len(envelope.Data) == 0 || bytes.Equal(bytes.TrimSpace(envelope.Data), []byte("null")) {
		return []byte("OK: " + message + "\n")
	}
	decoder := json.NewDecoder(bytes.NewReader(envelope.Data))
	decoder.UseNumber()
	value, err := readOrderedJSON(decoder)
	if err != nil {
		return []byte("ERROR: SERVER_ERROR: Response could not be serialized\n")
	}
	var output strings.Builder
	if list, ok := value.([]any); ok {
		fmt.Fprintf(&output, "OK: %d items found\n", len(list))
		objects := len(list) > 0
		for _, item := range list {
			if _, ok := item.(orderedObject); !ok {
				objects = false
				break
			}
		}
		for index, item := range list {
			if index > 0 && objects {
				output.WriteByte('\n')
			}
			writeAdminTextValue(&output, item, "")
		}
		return []byte(output.String())
	}
	output.WriteString("OK: " + message + "\n")
	writeAdminTextValue(&output, value, "")
	return []byte(output.String())
}

func readOrderedJSON(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return token, nil
	}
	switch delimiter {
	case '{':
		object := orderedObject{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			value, err := readOrderedJSON(decoder)
			if err != nil {
				return nil, err
			}
			object = append(object, orderedField{name: key.(string), value: value})
		}
		_, err := decoder.Token()
		return object, err
	case '[':
		list := []any{}
		for decoder.More() {
			value, err := readOrderedJSON(decoder)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		_, err := decoder.Token()
		return list, err
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
}

func writeAdminTextValue(output *strings.Builder, value any, prefix string) {
	switch typed := value.(type) {
	case orderedObject:
		for _, field := range typed {
			key := prefix + field.name
			if _, nested := field.value.(orderedObject); nested {
				writeAdminTextValue(output, field.value, key+".")
				continue
			}
			fmt.Fprintf(output, "%s: %s\n", key, adminTextScalar(field.value))
		}
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, adminTextScalar(item))
		}
		fmt.Fprintf(output, "%s: %s\n", prefix, strings.Join(parts, ", "))
	default:
		if prefix == "" {
			fmt.Fprintln(output, adminTextScalar(typed))
		} else {
			fmt.Fprintf(output, "%s: %s\n", prefix, adminTextScalar(typed))
		}
	}
}

func adminTextScalar(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case bool, json.Number, float64:
		return fmt.Sprint(typed)
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, adminTextScalar(item))
		}
		return strings.Join(parts, ", ")
	case orderedObject:
		parts := make([]string, 0, len(typed))
		for _, field := range typed {
			parts = append(parts, field.name+": "+adminTextScalar(field.value))
		}
		return strings.Join(parts, ", ")
	default:
		return fmt.Sprint(value)
	}
}

func writeAdminTextError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", httputil.FormatText.ContentType())
	w.WriteHeader(status)
	_, _ = io.WriteString(w, fmt.Sprintf("ERROR: %s: %s\n", code, message))
}
