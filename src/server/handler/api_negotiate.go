package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/webappsgo/redxt/src/common/httputil"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/swagger"
)

func (h *Handler) negotiateAPI(registry *redxtserver.RouteRegistry, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		format := httputil.NegotiateAPI(r)
		request := r
		path := r.URL.Path
		textSuffix := strings.HasSuffix(path, httputil.TextExtension)
		if textSuffix {
			path = strings.TrimSuffix(path, httputil.TextExtension)
		}
		operation, found := apiOperation(registry, r.Method, path)
		if textSuffix && found && operation.Binary != "" {
			w.Header().Set("Content-Type", httputil.FormatText.ContentType())
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("ERROR: NOT_FOUND: Resource not found\n"))
			return
		}
		if textSuffix {
			clone := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = path
			urlCopy.RawPath = ""
			clone.URL = &urlCopy
			clone.RequestURI = clone.URL.RequestURI()
			request = clone
		}

		recorder := &apiNegotiationRecorder{header: make(http.Header)}
		next.ServeHTTP(recorder, request)
		if recorder.status == 0 {
			recorder.status = http.StatusOK
		}
		contentType := recorder.header.Get("Content-Type")
		binarySuccess := found && operation.Binary != "" && recorder.status >= 200 && recorder.status < 300
		if format != httputil.FormatText || binarySuccess || !isJSONContentType(contentType) {
			copyAPIHeaders(w.Header(), recorder.header)
			w.WriteHeader(recorder.status)
			_, _ = w.Write(recorder.body.Bytes())
			return
		}

		copyAPIHeaders(w.Header(), recorder.header)
		w.Header().Set("Content-Type", httputil.FormatText.ContentType())
		w.Header().Del("Content-Length")
		w.WriteHeader(recorder.status)
		_, _ = w.Write(serializeAPIText(operation, found, recorder.status, recorder.body.Bytes()))
	})
}

func apiOperation(registry *redxtserver.RouteRegistry, method, path string) (swagger.Operation, bool) {
	for _, route := range registry.Routes() {
		if route.Operation != nil && route.Method == method && apiPathMatches(route.Path, path) {
			return *route.Operation, true
		}
	}
	return swagger.Operation{}, false
}

func apiPathMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for index, part := range patternParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			if pathParts[index] == "" {
				return false
			}
			continue
		}
		if part != pathParts[index] {
			return false
		}
	}
	return true
}

type apiNegotiationRecorder struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (w *apiNegotiationRecorder) Header() http.Header { return w.header }

func (w *apiNegotiationRecorder) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *apiNegotiationRecorder) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(data)
}

func copyAPIHeaders(destination, source http.Header) {
	for name, values := range source {
		for _, value := range values {
			destination.Add(name, value)
		}
	}
}

func isJSONContentType(value string) bool {
	return strings.Contains(strings.ToLower(value), "application/json")
}

func serializeAPIText(operation swagger.Operation, found bool, status int, body []byte) []byte {
	var envelope map[string]any
	if err := json.Unmarshal(body, &envelope); err != nil {
		return []byte("ERROR: SERVER_ERROR: Response could not be serialized\n")
	}
	if status < 200 || status >= 300 || envelope["ok"] == false {
		code, _ := envelope["error"].(string)
		message, _ := envelope["message"].(string)
		if code == "" {
			code = "SERVER_ERROR"
		}
		if message == "" {
			message = "Request failed"
		}
		return []byte(fmt.Sprintf("ERROR: %s: %s\n", code, message))
	}

	message, _ := envelope["message"].(string)
	if message == "" {
		message = defaultAPITextMessage(operation, found)
	}
	data, hasData := envelope["data"]
	if primary := operation.Primary; found && primary != "" {
		if object, ok := data.(map[string]any); ok {
			if value, exists := object[primary]; exists {
				return []byte(apiTextValue(value) + "\n")
			}
		}
	}
	if !hasData || data == nil {
		return []byte("OK: " + message + "\n")
	}

	var output strings.Builder
	if list, ok := data.([]any); ok {
		fmt.Fprintf(&output, "OK: %d items found\n", len(list))
		_, objectList := firstMap(list)
		for index, item := range list {
			if index > 0 && objectList {
				output.WriteByte('\n')
			}
			if object, ok := item.(map[string]any); ok {
				apiTextWriteObject(&output, object, operation.ResponseType, "")
			} else {
				output.WriteString(apiTextValue(item))
				output.WriteByte('\n')
			}
		}
		return []byte(output.String())
	}

	output.WriteString("OK: " + message + "\n")
	apiTextWriteValue(&output, data, operation.ResponseType)
	return []byte(output.String())
}

func defaultAPITextMessage(operation swagger.Operation, found bool) string {
	if found && operation.Message != "" {
		return operation.Message
	}
	if !found {
		return "Request completed"
	}
	switch operation.Method {
	case http.MethodGet:
		return "Retrieved successfully"
	case http.MethodPost:
		return "Created successfully"
	case http.MethodPut, http.MethodPatch:
		return "Updated successfully"
	case http.MethodDelete:
		return "Deleted successfully"
	default:
		return "OK"
	}
}

func apiTextWriteValue(output *strings.Builder, value any, typeName string) {
	switch typed := value.(type) {
	case map[string]any:
		apiTextWriteObject(output, typed, typeName, "")
	case []any:
		output.WriteString(apiTextValue(typed))
		output.WriteByte('\n')
	default:
		output.WriteString(apiTextValue(value))
		output.WriteByte('\n')
	}
}

func firstMap(values []any) (map[string]any, bool) {
	if len(values) == 0 {
		return nil, false
	}
	value, ok := values[0].(map[string]any)
	return value, ok
}

func apiTextWriteObject(output *strings.Builder, value map[string]any, typeName, prefix string) {
	fields := apiObjectFields(typeName)
	if len(fields) == 0 {
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			child := value[key]
			if nested, ok := child.(map[string]any); ok {
				apiTextWriteObject(output, nested, "", prefix+key+".")
				continue
			}
			fmt.Fprintf(output, "%s%s: %s\n", prefix, key, apiTextValue(child))
		}
		return
	}
	for _, field := range fields {
		child, exists := value[field.Name]
		if !exists {
			continue
		}
		key := prefix + field.Name
		if nested, ok := child.(map[string]any); ok {
			apiTextWriteObject(output, nested, field.Ref, key+".")
			continue
		}
		fmt.Fprintf(output, "%s: %s\n", key, apiTextValue(child))
	}
}

func apiObjectFields(typeName string) []swagger.Field {
	for _, object := range apiTypes {
		if object.Name == typeName {
			return object.Fields
		}
	}
	return nil
}

func apiTextValue(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case bool:
		return fmt.Sprint(typed)
	case float64:
		return fmt.Sprint(typed)
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, apiTextValue(item))
		}
		return strings.Join(parts, ", ")
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, key+": "+apiTextValue(typed[key]))
		}
		return strings.Join(parts, ", ")
	default:
		return fmt.Sprint(value)
	}
}
