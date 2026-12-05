package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	htmltemplate "html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/markdown"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/swagger"
)

const mcpProtocolVersion = "2026-07-28"

type mcpRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Method  string `json:"method"`
	Params  struct {
		Name      string                     `json:"name"`
		URI       string                     `json:"uri"`
		Arguments map[string]json.RawMessage `json:"arguments"`
	} `json:"params"`
	Meta map[string]json.RawMessage `json:"_meta"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
}

type mcpHelpTool struct {
	Name            string            `json:"name"`
	Description     string            `json:"description"`
	DescriptionHTML htmltemplate.HTML `json:"-"`
}

type mcpHelpResponse struct {
	Enabled         bool     `json:"enabled"`
	URL             string   `json:"url"`
	ProtocolVersion string   `json:"-"`
	Aliases         []string `json:"aliases"`
	Auth            struct {
		Scheme string `json:"scheme"`
	} `json:"auth"`
	Tools       []mcpHelpTool     `json:"tools"`
	Project     string            `json:"project"`
	ProjectHTML htmltemplate.HTML `json:"-"`
}

type mcpHelpPageData struct {
	mcpHelpResponse
	ClaudeCommand string
	ClientConfig  string
	CurlCommand   string
}

func (h *Handler) mcpHelp(r *http.Request) mcpHelpResponse {
	origin := ""
	if h.resolveOrigin != nil {
		_, origin = h.resolveOrigin(r)
	}
	if origin == "" {
		scheme := "http"
		if h.requestHTTPS(r) {
			scheme = "https"
		}
		origin = scheme + "://" + r.Host
	}
	origin = strings.TrimRight(origin, "/")
	url := origin + h.apiBase() + "/server/mcp"
	tools := h.mcpTools(middleware.AuthInfo{TokenScope: "read", TokenOwnerType: "user"})
	helpTools := make([]mcpHelpTool, 0, len(tools))
	for _, tool := range tools {
		helpTools = append(helpTools, mcpHelpTool{Name: tool.Name, Description: tool.Description, DescriptionHTML: markdown.Render(tool.Description, 2)})
	}
	project := h.config.Server.Pages.Help.MCP
	response := mcpHelpResponse{
		Enabled:         true,
		URL:             url,
		ProtocolVersion: mcpProtocolVersion,
		Aliases:         []string{origin + "/api/mcp", origin + "/mcp"},
		Tools:           helpTools,
		Project:         project,
		ProjectHTML:     markdown.Render(project, 2),
	}
	response.Auth.Scheme = "Bearer"
	return response
}

func (h *Handler) webMCPHelp(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiMCPHelp(w, r)
		return
	}
	lang := h.requestLanguage(w, r)
	data := h.mcpHelp(r)
	claude := "claude mcp add --transport http " + h.config.Server.ApplicationName + " " + data.URL + " --header \"Authorization: Bearer $MCP_TOKEN\""
	clientConfig, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{
		h.config.Server.ApplicationName: map[string]any{"type": "http", "url": data.URL, "headers": map[string]string{"Authorization": "Bearer $MCP_TOKEN"}},
	}}, "", "  ")
	curl := "curl -sS -X POST '" + data.URL + "' -H 'Authorization: Bearer $MCP_TOKEN' -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: " + mcpProtocolVersion + "' -H 'Mcp-Method: tools/list' --data '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"" + mcpProtocolVersion + "\"}}'"
	h.render(w, r, http.StatusOK, "mcphelp", i18n.Translate(lang, "public.help.mcp_title"), mcpHelpPageData{
		mcpHelpResponse: data,
		ClaudeCommand:   claude,
		ClientConfig:    string(clientConfig),
		CurlCommand:     curl,
	})
}

func (h *Handler) apiMCPHelp(w http.ResponseWriter, r *http.Request) {
	sendOK(w, h.mcpHelp(r))
}

// MCP serves the REST operation registry through authenticated Streamable HTTP.
func (h *Handler) MCP() http.Handler {
	return h.withPrivacySignal(http.HandlerFunc(h.serveMCP))
}

func (h *Handler) serveMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeMCPTransportError(w, apierror.CodeMethodNotAllowed)
		return
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !h.mcpOriginAllowed(r, origin) {
		writeMCPTransportError(w, apierror.CodeForbidden)
		return
	}
	body, bodyErr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeMCPAuthError(w, body)
		return
	}
	info, ok := NewVerifier(h.svc, h.sessionCookie()).VerifyToken(r.Context(), parts[1], "mcp")
	if !ok || info.TokenOwnerType != "user" || info.TokenScope == "agent" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeMCPAuthError(w, body)
		return
	}
	if bodyErr != nil {
		writeMCPTransportError(w, apierror.CodeValidationFailed)
		return
	}
	var req mcpRequest
	if err := json.Unmarshal(body, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		writeMCPTransportError(w, apierror.CodeValidationFailed)
		return
	}
	if req.Method == "initialize" || (r.Header.Get("MCP-Protocol-Version") != "" && r.Header.Get("MCP-Protocol-Version") != mcpProtocolVersion) {
		writeMCPError(w, http.StatusBadRequest, req.ID, -32000, "Unsupported protocol version; supported version: "+mcpProtocolVersion)
		return
	}
	if r.Header.Get("MCP-Protocol-Version") != mcpProtocolVersion || r.Header.Get("Mcp-Method") != req.Method {
		writeMCPError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch")
		return
	}
	var bodyVersion string
	_ = json.Unmarshal(req.Meta["io.modelcontextprotocol/protocolVersion"], &bodyVersion)
	if bodyVersion != mcpProtocolVersion {
		writeMCPError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch")
		return
	}
	if req.Method == "tools/call" || req.Method == "resources/read" || req.Method == "prompts/get" {
		name, decodeErr := decodeMCPName(r.Header.Get("Mcp-Name"))
		bodyName := req.Params.Name
		if req.Method != "tools/call" {
			bodyName = req.Params.URI
		}
		if decodeErr != nil || name == "" || name != bodyName {
			writeMCPError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch")
			return
		}
	}
	if req.Method != "tools/list" && req.Method != "tools/call" {
		writeMCPError(w, http.StatusNotFound, req.ID, -32601, "Method not found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if req.Method == "tools/list" {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": h.mcpTools(info)}})
		return
	}
	tool, route := h.mcpRoute(info, req.Params.Name)
	if route == nil {
		writeMCPError(w, http.StatusNotFound, req.ID, -32601, "Tool not found")
		return
	}
	result, status := h.callMCPTool(r, info, parts[1], route, req.Params.Arguments)
	response := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
		"content": []any{map[string]any{"type": "text", "text": result}},
		"isError": status < 200 || status >= 300,
	}}
	_ = tool
	if status == http.StatusForbidden {
		w.Header().Set("X-MCP-Error", "insufficient_scope")
	}
	_ = json.NewEncoder(w).Encode(response)
}

func writeMCPAuthError(w http.ResponseWriter, body []byte) {
	var req mcpRequest
	if err := json.Unmarshal(body, &req); err == nil && req.JSONRPC == "2.0" && req.Method != "" {
		writeMCPError(w, http.StatusUnauthorized, req.ID, -32001, "Unauthorized")
		return
	}
	writeMCPTransportError(w, apierror.CodeUnauthorized)
}

func (h *Handler) mcpOriginAllowed(r *http.Request, origin string) bool {
	if parsed, err := url.Parse(origin); err == nil && parsed.Scheme != "" && parsed.Host != "" && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" {
		if h.resolveOrigin != nil {
			_, resolved := h.resolveOrigin(r)
			if resolved != "" && strings.EqualFold(origin, resolved) {
				return true
			}
		} else {
			scheme := "http"
			if h.requestHTTPS(r) {
				scheme = "https"
			}
			if strings.EqualFold(origin, scheme+"://"+r.Host) {
				return true
			}
		}
	}
	decision := middleware.ResolveCORS(middleware.CORSOptions{Configured: h.config.Web.CORS, Domains: middleware.SplitDomains(config.Domain())}, r)
	if !decision.Explicit {
		return false
	}
	_, ok := decision.Allows(origin)
	return ok
}

func decodeMCPName(value string) (string, error) {
	if strings.HasPrefix(value, "=?base64?") && strings.HasSuffix(value, "?=") {
		encoded := strings.TrimSuffix(strings.TrimPrefix(value, "=?base64?"), "?=")
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(encoded)
		}
		return string(decoded), err
	}
	for _, r := range value {
		if r > 127 || r < 32 {
			return "", strconv.ErrSyntax
		}
	}
	return value, nil
}

func (h *Handler) mcpTools(info middleware.AuthInfo) []mcpTool {
	routes := apiRoutes()
	tools := make([]mcpTool, 0, len(routes))
	for _, route := range routes {
		if !mcpOperationAllowed(route.op, info) {
			continue
		}
		tools = append(tools, mcpTool{
			Name: route.op.ID, Description: route.op.Description,
			InputSchema: mcpInputSchema(route.op), Annotations: mcpAnnotations(route.op.Method),
		})
	}
	return tools
}

func mcpOperationAllowed(op swagger.Operation, info middleware.AuthInfo) bool {
	return mcpOperationEligible(op) && tokenScopeAllows(op, info)
}

func mcpOperationEligible(op swagger.Operation) bool {
	if op.Scope != swagger.ScopeAPI || op.Auth == swagger.AuthSession || op.Auth == swagger.AuthNone && op.Method != http.MethodGet {
		return false
	}
	if strings.HasPrefix(op.Path, "/server/preferences/") || op.Path == "/server/preferences" ||
		strings.Contains(op.ID, "token") || strings.Contains(op.ID, "password") || strings.Contains(op.ID, "2fa") ||
		strings.Contains(op.ID, "oauth") || strings.Contains(op.ID, "login") || strings.Contains(op.ID, "logout") ||
		strings.Contains(op.ID, "register") || strings.Contains(op.ID, "reset") {
		return false
	}
	return true
}

func mcpInputSchema(op swagger.Operation) map[string]any {
	properties := make(map[string]any)
	required := make([]string, 0)
	for _, param := range op.Params {
		properties[param.Name] = map[string]any{"type": mcpJSONType(param.Kind), "description": param.Description}
		if param.Required || param.In == swagger.ParamPath {
			required = append(required, param.Name)
		}
	}
	if op.RequestType != "" {
		for _, typ := range apiTypes {
			if typ.Name != op.RequestType {
				continue
			}
			for _, field := range typ.Fields {
				properties[field.Name] = mcpFieldSchema(field)
				if field.Required {
					required = append(required, field.Name)
				}
			}
		}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}

func mcpFieldSchema(field swagger.Field) map[string]any {
	schema := map[string]any{"type": mcpJSONType(field.Kind)}
	if field.Description != "" {
		schema["description"] = field.Description
	}
	switch field.Kind {
	case swagger.KindJSON:
		schema["additionalProperties"] = true
	case swagger.KindObject:
		if field.Ref == "" {
			schema["additionalProperties"] = true
		} else if object, ok := mcpObjectType(field.Ref); ok {
			schema["properties"], schema["required"] = mcpObjectProperties(object)
			schema["additionalProperties"] = false
		}
	}
	if field.List {
		item := map[string]any{"type": mcpJSONType(field.Kind)}
		if field.Kind == swagger.KindObject && field.Ref != "" {
			if object, ok := mcpObjectType(field.Ref); ok {
				item["properties"], item["required"] = mcpObjectProperties(object)
				item["additionalProperties"] = false
			}
		}
		schema = map[string]any{"type": "array", "items": item}
		if field.Description != "" {
			schema["description"] = field.Description
		}
	}
	return schema
}

func mcpObjectType(name string) (swagger.ObjectType, bool) {
	for _, object := range apiTypes {
		if object.Name == name {
			return object, true
		}
	}
	return swagger.ObjectType{}, false
}

func mcpObjectProperties(object swagger.ObjectType) (map[string]any, []string) {
	properties := make(map[string]any, len(object.Fields))
	required := make([]string, 0, len(object.Fields))
	for _, field := range object.Fields {
		properties[field.Name] = mcpFieldSchema(field)
		if field.Required {
			required = append(required, field.Name)
		}
	}
	return properties, required
}

func mcpJSONType(kind swagger.Kind) string {
	switch kind {
	case swagger.KindInt, swagger.KindFloat:
		return "number"
	case swagger.KindBool:
		return "boolean"
	case swagger.KindObject, swagger.KindJSON:
		return "object"
	default:
		return "string"
	}
}

func mcpAnnotations(method string) map[string]any {
	return map[string]any{
		"readOnlyHint":    method == http.MethodGet,
		"destructiveHint": method == http.MethodDelete,
		"idempotentHint":  method == http.MethodPut || method == http.MethodDelete,
	}
}

func (h *Handler) mcpRoute(info middleware.AuthInfo, name string) (mcpTool, *apiRoute) {
	routes := apiRoutes()
	for index := range routes {
		route := &routes[index]
		if route.op.ID == name && mcpOperationAllowed(route.op, info) {
			return mcpTool{Name: route.op.ID, Description: route.op.Description}, route
		}
	}
	return mcpTool{}, nil
}

func (h *Handler) callMCPTool(parent *http.Request, info middleware.AuthInfo, token string, route *apiRoute, args map[string]json.RawMessage) (string, int) {
	path := route.op.FullPath(h.apiBase())
	query := url.Values{}
	body := make(map[string]json.RawMessage)
	for _, param := range route.op.Params {
		raw, exists := args[param.Name]
		if !exists {
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			value = strings.Trim(string(raw), `"`)
		}
		switch param.In {
		case swagger.ParamPath:
			path = strings.ReplaceAll(path, "{"+param.Name+"}", url.PathEscape(value))
		case swagger.ParamQuery:
			query.Set(param.Name, value)
		}
	}
	for key, value := range args {
		isParam := false
		for _, param := range route.op.Params {
			if param.Name == key {
				isParam = true
				break
			}
		}
		if !isParam {
			body[key] = value
		}
	}
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	var requestBody io.Reader = http.NoBody
	if route.op.RequestType != "" {
		encoded, _ := json.Marshal(body)
		requestBody = bytes.NewReader(encoded)
	}
	req := parent.Clone(middleware.WithAuthInfo(parent, info).Context())
	req.Method = route.op.Method
	req.URL, _ = url.Parse(path)
	req.RequestURI = path
	if requestBody != http.NoBody {
		req.Body = io.NopCloser(requestBody)
	} else {
		req.Body = http.NoBody
	}
	req.Header = parent.Header.Clone()
	req.Header.Set("Authorization", "Bearer "+token)
	if route.op.RequestType != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	recorder := &mcpResponseWriter{header: make(http.Header)}
	h.apiMux().ServeHTTP(recorder, req)
	return strings.TrimSpace(recorder.body.String()), recorder.status
}

type mcpResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (w *mcpResponseWriter) Header() http.Header { return w.header }
func (w *mcpResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}
func (w *mcpResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(data)
}

func writeMCPError(w http.ResponseWriter, status int, id any, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
}

func writeMCPTransportError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	_ = apierror.SendErrorCode(w, code)
}
