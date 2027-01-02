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
	"github.com/webappsgo/redxt/src/urlvars"
)

const mcpProtocolVersion = "2026-07-28"

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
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
	if !ok || !mcpTokenAllowed(info) {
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
	if req.Method == "initialize" || r.Header.Get("MCP-Protocol-Version") != mcpProtocolVersion {
		writeMCPError(w, http.StatusBadRequest, req.ID, -32000, "Unsupported protocol version; supported version: "+mcpProtocolVersion)
		return
	}
	if len(req.ID) == 0 {
		writeMCPError(w, http.StatusBadRequest, nil, -32600, "Invalid Request")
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

func mcpTokenAllowed(info middleware.AuthInfo) bool {
	if !info.IsToken() || info.TokenScope == "agent" {
		return false
	}
	switch info.TokenOwnerType {
	case "admin", "org", "user":
		return true
	default:
		return false
	}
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
	if !urlvars.IsValidOrigin(origin) {
		return false
	}
	if h.publicURLs != nil {
		var overlays []string
		if h.overlayAddresses != nil {
			onion, i2p := h.overlayAddresses()
			overlays = append(overlays, onion, i2p)
		}
		if h.publicURLs.IsOwnOrigin(origin, r, overlays...) {
			return true
		}
	}
	corsOptions := middleware.CORSOptions{
		Configured: h.config.Web.CORS,
		Domains:    middleware.SplitDomains(config.Domain()),
	}
	if h.publicURLs != nil {
		corsOptions.IsTrustedProxy = h.publicURLs.IsTrustedProxy
		corsOptions.LearnedOrigins = func() []string {
			hosts := h.publicURLs.LearnedHosts()
			origins := make([]string, 0, len(hosts))
			for _, host := range hosts {
				origins = append(origins, "https://"+host)
			}
			return origins
		}
	}
	decision := middleware.ResolveCORS(corsOptions, r)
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
	routes := h.mcpRoutes()
	tools := make([]mcpTool, 0, len(routes))
	for _, route := range routes {
		if route.op.MountedWhen != "" && !h.ExternalAuthProviderCondition(route.op.MountedWhen) {
			continue
		}
		if !mcpOperationAllowed(route.op, info) {
			continue
		}
		tools = append(tools, mcpTool{
			Name: route.op.ID, Description: route.op.Description,
			InputSchema: h.mcpInputSchema(route.op), Annotations: mcpAnnotations(route.op.Method),
		})
	}
	return tools
}

func (h *Handler) mcpRoutes() []apiRoute {
	if h.mcpRegistry == nil {
		return apiRoutes()
	}
	owned := make(map[string]apiRoute)
	for _, route := range apiRoutes() {
		owned[route.op.ID] = route
	}
	routes := make([]apiRoute, 0, len(h.mcpRegistry.Operations()))
	for _, operation := range h.mcpRegistry.Operations() {
		if route, exists := owned[operation.ID]; exists {
			route.op = operation
			routes = append(routes, route)
			continue
		}
		var target http.Handler
		switch {
		case operation.Tag == "admin":
			target = h.mcpAdminAPI
		case h.mcpServerAPIs != nil:
			target = h.mcpServerAPIs[operation.ID]
		}
		if target == nil {
			continue
		}
		op := operation
		routes = append(routes, apiRoute{
			op:     op,
			direct: target,
		})
	}
	return routes
}

func mcpOperationAllowed(op swagger.Operation, info middleware.AuthInfo) bool {
	if !mcpOperationEligible(op) {
		return false
	}
	if op.RequiredTokenScope != "" && info.TokenScope != op.RequiredTokenScope {
		return false
	}
	if !mcpOwnerRouteAllows(op, info) {
		return false
	}
	return tokenScopeAllows(op, info)
}

func mcpOwnerRouteAllows(op swagger.Operation, info middleware.AuthInfo) bool {
	if op.Auth == swagger.AuthNone {
		return true
	}
	if op.Path == "/server/auth/check" {
		return true
	}
	switch info.TokenOwnerType {
	case "admin":
		return op.Tag == "admin"
	case "user":
		if strings.HasPrefix(info.TokenCapability, "ddns:update:") {
			return op.ID == "ddns.update" && op.Method == http.MethodPost
		}
		return strings.HasPrefix(op.Path, "/users/") || op.Path == "/users" ||
			strings.HasPrefix(op.Path, "/orgs/") || op.Path == "/orgs"
	case "org":
		return op.Path == "/orgs/{slug}" || strings.HasPrefix(op.Path, "/orgs/{slug}/")
	default:
		return false
	}
}

func mcpOperationEligible(op swagger.Operation) bool {
	if op.Scope != swagger.ScopeAPI || op.Internal || op.Binary != "" || op.Auth == swagger.AuthSession || op.Auth == swagger.AuthNone && op.Method != http.MethodGet {
		return false
	}
	if strings.HasPrefix(op.Path, "/server/preferences/") || op.Path == "/server/preferences" ||
		strings.Contains(op.ID, "token") || strings.Contains(op.ID, "password") || strings.Contains(op.ID, "2fa") ||
		strings.Contains(op.ID, "totp") || strings.Contains(op.ID, "passkey") || strings.Contains(op.ID, "recovery") ||
		strings.Contains(op.ID, "oauth") || strings.Contains(op.ID, "login") || strings.Contains(op.ID, "logout") ||
		strings.Contains(op.ID, "register") || op.ID == "cluster.identity.get" ||
		op.ID == "admin.users.create" {
		return false
	}
	return true
}

func (h *Handler) mcpInputSchema(op swagger.Operation) map[string]any {
	properties := make(map[string]any)
	required := make([]string, 0)
	for _, param := range op.Params {
		properties[param.Name] = map[string]any{"type": mcpJSONType(param.Kind), "description": param.Description}
		if param.Required || param.In == swagger.ParamPath {
			required = append(required, param.Name)
		}
	}
	if op.RequestType != "" {
		if typ, ok := h.mcpObjectType(op.RequestType); ok {
			for _, field := range typ.Fields {
				properties[field.Name] = h.mcpFieldSchema(field)
				if field.Required {
					required = append(required, field.Name)
				}
			}
		}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}

func (h *Handler) mcpFieldSchema(field swagger.Field) map[string]any {
	if field.AdditionalProperties {
		value := map[string]any{"type": mcpJSONType(field.ValueKind)}
		if field.ValueKind == swagger.KindObject && field.ValueRef != "" {
			if object, ok := h.mcpObjectType(field.ValueRef); ok {
				value["properties"], value["required"] = h.mcpObjectProperties(object)
				value["additionalProperties"] = false
			}
		}
		if field.ValueList {
			value = map[string]any{"type": "array", "items": value}
		}
		schema := map[string]any{"type": "object", "additionalProperties": value}
		if field.Description != "" {
			schema["description"] = field.Description
		}
		return schema
	}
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
		} else if object, ok := h.mcpObjectType(field.Ref); ok {
			schema["properties"], schema["required"] = h.mcpObjectProperties(object)
			schema["additionalProperties"] = false
		}
	}
	if field.List {
		item := map[string]any{"type": mcpJSONType(field.Kind)}
		if field.Kind == swagger.KindObject && field.Ref != "" {
			if object, ok := h.mcpObjectType(field.Ref); ok {
				item["properties"], item["required"] = h.mcpObjectProperties(object)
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

func (h *Handler) mcpObjectType(name string) (swagger.ObjectType, bool) {
	if h.mcpRegistry != nil {
		if object, ok := h.mcpRegistry.Type(name); ok {
			return object, true
		}
	}
	for _, object := range apiTypes {
		if object.Name == name {
			return object, true
		}
	}
	return swagger.ObjectType{}, false
}

func (h *Handler) mcpObjectProperties(object swagger.ObjectType) (map[string]any, []string) {
	properties := make(map[string]any, len(object.Fields))
	required := make([]string, 0, len(object.Fields))
	for _, field := range object.Fields {
		properties[field.Name] = h.mcpFieldSchema(field)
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
	routes := h.mcpRoutes()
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
	info.Source = "mcp"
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
	req.Header.Del("Cookie")
	req.Header.Set("Authorization", "Bearer "+token)
	if route.op.RequestType != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	recorder := &mcpResponseWriter{header: make(http.Header)}
	dispatch := route.direct
	if dispatch == nil {
		dispatch = h.apiMux()
	}
	if h.mcpDispatch != nil {
		dispatch = h.mcpDispatch(dispatch)
	}
	dispatch.ServeHTTP(recorder, req)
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
