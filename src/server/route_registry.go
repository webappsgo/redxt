package server

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/webappsgo/redxt/src/swagger"
)

// Route is the common HTTP declaration used by the server route registry.
type Route struct {
	Method      string
	Kind        string
	Path        string
	OperationID string
	Summary     string
	Listed      bool
	Internal    bool
	MountedWhen string
	Class       string
	Operation   *swagger.Operation
	Page        *PageMetadata
	Handler     http.Handler
}

// PageMetadata identifies a rendered PAGE route and its navigation metadata.
type PageMetadata struct {
	Path           string
	Hub            string
	TitleKey       string
	DescriptionKey string
	Order          int
	Sitemap        bool
	Enabled        func() bool
}

type pageMetadataHandler struct {
	http.Handler
	metadata PageMetadata
}

func (h pageMetadataHandler) PageMetadata() PageMetadata { return h.metadata }

// WithPageMetadata associates rendered-page metadata with a route handler.
func WithPageMetadata(metadata PageMetadata, handler http.Handler) http.Handler {
	return pageMetadataHandler{Handler: handler, metadata: metadata}
}

// PageRegistry is a global or hub-scoped view of rendered PAGE routes.
type PageRegistry struct {
	routeRegistry *RouteRegistry
	hub           string
}

// Entries returns the enabled rendered pages in deterministic order.
func (p PageRegistry) Entries() []PageMetadata {
	if p.routeRegistry == nil {
		return nil
	}
	entries := make([]PageMetadata, 0)
	for _, route := range p.routeRegistry.Routes() {
		if route.Page == nil || p.hub != "" && route.Page.Hub != p.hub {
			continue
		}
		if !p.routeRegistry.IsMounted(route.MountedWhen) {
			continue
		}
		if route.Page.Enabled != nil && !route.Page.Enabled() {
			continue
		}
		entries = append(entries, *route.Page)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Hub != entries[j].Hub {
			return entries[i].Hub < entries[j].Hub
		}
		if entries[i].Order != entries[j].Order {
			return entries[i].Order < entries[j].Order
		}
		return entries[i].Path < entries[j].Path
	})
	return entries
}

// SitemapPaths returns the enabled rendered pages explicitly included in the sitemap.
func (p PageRegistry) SitemapPaths() []string {
	paths := make([]string, 0)
	for _, entry := range p.Entries() {
		if entry.Sitemap {
			path := entry.Path
			if path == "/{$}" {
				path = "/"
			}
			paths = append(paths, path)
		}
	}
	return paths
}

// Child returns a composed view containing one navigation hub.
func (p PageRegistry) Child(hub string) PageRegistry {
	p.hub = hub
	return p
}

// RouteRegistry validates route declarations and mounts each accepted route
// on its owned mux exactly once.
type RouteRegistry struct {
	mux              *http.ServeMux
	mounted          func(string) bool
	state            *routeRegistryState
	defaultKind      string
	lookupOperations func(string) []swagger.Operation
	mountMu          sync.Mutex
	mounts           map[string]struct{}
}

type routeRegistryState struct {
	mu        sync.RWMutex
	byPattern map[string]Route
}

type routeClassHandler struct {
	http.Handler
	class string
}

func (h routeClassHandler) RouteClass() string { return h.class }

// WithRouteClass records a handler's request class for its Route declaration.
func WithRouteClass(class string, handler http.Handler) http.Handler {
	return routeClassHandler{Handler: handler, class: class}
}

// NewRouteRegistry creates a registry that owns mux and evaluates mounted
// conditions against the current configuration through mounted.
func NewRouteRegistry(mux *http.ServeMux, mounted func(string) bool) *RouteRegistry {
	if mux == nil {
		mux = http.NewServeMux()
	}
	return &RouteRegistry{mux: mux, mounted: mounted, state: &routeRegistryState{byPattern: make(map[string]Route)}, mounts: make(map[string]struct{})}
}

// NewTypedRouteRegistry creates a registry that assigns kind to routes added
// through Handle and HandleFunc.
func NewTypedRouteRegistry(mux *http.ServeMux, mounted func(string) bool, kind string) *RouteRegistry {
	registry := NewRouteRegistry(mux, mounted)
	registry.defaultKind = kind
	return registry
}

// Fork creates a mux-specific view that writes into the same route inventory.
func (r *RouteRegistry) Fork(mux *http.ServeMux, mounted func(string) bool, kind string) *RouteRegistry {
	if mux == nil {
		mux = http.NewServeMux()
	}
	if r == nil {
		return NewTypedRouteRegistry(mux, mounted, kind)
	}
	if mounted == nil {
		mounted = r.mounted
	}
	return &RouteRegistry{mux: mux, mounted: mounted, state: r.state, defaultKind: kind, mounts: make(map[string]struct{})}
}

// SetOperationLookup associates existing API operation declarations with
// route mounts by their path pattern.
func (r *RouteRegistry) SetOperationLookup(lookup func(string) []swagger.Operation) {
	r.lookupOperations = lookup
}

// DeclareOperation adds an API operation to the global inventory before its
// mux is built. The later handler mount completes this same declaration.
func (r *RouteRegistry) DeclareOperation(operation swagger.Operation, apiBase, adminPath string) error {
	if r == nil {
		return fmt.Errorf("server: route registry is required")
	}
	path := strings.ReplaceAll(operation.FullPath(apiBase), "{admin_path}", adminPath)
	kind := "api"
	if operation.Internal {
		kind = "internal"
	}
	declared := operation
	return r.declare(Route{
		Method: operation.Method, Kind: kind, Internal: operation.Internal, Path: path,
		OperationID: operation.ID, Summary: operation.Summary,
		Listed:      !operation.Internal && operation.Tag != "admin" && operation.Tag != "administration",
		MountedWhen: operation.MountedWhen, Class: operation.Class, Operation: &declared,
	})
}

func (r *RouteRegistry) declare(route Route) error {
	if route.Kind != "api" && route.Kind != "internal" {
		return fmt.Errorf("server: API route %q has invalid kind %q", route.Path, route.Kind)
	}
	if route.Method == "" || route.Operation == nil {
		return fmt.Errorf("server: API declaration requires a method and operation")
	}
	if route.Path == "" || !strings.HasPrefix(route.Path, "/") {
		return fmt.Errorf("server: API route declaration requires an absolute path")
	}
	pattern := route.Method + " " + route.Path
	r.state.mu.Lock()
	defer r.state.mu.Unlock()
	if current, exists := r.state.byPattern[pattern]; exists {
		if current.Operation != nil && current.Operation.ID == route.Operation.ID {
			return nil
		}
		return fmt.Errorf("server: route %q already registered", pattern)
	}
	r.state.byPattern[pattern] = route
	return nil
}

// Handle registers one route pattern and mounts it through Add.
func (r *RouteRegistry) Handle(pattern string, handler http.Handler) {
	method, path := "", pattern
	if parsedMethod, parsedPath, found := strings.Cut(pattern, " "); found {
		method, path = parsedMethod, parsedPath
	}
	class := ""
	if declared, ok := handler.(interface{ RouteClass() string }); ok {
		class = declared.RouteClass()
	}
	var page *PageMetadata
	if declared, ok := handler.(interface{ PageMetadata() PageMetadata }); ok {
		metadata := declared.PageMetadata()
		page = &metadata
	}
	if r.lookupOperations != nil {
		operations := r.lookupOperations(path)
		registeredCount := 0
		for _, operation := range operations {
			if method != "" && operation.Method != method {
				continue
			}
			registered := operation
			kind := r.defaultKind
			if operation.Internal {
				kind = "internal"
			}
			if err := r.Add(Route{
				Method: operation.Method, Kind: kind, Internal: operation.Internal, Path: operationPath(operation),
				OperationID: operation.ID, Summary: operation.Summary,
				Listed:      !operation.Internal && operation.Tag != "admin" && operation.Tag != "administration",
				MountedWhen: operation.MountedWhen, Class: operation.Class, Operation: &registered, Handler: handler,
			}); err != nil {
				panic(err)
			}
			registeredCount++
		}
		if registeredCount > 0 {
			return
		}
	}
	if err := r.Add(Route{Method: method, Kind: r.defaultKind, Internal: r.defaultKind == "internal", Path: path, Class: class, Page: page, Handler: handler}); err != nil {
		panic(err)
	}
}

func operationPath(operation swagger.Operation) string {
	if operation.Scope == swagger.ScopeRoot {
		return operation.Path
	}
	return operation.Path
}

// HandleFunc registers one route pattern and mounts it through Add.
func (r *RouteRegistry) HandleFunc(pattern string, handler http.HandlerFunc) {
	r.Handle(pattern, handler)
}

// ServeHTTP dispatches through the mux owned by the registry.
func (r *RouteRegistry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mux.ServeHTTP(w, req)
}

// Handler reports the mux handler and matched pattern for req.
func (r *RouteRegistry) Handler(req *http.Request) (http.Handler, string) {
	return r.mux.Handler(req)
}

// Add validates and mounts one route declaration.
func (r *RouteRegistry) Add(route Route) error {
	if r == nil || r.mux == nil {
		return fmt.Errorf("server: route registry has no mux")
	}
	if route.Kind != "api" && route.Kind != "page" && route.Kind != "internal" {
		return fmt.Errorf("server: route %q has invalid kind %q", route.Path, route.Kind)
	}
	expectedKind := routeKindForPath(route.Path)
	if expectedKind != "" && expectedKind != route.Kind {
		return fmt.Errorf("server: route %q has kind %q, want %q", route.Path, route.Kind, expectedKind)
	}
	if route.Path == "" || !strings.HasPrefix(route.Path, "/") || route.Handler == nil {
		return fmt.Errorf("server: route declaration requires an absolute path and handler")
	}
	if route.Method != "" {
		switch route.Method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			return fmt.Errorf("server: route %q has unsupported method %q", route.Path, route.Method)
		}
	}
	if route.Class != "" && route.Class != "standard" && route.Class != "upload" && route.Class != "download" && route.Class != "stream" && route.Class != "job" {
		return fmt.Errorf("server: route %q has unsupported request class %q", route.Path, route.Class)
	}
	if route.Page == nil && isRenderedPage(route) {
		route.Page = &PageMetadata{Path: route.Path, Sitemap: isPublicSitemapPage(route.Path)}
	}
	if route.Page != nil {
		if route.Kind != "page" || route.Method != http.MethodGet {
			return fmt.Errorf("server: rendered-page metadata requires a GET PAGE route")
		}
		if route.Page.Path == "" {
			route.Page.Path = route.Path
		}
		if route.Page.Path != route.Path {
			return fmt.Errorf("server: rendered-page metadata path %q does not match route %q", route.Page.Path, route.Path)
		}
	}
	if route.Operation == nil && route.Method != "" && r.lookupOperations != nil {
		for _, operation := range r.lookupOperations(route.Path) {
			if operation.Method != route.Method {
				continue
			}
			registered := operation
			route.Operation = &registered
			route.OperationID = operation.ID
			route.Summary = operation.Summary
			route.Listed = !operation.Internal && operation.Tag != "admin" && operation.Tag != "administration"
			route.MountedWhen = operation.MountedWhen
			if route.Class == "" {
				route.Class = operation.Class
			}
			break
		}
	}
	if (route.Kind == "internal") != route.Internal {
		return fmt.Errorf("server: route %q internal marker contradicts kind %q", route.Path, route.Kind)
	}
	pattern := route.Path
	if route.Method != "" {
		pattern = route.Method + " " + route.Path
	}
	r.mountMu.Lock()
	if _, exists := r.mounts[pattern]; exists {
		r.mountMu.Unlock()
		return fmt.Errorf("server: route %q already registered on this mux", pattern)
	}
	defer r.mountMu.Unlock()
	r.state.mu.Lock()
	if current, exists := r.state.byPattern[pattern]; exists {
		if current.Handler != nil {
			compatibleOperation := current.Operation == nil && route.Operation == nil || current.Operation != nil && route.Operation != nil && current.Operation.ID == route.Operation.ID
			if route.Path != "/" && (!compatibleOperation || current.Kind != route.Kind || current.Class != route.Class) {
				r.state.mu.Unlock()
				return fmt.Errorf("server: route %q already registered", pattern)
			}
			// A fork mounts the shared declaration on its own mux while the
			// inventory keeps one representative handler.
		} else {
			if current.Operation != nil {
				if route.Operation != nil && current.Operation.ID != route.Operation.ID {
					r.state.mu.Unlock()
					return fmt.Errorf("server: route %q operation changed from %q to %q", pattern, current.Operation.ID, route.Operation.ID)
				}
				route.Operation = current.Operation
				route.OperationID = current.OperationID
				route.Summary = current.Summary
				route.Listed = current.Listed
				route.MountedWhen = current.MountedWhen
				route.Class = current.Class
				route.Kind = current.Kind
				route.Internal = current.Internal
			}
			r.state.byPattern[pattern] = route
		}
	} else {
		r.state.byPattern[pattern] = route
	}
	r.state.mu.Unlock()
	handler := route.Handler
	if route.MountedWhen != "" {
		condition := route.MountedWhen
		handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if r.mounted == nil || !r.mounted(condition) {
				http.NotFound(w, req)
				return
			}
			route.Handler.ServeHTTP(w, req)
		})
	}
	r.mux.Handle(pattern, handler)
	r.mounts[pattern] = struct{}{}
	return nil
}

// Mount reuses an existing route declaration on a host-scoped mux without
// creating a second inventory entry.
func (r *RouteRegistry) Mount(pattern string, handler http.Handler) error {
	if r == nil || r.mux == nil || handler == nil {
		return fmt.Errorf("server: route mount requires a registry, mux, and handler")
	}
	method, path := "", pattern
	if parsedMethod, parsedPath, found := strings.Cut(pattern, " "); found {
		method, path = parsedMethod, parsedPath
	}
	key := path
	if method != "" {
		key = method + " " + path
	}
	r.state.mu.RLock()
	route, ok := r.state.byPattern[key]
	r.state.mu.RUnlock()
	if !ok {
		return fmt.Errorf("server: cannot mount undeclared route %q", key)
	}
	if route.MountedWhen != "" {
		condition := route.MountedWhen
		original := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if r.mounted == nil || !r.mounted(condition) {
				http.NotFound(w, req)
				return
			}
			original.ServeHTTP(w, req)
		})
	}
	r.mux.Handle(pattern, handler)
	return nil
}

// PageRegistry returns the global rendered-page registry.
func (r *RouteRegistry) PageRegistry() PageRegistry {
	return PageRegistry{routeRegistry: r}
}

func isRenderedPage(route Route) bool {
	if route.Kind != "page" || route.Method != http.MethodGet || route.Class == "download" || route.Class == "stream" {
		return false
	}
	path := route.Path
	for _, suffix := range []string{".css", ".js", ".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".xml", ".txt", ".json", ".asc"} {
		if strings.HasSuffix(path, suffix) {
			return false
		}
	}
	for _, exact := range []string{"/server", "/update", "/nic/update", "/update.php", "/server/preferences/sync/import"} {
		if path == exact {
			return false
		}
	}
	for _, prefix := range []string{"/static/", "/branding-assets/", "/branding-cache/", "/.well-known/acme-challenge/"} {
		if strings.HasPrefix(path, prefix) {
			return false
		}
	}
	for _, fragment := range []string{"/uploads/", "/server/auth/oidc/", "/server/auth/activate/", "/server/auth/saml/{provider}", "/server/auth/saml/{provider}/metadata", "/server/auth/saml/{provider}/slo"} {
		if strings.Contains(path, fragment) {
			return false
		}
	}
	return path != "/server/auth/verify/{code}"
}

func isPublicSitemapPage(path string) bool {
	switch path {
	case "/{$}", "/server/about", "/server/terms", "/server/help", "/server/help/mcp", "/server/privacy", "/server/dpo", "/server/preferences", "/server/preferences/sync", "/server/docs/swagger", "/server/docs/graphql":
		return true
	default:
		return false
	}
}

func routeKindForPath(path string) string {
	if strings.HasSuffix(path, "/users/notifications/ws") {
		return "internal"
	}
	if strings.HasPrefix(path, "/debug/") || strings.HasPrefix(path, "/server/metrics") || strings.HasPrefix(path, "/metrics") || strings.HasPrefix(path, "/api/metrics") || strings.Contains(path, "/server/metrics") {
		return "internal"
	}
	if path == "/mcp" || strings.HasPrefix(path, "/api/") || strings.Contains(path, "/server/auth/oidc/") && strings.HasSuffix(path, "/backchannel-logout") {
		return "api"
	}
	return ""
}

// Routes returns a snapshot of the registered route declarations.
func (r *RouteRegistry) Routes() []Route {
	if r == nil {
		return nil
	}
	r.state.mu.RLock()
	defer r.state.mu.RUnlock()
	routes := make([]Route, 0, len(r.state.byPattern))
	for _, route := range r.state.byPattern {
		routes = append(routes, route)
	}
	return routes
}

// Operations returns the API operations declared by this route inventory.
func (r *RouteRegistry) Operations() []swagger.Operation {
	routes := r.Routes()
	byID := make(map[string]swagger.Operation, len(routes))
	for _, route := range routes {
		if route.Operation != nil {
			operation := *route.Operation
			current, exists := byID[operation.ID]
			if !exists || current.Scope == swagger.ScopeRoot && operation.Scope == swagger.ScopeAPI {
				byID[operation.ID] = operation
			}
		}
	}
	operations := make([]swagger.Operation, 0, len(byID))
	for _, operation := range byID {
		operations = append(operations, operation)
	}
	sort.Slice(operations, func(i, j int) bool { return operations[i].ID < operations[j].ID })
	return operations
}

// ListedOperations returns mounted, public API operations from the shared
// route declarations for machine-readable discovery documents.
func (r *RouteRegistry) ListedOperations() []swagger.Operation {
	operations := make([]swagger.Operation, 0)
	for _, route := range r.Routes() {
		if route.Operation == nil || !route.Listed || route.Internal || !r.IsMounted(route.MountedWhen) {
			continue
		}
		operation := *route.Operation
		operations = append(operations, operation)
	}
	return deduplicateOperations(operations)
}

// IsMounted evaluates a declared route condition with the same live
// predicate used by this registry's mounted handlers.
func (r *RouteRegistry) IsMounted(condition string) bool {
	if condition == "" {
		return true
	}
	return r != nil && r.mounted != nil && r.mounted(condition)
}

// IsListed reports whether the declaration for operationID is public.
func (r *RouteRegistry) IsListed(operationID string) bool {
	if r == nil || operationID == "" {
		return false
	}
	for _, route := range r.Routes() {
		if route.OperationID == operationID || route.Operation != nil && route.Operation.ID == operationID {
			return route.Listed && !route.Internal
		}
	}
	return false
}

func deduplicateOperations(operations []swagger.Operation) []swagger.Operation {
	byID := make(map[string]swagger.Operation, len(operations))
	for _, operation := range operations {
		current, exists := byID[operation.ID]
		if !exists || current.Scope == swagger.ScopeRoot && operation.Scope == swagger.ScopeAPI {
			byID[operation.ID] = operation
		}
	}
	out := make([]swagger.Operation, 0, len(byID))
	for _, operation := range byID {
		out = append(out, operation)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RemovePrefix drops inventory entries under a retired dynamic mount path.
// The mux that owned those mounts is discarded by its caller.
func (r *RouteRegistry) RemovePrefix(prefix string) {
	if r == nil || r.state == nil {
		return
	}
	prefix = strings.TrimSuffix(prefix, "/")
	r.state.mu.Lock()
	defer r.state.mu.Unlock()
	for pattern, route := range r.state.byPattern {
		if route.Path == prefix || strings.HasPrefix(route.Path, prefix+"/") {
			delete(r.state.byPattern, pattern)
		}
	}
}
