// Package swagger implements the OpenAPI/Swagger surface required by
// AI.md PART 14 (API TYPES — REST, Swagger, GraphQL).
//
// This file holds the annotation layer: the in-code registry that every
// route declares itself into. PART 14 forbids hand-written OpenAPI JSON
// and hand-written GraphQL schemas, and requires that REST, Swagger and
// GraphQL never drift apart. The registry in this file is the single
// source both generators read: src/swagger builds the OpenAPI document
// from it and src/graphql builds the GraphQL schema from the very same
// operations, so a route that exists in one necessarily exists in all
// three.
//
// Nothing here performs I/O and nothing here imports the router, the
// config, or the startup package. The router calls Register for each of
// its routes and hands the registry to the handler constructors.
package swagger

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// Kind is the transport-neutral type of a value. Each Kind knows how to
// render itself as an OpenAPI type and as a GraphQL type, which is what
// keeps the two documents describing the same thing.
type Kind string

// GraphQLMapShape describes a GraphQL list projection for an object field.
// OpenAPI keeps the field's declared object schema; GraphQL uses entry
// objects because dynamic keys cannot be represented as schema fields.
type GraphQLMapShape string

const (
	GraphQLMapKeyValue    GraphQLMapShape = "key_value"
	GraphQLMapHealthCheck GraphQLMapShape = "health_check"
	GraphQLMapHealthStat  GraphQLMapShape = "health_stat"
)

const (
	// KindString is a UTF-8 text value.
	KindString Kind = "string"
	// KindBinary is one binary file part in a multipart request.
	KindBinary Kind = "binary"
	// KindInt is a 64-bit signed integer value.
	KindInt Kind = "int"
	// KindFloat is a double precision floating point value.
	KindFloat Kind = "float"
	// KindBool is a boolean value.
	KindBool Kind = "bool"
	// KindTime is an RFC 3339 timestamp carried as a string.
	KindTime Kind = "time"
	// KindJSON is a free-form JSON document with no fixed shape.
	KindJSON Kind = "json"
	// KindObject is a reference to a named object type in the registry.
	KindObject Kind = "object"
)

// Valid reports whether k is one of the defined kinds.
func (k Kind) Valid() bool {
	switch k {
	case KindString, KindBinary, KindInt, KindFloat, KindBool, KindTime, KindJSON, KindObject:
		return true
	default:
		return false
	}
}

// OpenAPIType returns the JSON Schema type and format for a kind.
// KindObject has no intrinsic type because it always renders as a $ref.
func (k Kind) OpenAPIType() (string, string) {
	switch k {
	case KindInt:
		return "integer", "int64"
	case KindFloat:
		return "number", "double"
	case KindBool:
		return "boolean", ""
	case KindTime:
		return "string", "date-time"
	case KindBinary:
		return "string", "binary"
	case KindJSON:
		return "object", ""
	case KindObject:
		return "", ""
	default:
		return "string", ""
	}
}

// GraphQLType returns the GraphQL named type for a kind. KindObject
// returns an empty string because the caller substitutes the referenced
// object type name.
func (k Kind) GraphQLType() string {
	switch k {
	case KindInt:
		return "Int"
	case KindFloat:
		return "Float"
	case KindBool:
		return "Boolean"
	case KindJSON:
		return ScalarJSON
	case KindObject:
		return ""
	default:
		return "String"
	}
}

// ScalarJSON is the name of the custom GraphQL scalar used for
// free-form JSON payloads that have no fixed object shape.
const ScalarJSON = "JSON"

// Scope says how an operation's Path is turned into a URL.
type Scope string

const (
	// ScopeAPI prefixes Path with the caller-supplied API base path, so
	// that the API version segment is never hardcoded in this package.
	ScopeAPI Scope = "api"
	// ScopeRoot uses Path verbatim, for the unversioned root endpoints
	// listed in the PART 14 root-level endpoint table.
	ScopeRoot Scope = "root"
)

// Valid reports whether s is one of the defined scopes.
func (s Scope) Valid() bool {
	return s == ScopeAPI || s == ScopeRoot
}

// Auth names the credential an operation requires.
type Auth string

const (
	// AuthNone marks a public endpoint.
	AuthNone Auth = "none"
	// AuthBearer marks an endpoint requiring an API bearer token.
	AuthBearer Auth = "bearer"
	// AuthSession marks an endpoint requiring a browser session cookie.
	AuthSession Auth = "session"
)

// Valid reports whether a is one of the defined auth modes.
func (a Auth) Valid() bool {
	return a == AuthNone || a == AuthBearer || a == AuthSession
}

// SecuritySchemeName returns the components.securitySchemes key for an
// auth mode, or an empty string for a public endpoint.
func (a Auth) SecuritySchemeName() string {
	switch a {
	case AuthBearer:
		return "bearerAuth"
	case AuthSession:
		return "sessionAuth"
	default:
		return ""
	}
}

// Field describes one property of an object type, one member of a
// request body, or one element of a response payload.
type Field struct {
	// Name is the wire name, used verbatim as the JSON property name
	// and as the GraphQL field name.
	Name string
	// Kind is the field's transport-neutral type.
	Kind Kind
	// Ref names the object type when Kind is KindObject.
	Ref string
	// AdditionalProperties marks this object field as a string-keyed map.
	AdditionalProperties bool
	// ValueKind is the value schema kind when AdditionalProperties is true.
	ValueKind Kind
	// ValueRef names the object type when ValueKind is KindObject.
	ValueRef string
	// ValueList marks each map value as an array.
	ValueList bool
	// GraphQLMapShape selects a typed list-entry projection for GraphQL.
	GraphQLMapShape GraphQLMapShape
	// List marks the field as a list of Kind rather than a single value.
	List bool
	// Required marks the field as always present (responses) or
	// mandatory (requests).
	Required bool
	// Nullable marks a present field whose JSON value may be null.
	Nullable bool
	// Description is the human-readable documentation for the field.
	Description string
}

// ObjectType is a named structure shared by the OpenAPI components
// section and the GraphQL type system.
type ObjectType struct {
	// Name is the type name, used as the OpenAPI schema key and as the
	// GraphQL type name, so it must be a valid identifier.
	Name string
	// Description documents the type in both outputs.
	Description string
	// Input marks a type that only ever appears in request bodies, so
	// that GraphQL renders it as an input type.
	Input bool
	// Fields are the type's properties.
	Fields []Field
	// AdditionalProperties declares a typed string-keyed property map.
	AdditionalProperties Kind
}

// Param describes a path, query, or header parameter.
type Param struct {
	// Name is the parameter name.
	Name string
	// In is ParamPath, ParamQuery, or ParamHeader.
	In string
	// Kind is the parameter's scalar type; KindObject is not allowed.
	Kind Kind
	// Required marks a mandatory parameter. Path parameters are always
	// treated as required regardless of this field.
	Required bool
	// Description documents the parameter.
	Description string
}

// Parameter locations.
const (
	// ParamPath is a parameter interpolated into the URL path.
	ParamPath = "path"
	// ParamQuery is a URL query string parameter.
	ParamQuery = "query"
	// ParamHeader is an HTTP request header.
	ParamHeader = "header"
)

// Operation is one REST endpoint and one OpenAPI operation. Public reads
// may also derive a GraphQL field from this declaration.
type Operation struct {
	// ID is the stable operation identifier, for example
	// "server.healthz". It becomes the OpenAPI operationId and derives
	// the GraphQL field name for public reads.
	ID string
	// Method is the uppercase HTTP method.
	Method string
	// Scope decides whether Path is prefixed with the API base path.
	Scope Scope
	// Path is the route path, with {name} placeholders for path
	// parameters. For ScopeAPI it is relative to the API base path.
	Path string
	// Summary is the one-line description shown in listings.
	Summary string
	// Description is the long-form documentation.
	Description string
	// Tag groups related operations in the UI. Defaults to "default".
	Tag string
	// Auth is the credential the endpoint requires.
	Auth Auth
	// RequiredTokenScope is an additional token scope required by the handler.
	RequiredTokenScope string
	// Internal excludes service and diagnostic operations from GraphQL and MCP.
	Internal bool
	// MountedWhen names the runtime condition under which the route is exposed.
	MountedWhen string
	// Class selects the request timeout and transfer policy; empty means standard.
	Class string
	// GraphQLExcluded omits a public operation with a response shape that cannot
	// be described by the registered GraphQL object types. MCP remains available.
	GraphQLExcluded bool
	// Params are the path, query, and header parameters.
	Params []Param
	// RequestType names the object type carried in the request body.
	// An empty value means the operation takes no body.
	RequestType string
	// RequestContentType overrides the request media type. Empty means application/json.
	RequestContentType string
	// ResponseKind is the kind of the success payload. KindObject uses
	// ResponseType; KindJSON is a free-form document.
	ResponseKind Kind
	// ResponseType names the object type of the success payload when
	// ResponseKind is KindObject.
	ResponseType string
	// ResponseList marks a success payload that is a list.
	ResponseList bool
	// Paginated marks a list response with the PART 14 pagination object.
	Paginated bool
	// SuccessStatus overrides the default 200 success status. A 101 WebSocket
	// upgrade and responses marked ResponseBodyless have no content schema.
	SuccessStatus int
	// ResponseBodyless declares a successful response with no body, including
	// statuses such as 202 Accepted that may still carry an error envelope.
	ResponseBodyless bool
	// ErrorStatuses lists additional status codes that return the standard
	// error envelope beyond the common API error responses.
	ErrorStatuses []int
	// ResponseContentType overrides the success media type. Empty means
	// application/json.
	ResponseContentType string
	// Primary names the response data field returned by itself for text clients.
	Primary string
	// Message overrides the default plain-text success message.
	Message string
	// Binary marks successful responses that must retain their bytes and media type.
	Binary string
	// CookieWrite marks a GET that changes the caller's preference cookies.
	// GraphQL queries must never expose these state-changing operations.
	CookieWrite bool
	// Personalized marks a read whose result depends on the visitor's cookies.
	Personalized bool
	// Redirect marks a read whose only documented result is an HTTP redirect.
	Redirect bool
}

// DefaultTag is the tag applied to operations that declare none.
const DefaultTag = "default"

// TagOrDefault returns the operation's tag, falling back to DefaultTag.
func (o Operation) TagOrDefault() string {
	if o.Tag == "" {
		return DefaultTag
	}
	return o.Tag
}

// ContentTypeOrDefault returns the success media type for an operation.
func (o Operation) ContentTypeOrDefault() string {
	if o.ResponseContentType == "" {
		return "application/json"
	}
	return o.ResponseContentType
}

// IsMutation reports whether the operation changes state.
func (o Operation) IsMutation() bool {
	return o.Method != "GET" && o.Method != "HEAD"
}

// IsGraphQLRead reports whether an operation is a public read that GraphQL
// may expose.
func (o Operation) IsGraphQLRead() bool {
	return !o.Internal && !o.GraphQLExcluded && !o.CookieWrite && !o.Personalized && !o.Redirect && o.Auth == AuthNone && o.Method == "GET" && o.Binary == ""
}

// GraphQLName returns the preferred GraphQL field name derived from the
// operation ID. Registry.GraphQLName applies the collision rule.
func (o Operation) GraphQLName() string {
	if o.Method == "GET" && isHealthPath(o.Path) {
		return "health"
	}
	return preferredGraphQLName(o.ID)
}

func isHealthPath(path string) bool {
	switch path {
	case "/server/healthz", "/healthz", "/api/healthz":
		return true
	default:
		return false
	}
}

// GraphQLFieldName converts a JSON property or query parameter name to
// lowerCamelCase without removing an operation verb.
func GraphQLFieldName(name string) string {
	return graphQLName(name)
}

// FullPath returns the operation's URL. apiBase is the versioned API
// prefix supplied by the caller, for example the value of the config
// package's APIBasePath. The version segment is never assumed here.
func (o Operation) FullPath(apiBase string) string {
	if o.Scope == ScopeRoot {
		return o.Path
	}
	return strings.TrimSuffix(apiBase, "/") + o.Path
}

// httpMethods is the set of methods an operation may declare. OpenAPI
// path items have no field for any other method.
var httpMethods = map[string]bool{
	"GET":     true,
	"POST":    true,
	"PUT":     true,
	"PATCH":   true,
	"DELETE":  true,
	"HEAD":    true,
	"OPTIONS": true,
}

// Registry holds every declared operation and object type. It is safe
// for concurrent use so that route packages can register during their
// own initialisation while a handler reads.
type Registry struct {
	mu              sync.RWMutex
	ops             map[string]Operation
	types           map[string]ObjectType
	operationSource func() []Operation
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{
		ops:   make(map[string]Operation),
		types: make(map[string]ObjectType),
	}
}

// defaultRegistry is the process-wide registry used when a caller does
// not want to thread its own instance through the router.
var defaultRegistry = NewRegistry()

// Default returns the process-wide registry.
func Default() *Registry {
	return defaultRegistry
}

// Register adds an operation. It fails on a malformed operation, on a
// duplicate ID, and on a duplicate method plus path pair.
func (r *Registry) Register(op Operation) error {
	if err := validateOperation(op); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.ops[op.ID]; ok {
		return fmt.Errorf("swagger: operation %q already registered", op.ID)
	}
	for _, existing := range r.ops {
		if existing.Method == op.Method && existing.Scope == op.Scope && existing.Path == op.Path {
			return fmt.Errorf("swagger: %s %s already registered as %q", op.Method, op.Path, existing.ID)
		}
	}
	ops := make([]Operation, 0, len(r.ops)+1)
	for _, existing := range r.ops {
		ops = append(ops, existing)
	}
	ops = append(ops, op)
	if _, err := resolveGraphQLNames(ops); err != nil {
		return err
	}
	r.ops[op.ID] = op
	return nil
}

// SetOperationSource makes the HTTP route inventory authoritative for the
// operations returned by this registry while retaining its schema types.
func (r *Registry) SetOperationSource(source func() []Operation) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.operationSource = source
	r.mu.Unlock()
}

// GraphQLName returns the effective field name for an operation in this
// registry. A colliding shortened name retains its leading verb.
func (r *Registry) GraphQLName(id string) string {
	names, err := resolveGraphQLNames(r.Operations())
	if err != nil {
		return ""
	}
	return names[id]
}

// GraphQLNames returns the effective public-read field names by operation ID.
func (r *Registry) GraphQLNames() map[string]string {
	names, err := resolveGraphQLNames(r.Operations())
	if err != nil {
		return map[string]string{}
	}
	return names
}

// MustRegister adds an operation and panics if it is invalid. A bad
// registration is a programming error in a route declaration, caught on
// the first run rather than served as a broken document.
func (r *Registry) MustRegister(op Operation) {
	if err := r.Register(op); err != nil {
		panic(err)
	}
}

// RegisterType adds an object type. It fails on a malformed type and on
// a duplicate name.
func (r *Registry) RegisterType(t ObjectType) error {
	if err := validateType(t); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.types[t.Name]; ok {
		return fmt.Errorf("swagger: type %q already registered", t.Name)
	}
	r.types[t.Name] = t
	return nil
}

// MustRegisterType adds an object type and panics if it is invalid.
func (r *Registry) MustRegisterType(t ObjectType) {
	if err := r.RegisterType(t); err != nil {
		panic(err)
	}
}

// Operations returns every operation sorted by ID. Sorting matters: Go
// map iteration order is random, and both generated documents must be
// byte-for-byte reproducible across runs.
func (r *Registry) Operations() []Operation {
	r.mu.RLock()
	source := r.operationSource
	if source != nil {
		r.mu.RUnlock()
		out := source()
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return out
	}
	out := make([]Operation, 0, len(r.ops))
	for _, op := range r.ops {
		out = append(out, op)
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Operation returns one operation by ID.
func (r *Registry) Operation(id string) (Operation, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	op, ok := r.ops[id]
	return op, ok
}

// Types returns every object type sorted by name.
func (r *Registry) Types() []ObjectType {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ObjectType, 0, len(r.types))
	for _, t := range r.types {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Type returns one object type by name.
func (r *Registry) Type(name string) (ObjectType, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.types[name]
	return t, ok
}

// Len returns the number of registered operations.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.ops)
}

// Validate checks that every type reference resolves and that every
// path parameter in a route has a matching declared parameter. Both
// generators call it before emitting a document, so an incomplete
// registration can never reach a client.
func (r *Registry) Validate() error {
	r.mu.RLock()
	defer r.mu.RUnlock()

	names := make([]string, 0, len(r.types))
	for name := range r.types {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t := r.types[name]
		for _, f := range t.Fields {
			if f.AdditionalProperties {
				if !f.ValueKind.Valid() || f.ValueKind == KindJSON {
					return fmt.Errorf("swagger: type %q field %q has invalid additionalProperties kind %q", t.Name, f.Name, f.ValueKind)
				}
				if f.ValueKind == KindObject {
					if _, ok := r.types[f.ValueRef]; !ok {
						return fmt.Errorf("swagger: type %q field %q references unknown additionalProperties type %q", t.Name, f.Name, f.ValueRef)
					}
				} else if f.ValueRef != "" {
					return fmt.Errorf("swagger: type %q field %q sets an additionalProperties ref for scalar kind %q", t.Name, f.Name, f.ValueKind)
				}
				continue
			}
			if f.Kind != KindObject {
				continue
			}
			if _, ok := r.types[f.Ref]; !ok {
				return fmt.Errorf("swagger: type %q field %q references unknown type %q", t.Name, f.Name, f.Ref)
			}
		}
	}

	ids := make([]string, 0, len(r.ops))
	for id := range r.ops {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		op := r.ops[id]
		if op.RequestType != "" {
			if _, ok := r.types[op.RequestType]; !ok {
				return fmt.Errorf("swagger: operation %q references unknown request type %q", op.ID, op.RequestType)
			}
		}
		if op.ResponseKind == KindObject {
			if _, ok := r.types[op.ResponseType]; !ok {
				return fmt.Errorf("swagger: operation %q references unknown response type %q", op.ID, op.ResponseType)
			}
		}
		declared := make(map[string]bool, len(op.Params))
		for _, p := range op.Params {
			if p.In == ParamPath {
				declared[p.Name] = true
			}
		}
		for _, want := range pathPlaceholders(op.Path) {
			if !declared[want] {
				return fmt.Errorf("swagger: operation %q path parameter %q is not declared", op.ID, want)
			}
		}
	}
	return nil
}

// validateOperation checks a single operation in isolation.
func validateOperation(op Operation) error {
	if !identifier(op.ID) {
		return fmt.Errorf("swagger: operation ID %q must be a non-empty [A-Za-z0-9._-] string", op.ID)
	}
	if !httpMethods[op.Method] {
		return fmt.Errorf("swagger: operation %q has unsupported method %q", op.ID, op.Method)
	}
	if !op.Scope.Valid() {
		return fmt.Errorf("swagger: operation %q has invalid scope %q", op.ID, op.Scope)
	}
	if !strings.HasPrefix(op.Path, "/") {
		return fmt.Errorf("swagger: operation %q path %q must start with a slash", op.ID, op.Path)
	}
	if !op.Auth.Valid() {
		return fmt.Errorf("swagger: operation %q has invalid auth %q", op.ID, op.Auth)
	}
	if op.Class != "" && op.Class != "standard" && op.Class != "upload" && op.Class != "download" && op.Class != "stream" && op.Class != "job" {
		return fmt.Errorf("swagger: operation %q has invalid request class %q", op.ID, op.Class)
	}
	if op.Summary == "" {
		return fmt.Errorf("swagger: operation %q needs a summary", op.ID)
	}
	if !op.ResponseKind.Valid() {
		return fmt.Errorf("swagger: operation %q has invalid response kind %q", op.ID, op.ResponseKind)
	}
	if op.SuccessStatus != 0 && op.SuccessStatus != http.StatusSwitchingProtocols && (op.SuccessStatus < 200 || op.SuccessStatus >= 300) {
		return fmt.Errorf("swagger: operation %q has invalid success status %d", op.ID, op.SuccessStatus)
	}
	if op.ResponseBodyless && (op.ResponseList || op.ResponseType != "") {
		return fmt.Errorf("swagger: operation %q gives a bodyless response a content schema", op.ID)
	}
	if op.Paginated {
		if op.Method != http.MethodGet || !op.ResponseList {
			return fmt.Errorf("swagger: operation %q marks a non-list GET as paginated", op.ID)
		}
		queryParams := make(map[string]bool)
		for _, param := range op.Params {
			if param.In == ParamQuery {
				queryParams[param.Name] = true
			}
		}
		if !queryParams["page"] || !queryParams["limit"] {
			return fmt.Errorf("swagger: paginated operation %q must declare page and limit query parameters", op.ID)
		}
	}
	if (op.SuccessStatus == http.StatusNoContent || op.SuccessStatus == http.StatusSwitchingProtocols) && (op.ResponseList || op.ResponseType != "") {
		return fmt.Errorf("swagger: operation %q gives a bodyless response a content schema", op.ID)
	}
	if op.ResponseKind == KindObject && op.ResponseType == "" {
		return fmt.Errorf("swagger: operation %q has an object response with no response type", op.ID)
	}
	if op.ResponseKind != KindObject && op.ResponseType != "" {
		return fmt.Errorf("swagger: operation %q sets a response type but its kind is %q", op.ID, op.ResponseKind)
	}
	for _, status := range op.ErrorStatuses {
		if status < 400 || status >= 600 || status == op.SuccessStatus {
			return fmt.Errorf("swagger: operation %q has invalid additional error status %d", op.ID, status)
		}
	}
	if op.GraphQLName() == "" {
		return fmt.Errorf("swagger: operation %q produces an empty GraphQL field name", op.ID)
	}
	seen := make(map[string]bool, len(op.Params))
	for _, p := range op.Params {
		if !identifier(p.Name) {
			return fmt.Errorf("swagger: operation %q has an invalid parameter name %q", op.ID, p.Name)
		}
		if seen[p.Name] {
			return fmt.Errorf("swagger: operation %q declares parameter %q twice", op.ID, p.Name)
		}
		seen[p.Name] = true
		if p.In != ParamPath && p.In != ParamQuery && p.In != ParamHeader {
			return fmt.Errorf("swagger: operation %q parameter %q has invalid location %q", op.ID, p.Name, p.In)
		}
		if !p.Kind.Valid() || p.Kind == KindObject || p.Kind == KindJSON {
			return fmt.Errorf("swagger: operation %q parameter %q must be a scalar kind, got %q", op.ID, p.Name, p.Kind)
		}
	}
	return nil
}

// validateType checks a single object type in isolation.
func validateType(t ObjectType) error {
	if !typeName(t.Name) {
		return fmt.Errorf("swagger: type name %q must start with a letter and contain only letters and digits", t.Name)
	}
	if len(t.Fields) == 0 {
		return fmt.Errorf("swagger: type %q has no fields", t.Name)
	}
	if t.AdditionalProperties != "" && !t.AdditionalProperties.Valid() {
		return fmt.Errorf("swagger: type %q has invalid additional property kind %q", t.Name, t.AdditionalProperties)
	}
	seen := make(map[string]bool, len(t.Fields))
	for _, f := range t.Fields {
		if !identifier(f.Name) {
			return fmt.Errorf("swagger: type %q has an invalid field name %q", t.Name, f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("swagger: type %q declares field %q twice", t.Name, f.Name)
		}
		seen[f.Name] = true
		if !f.AdditionalProperties && !f.Kind.Valid() {
			return fmt.Errorf("swagger: type %q field %q has invalid kind %q", t.Name, f.Name, f.Kind)
		}
		if !f.AdditionalProperties && f.Kind == KindObject && f.Ref == "" {
			return fmt.Errorf("swagger: type %q field %q is an object with no referenced type", t.Name, f.Name)
		}
		if f.AdditionalProperties && (f.Kind != "" || f.Ref != "") {
			return fmt.Errorf("swagger: type %q field %q cannot combine additionalProperties with its field kind or ref", t.Name, f.Name)
		}
		if f.GraphQLMapShape != "" {
			if f.GraphQLMapShape != GraphQLMapHealthCheck && f.GraphQLMapShape != GraphQLMapHealthStat {
				return fmt.Errorf("swagger: type %q field %q has invalid GraphQL map shape %q", t.Name, f.Name, f.GraphQLMapShape)
			}
			if f.AdditionalProperties || f.Kind != KindObject || f.Ref == "" || f.List {
				return fmt.Errorf("swagger: type %q field %q has an invalid GraphQL map projection", t.Name, f.Name)
			}
		}
		if !f.AdditionalProperties && f.Kind != KindObject && f.Ref != "" {
			return fmt.Errorf("swagger: type %q field %q sets a ref but its kind is %q", t.Name, f.Name, f.Kind)
		}
	}
	return nil
}

// identifier reports whether s is a non-empty ASCII identifier made of
// letters, digits, dot, underscore, or hyphen.
func identifier(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

// typeName reports whether s is usable as both an OpenAPI schema key
// and a GraphQL type name.
func typeName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// graphQLName camel cases a dotted, dashed, or underscored operation ID
// into a GraphQL field name.
func graphQLName(id string) string {
	parts := strings.FieldsFunc(id, func(r rune) bool {
		return r == '.' || r == '_' || r == '-' || r == '/'
	})
	var b strings.Builder
	first := true
	for _, p := range parts {
		if p == "" {
			continue
		}
		if first {
			b.WriteString(lowerFirst(p))
			first = false
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]))
		b.WriteString(p[1:])
	}
	return b.String()
}

func preferredGraphQLName(id string) string {
	name := graphQLName(id)
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(name, prefix) && len(name) > len(prefix) && name[len(prefix)] >= 'A' && name[len(prefix)] <= 'Z' {
			return lowerFirst(name[len(prefix):])
		}
	}
	return name
}

func lowerFirst(value string) string {
	if value == "" {
		return value
	}
	return strings.ToLower(value[:1]) + value[1:]
}

func resolveGraphQLNames(ops []Operation) (map[string]string, error) {
	ops = append([]Operation(nil), ops...)
	sort.Slice(ops, func(i, j int) bool { return ops[i].ID < ops[j].ID })
	counts := make(map[string]int, len(ops))
	for _, op := range ops {
		if op.IsGraphQLRead() {
			counts[op.GraphQLName()]++
		}
	}
	names := make(map[string]string, len(counts))
	owners := make(map[string]string, len(counts))
	for _, op := range ops {
		if !op.IsGraphQLRead() {
			continue
		}
		name := op.GraphQLName()
		if counts[name] > 1 && (op.Method != "GET" || !isHealthPath(op.Path)) {
			name = graphQLName(op.ID)
		}
		if other, exists := owners[name]; exists {
			return nil, fmt.Errorf("swagger: operations %q and %q collide on GraphQL field %q", other, op.ID, name)
		}
		owners[name] = op.ID
		names[op.ID] = name
	}
	return names, nil
}

// pathPlaceholders returns the {name} placeholders found in a path.
func pathPlaceholders(path string) []string {
	var out []string
	rest := path
	for {
		open := strings.Index(rest, "{")
		if open < 0 {
			return out
		}
		rest = rest[open+1:]
		closed := strings.Index(rest, "}")
		if closed < 0 {
			return out
		}
		name := rest[:closed]
		if name != "" {
			out = append(out, name)
		}
		rest = rest[closed+1:]
	}
}

// RegisterServerOperations declares the fixed server endpoints from the
// PART 14 root-level endpoint table. Their contract is set by the spec
// rather than by business logic, so they live here and every project
// route package registers the rest of the surface itself.
//
// The Swagger and GraphiQL transports are deliberately absent: they
// carry the documentation, they are not part of the documented API
// surface, and listing them would make GraphQL describe itself.
func RegisterServerOperations(r *Registry, regularUsers ...bool) error {
	types := []ObjectType{
		{
			Name: "AdminAgent", Description: "Safe operational metadata for one admin-managed agent; credential material is excluded.",
			Fields: []Field{
				{Name: "agent_id", Kind: KindString, Required: true, Description: "Agent identifier."},
				{Name: "name", Kind: KindString, Required: true, Description: "Agent display name."},
				{Name: "hostname", Kind: KindString, Required: true, Description: "Reported host name."},
				{Name: "os", Kind: KindString, Required: true, Description: "Reported operating system."},
				{Name: "arch", Kind: KindString, Required: true, Description: "Reported processor architecture."},
				{Name: "version", Kind: KindString, Required: true, Description: "Running agent version."},
				{Name: "tags", Kind: KindString, List: true, Required: true, Description: "Agent tags."},
				{Name: "status", Kind: KindString, Required: true, Description: "Current agent status."},
				{Name: "health", Kind: KindString, Required: true, Description: "Derived agent health."},
				{Name: "uptime_seconds", Kind: KindInt, Required: true, Description: "Reported process uptime in seconds."},
				{Name: "interval_seconds", Kind: KindInt, Required: true, Description: "Current collection interval in seconds."},
				{Name: "update_available", Kind: KindString, Required: true, Description: "Eligible update version, or empty."},
				{Name: "update_required", Kind: KindString, Required: true, Description: "Required minimum version, or empty."},
				{Name: "ip_address", Kind: KindString, Required: true, Description: "Agent's last reported client IP address."},
				{Name: "network_addresses", Kind: KindString, List: true, Required: true, Description: "Validated non-loopback interface addresses reported by the agent."},
				{Name: "public_addresses", Kind: KindString, List: true, Required: true, Description: "Validated public addresses discovered by the agent."},
				{Name: "connected_at", Kind: KindTime, Required: true, Description: "Most recent registration time."},
				{Name: "last_seen_at", Kind: KindTime, Required: true, Description: "Most recent heartbeat time."},
				{Name: "created_at", Kind: KindTime, Required: true, Description: "Agent record creation time."},
			},
		},
		{
			Name: "AdminBootAsset", Description: "Published PXE asset metadata; storage paths are excluded.",
			Fields: []Field{{Name: "id", Kind: KindInt, Required: true}, {Name: "name", Kind: KindString, Required: true}, {Name: "original_filename", Kind: KindString, Required: true}, {Name: "size_bytes", Kind: KindInt, Required: true}, {Name: "sha256", Kind: KindString, Required: true}, {Name: "source_kind", Kind: KindString, Required: true}, {Name: "source_host", Kind: KindString}, {Name: "state", Kind: KindString, Required: true}, {Name: "verification_status", Kind: KindString, Required: true}, {Name: "created_by", Kind: KindString, Required: true}, {Name: "created_at", Kind: KindTime, Required: true}, {Name: "updated_at", Kind: KindTime, Required: true}},
		},
		{
			Name: "AdminBootAssetList", Description: "Paged instance-wide boot assets.",
			Fields: []Field{{Name: "assets", Kind: KindObject, Ref: "AdminBootAsset", List: true, Required: true}},
		},
		{
			Name: "AdminBootAssetUploadInput", Description: "Bounded multipart boot asset upload.", Input: true,
			Fields: []Field{{Name: "file", Kind: KindBinary, Required: true}, {Name: "name", Kind: KindString}, {Name: "expected_digest", Kind: KindString}},
		},
		{
			Name: "AdminBootAssetImportInput", Description: "Bounded HTTP(S) boot asset import.", Input: true,
			Fields: []Field{{Name: "url", Kind: KindString, Required: true}, {Name: "max_size", Kind: KindInt, Required: true}, {Name: "expected_digest", Kind: KindString}},
		},
		{
			Name: "AdminBootAssetDeleteResult", Description: "Boot asset revoke result.",
			Fields: []Field{{Name: "id", Kind: KindInt, Required: true}, {Name: "message", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminI2PStatus", Description: "Current I2P provider state and public eepsite status.",
			Fields: []Field{{Name: "state", Kind: KindString, Required: true}, {Name: "provider", Kind: KindString, Required: true}, {Name: "binary_path", Kind: KindString, Required: true}, {Name: "sam_address", Kind: KindString, Required: true}, {Name: "eepsite_address", Kind: KindString, Required: true}, {Name: "uptime_seconds", Kind: KindInt, Required: true}},
		},
		{
			Name: "AdminI2PConfig", Description: "Editable I2P settings; no runtime secrets are returned.",
			Fields: []Field{{Name: "enabled", Kind: KindBool, Required: true}, {Name: "binary", Kind: KindString, Required: true}, {Name: "sam_address", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminI2PGet", Description: "I2P provider status and configuration.",
			Fields: []Field{{Name: "status", Kind: KindObject, Ref: "AdminI2PStatus", Required: true}, {Name: "config", Kind: KindObject, Ref: "AdminI2PConfig", Required: true}},
		},
		{
			Name: "AdminI2PSettingsPatch", Description: "Merge one or more I2P settings.", Input: true,
			Fields: []Field{{Name: "enabled", Kind: KindBool}, {Name: "binary", Kind: KindString}, {Name: "sam_address", Kind: KindString}},
		},
		{
			Name: "AdminI2PActionResult", Description: "I2P settings or provider action result.",
			Fields: []Field{{Name: "success", Kind: KindBool, Required: true}, {Name: "status", Kind: KindObject, Ref: "AdminI2PStatus", Required: true}},
		},
		{
			Name: "AdminI2PValidationError", Description: "One I2P settings validation error.",
			Fields: []Field{{Name: "field", Kind: KindString, Required: true}, {Name: "message", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminI2PValidationResult", Description: "I2P settings validation result.",
			Fields: []Field{{Name: "valid", Kind: KindBool, Required: true}, {Name: "errors", Kind: KindObject, Ref: "AdminI2PValidationError", List: true, Required: true}},
		},
		{
			Name: "AdminTFTPAccessPolicy", Description: "TFTP-only source allowlist policy.",
			Fields: []Field{{Name: "mode", Kind: KindString, Required: true}, {Name: "cidrs", Kind: KindString, List: true, Required: true}},
		},
		{
			Name: "AdminTFTPAccessPatch", Description: "Set a TFTP source mode or CIDR allowlist.", Input: true,
			Fields: []Field{{Name: "mode", Kind: KindString}, {Name: "cidrs", Kind: KindString, List: true}},
		},
		{
			Name: "AdminDNSForwarderChoice", Description: "One configured upstream resolver.",
			Fields: []Field{{Name: "profile", Kind: KindString, Required: true}, {Name: "transport", Kind: KindString, Required: true}, {Name: "endpoint", Kind: KindString}},
		},
		{
			Name: "AdminDNSConditionalForwarder", Description: "A conditional DNS forwarding rule and its upstream pair.",
			Fields: []Field{{Name: "id", Kind: KindInt, Required: true}, {Name: "match_type", Kind: KindString, Required: true}, {Name: "match_value", Kind: KindString, Required: true}, {Name: "enabled", Kind: KindBool, Required: true}, {Name: "primary", Kind: KindObject, Ref: "AdminDNSForwarderChoice", Required: true}, {Name: "secondary", Kind: KindObject, Ref: "AdminDNSForwarderChoice", Required: true}},
		},
		{
			Name: "AdminDNSConditionalForwarders", Description: "Configured conditional DNS forwarding rules.",
			Fields: []Field{{Name: "rules", Kind: KindObject, Ref: "AdminDNSConditionalForwarder", List: true, Required: true}},
		},
		{
			Name: "AdminDNSConditionalForwarderInputChoice", Description: "Select a catalog or custom upstream.", Input: true,
			Fields: []Field{{Name: "profile", Kind: KindString, Required: true}, {Name: "transport", Kind: KindString, Required: true}, {Name: "endpoint", Kind: KindString}},
		},
		{
			Name: "AdminDNSConditionalForwarderInput", Description: "Configure one query match and its required distinct upstream pair.", Input: true,
			Fields: []Field{{Name: "match_type", Kind: KindString, Required: true, Description: "subnet, domain, tld, or regex."}, {Name: "match_value", Kind: KindString, Required: true}, {Name: "enabled", Kind: KindBool}, {Name: "primary", Kind: KindObject, Ref: "AdminDNSConditionalForwarderInputChoice", Required: true}, {Name: "secondary", Kind: KindObject, Ref: "AdminDNSConditionalForwarderInputChoice", Required: true}},
		},
		{
			Name: "AdminDNSConditionalForwardersPatch", Description: "Replace the complete conditional forwarding rule set.", Input: true,
			Fields: []Field{{Name: "rules", Kind: KindObject, Ref: "AdminDNSConditionalForwarderInput", List: true, Required: true}},
		},
		{
			Name: "AdminDNSClientGroupForwarder", Description: "A credential, client IP, or subnet group and its upstream pair.",
			Fields: []Field{{Name: "id", Kind: KindInt, Required: true}, {Name: "name", Kind: KindString, Required: true}, {Name: "match_type", Kind: KindString, Required: true}, {Name: "match_value", Kind: KindString, Required: true}, {Name: "enabled", Kind: KindBool, Required: true}, {Name: "primary", Kind: KindObject, Ref: "AdminDNSForwarderChoice", Required: true}, {Name: "secondary", Kind: KindObject, Ref: "AdminDNSForwarderChoice", Required: true}},
		},
		{
			Name: "AdminDNSClientGroups", Description: "Configured client-group forwarding overrides.",
			Fields: []Field{{Name: "groups", Kind: KindObject, Ref: "AdminDNSClientGroupForwarder", List: true, Required: true}},
		},
		{
			Name: "AdminDNSClientGroupForwarderInput", Description: "Configure a credential, IP, or subnet client group with a distinct upstream pair.", Input: true,
			Fields: []Field{{Name: "name", Kind: KindString, Required: true}, {Name: "match_type", Kind: KindString, Required: true, Description: "credential, ip, or subnet."}, {Name: "match_value", Kind: KindString, Required: true}, {Name: "enabled", Kind: KindBool}, {Name: "primary", Kind: KindObject, Ref: "AdminDNSConditionalForwarderInputChoice", Required: true}, {Name: "secondary", Kind: KindObject, Ref: "AdminDNSConditionalForwarderInputChoice", Required: true}},
		},
		{
			Name: "AdminDNSClientGroupsPatch", Description: "Replace all client-group forwarding overrides.", Input: true,
			Fields: []Field{{Name: "groups", Kind: KindObject, Ref: "AdminDNSClientGroupForwarderInput", List: true, Required: true}},
		},
		{
			Name: "AdminDNSClientCredential", Description: "Safe DNS client credential metadata; never includes a digest or certificate fingerprint.",
			Fields: []Field{{Name: "id", Kind: KindString, Required: true}, {Name: "name", Kind: KindString, Required: true}, {Name: "doh_enabled", Kind: KindBool, Required: true}, {Name: "dot_enabled", Kind: KindBool, Required: true}, {Name: "enabled", Kind: KindBool, Required: true}, {Name: "created_at", Kind: KindString, Required: true}, {Name: "groups", Kind: KindString, List: true}},
		},
		{
			Name: "AdminDNSClientCredentials", Description: "DNS client credentials safe metadata.",
			Fields: []Field{{Name: "credentials", Kind: KindObject, Ref: "AdminDNSClientCredential", List: true, Required: true}},
		},
		{
			Name: "AdminDNSClientCredentialCreate", Description: "Create DoH and/or DoT DNS client authentication.", Input: true,
			Fields: []Field{{Name: "name", Kind: KindString, Required: true}, {Name: "doh_enabled", Kind: KindBool}, {Name: "dot_certificate_sha256", Kind: KindString}},
		},
		{
			Name: "AdminDNSClientCredentialCreated", Description: "New DNS client credential and optional one-time DoH secret.",
			Fields: []Field{{Name: "credential", Kind: KindObject, Ref: "AdminDNSClientCredential", Required: true}, {Name: "doh_secret", Kind: KindString}},
		},
		{
			Name: "AdminDNSClientCredentialRotated", Description: "One-time replacement DoH secret.",
			Fields: []Field{{Name: "id", Kind: KindString, Required: true}, {Name: "doh_secret", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminDNSClientCredentialRevoked", Description: "DNS client credential revocation result.",
			Fields: []Field{{Name: "revoked", Kind: KindBool, Required: true}},
		},
		{
			Name: "AdminAgentList", Description: "Registered admin-managed agents.",
			Fields: []Field{{Name: "agents", Kind: KindObject, Ref: "AdminAgent", List: true, Required: true, Description: "Agent records."}},
		},
		{
			Name: "AdminAgentTokenInput", Description: "Create one admin-managed agent enrollment credential.", Input: true,
			Fields: []Field{{Name: "name", Kind: KindString}, {Name: "tags", Kind: KindString, List: true}},
		},
		{
			Name: "AdminAgentTokenCreated", Description: "Agent enrollment credential returned once.",
			Fields: []Field{{Name: "id", Kind: KindInt, Required: true}, {Name: "agent_id", Kind: KindString, Required: true}, {Name: "name", Kind: KindString, Required: true}, {Name: "tags", Kind: KindString, List: true, Required: true}, {Name: "token", Kind: KindString, Required: true}, {Name: "expires_at", Kind: KindTime, Required: true}, {Name: "scope", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminAgentPatch", Description: "Update an agent's display name or tags.", Input: true,
			Fields: []Field{{Name: "name", Kind: KindString}, {Name: "tags", Kind: KindString, List: true}},
		},
		{
			Name: "AdminAgentRemoved", Description: "Agent removal result.",
			Fields: []Field{{Name: "removed", Kind: KindBool, Required: true}},
		},
		{
			Name: "AdminAgentMetric", Description: "One agent-reported host metric sample.",
			Fields: []Field{
				{Name: "recorded_at", Kind: KindTime}, {Name: "cpu_percent", Kind: KindFloat},
				{Name: "memory_percent", Kind: KindFloat}, {Name: "memory_used_bytes", Kind: KindInt},
				{Name: "memory_total_bytes", Kind: KindInt}, {Name: "disk_percent", Kind: KindFloat},
				{Name: "disk_used_bytes", Kind: KindInt}, {Name: "disk_total_bytes", Kind: KindInt},
				{Name: "network_rx_bytes", Kind: KindInt}, {Name: "network_tx_bytes", Kind: KindInt},
				{Name: "load_1", Kind: KindFloat}, {Name: "load_5", Kind: KindFloat},
				{Name: "load_15", Kind: KindFloat}, {Name: "custom_metrics", Kind: KindJSON},
			},
		},
		{
			Name: "AdminAgentMetricRecord", Description: "Stored agent metric sample.",
			Fields: []Field{{Name: "id", Kind: KindInt, Required: true}, {Name: "recorded_at", Kind: KindTime}, {Name: "cpu_percent", Kind: KindFloat}, {Name: "memory_percent", Kind: KindFloat}, {Name: "memory_used_bytes", Kind: KindInt}, {Name: "memory_total_bytes", Kind: KindInt}, {Name: "disk_percent", Kind: KindFloat}, {Name: "disk_used_bytes", Kind: KindInt}, {Name: "disk_total_bytes", Kind: KindInt}, {Name: "network_rx_bytes", Kind: KindInt}, {Name: "network_tx_bytes", Kind: KindInt}, {Name: "load_1", Kind: KindFloat}, {Name: "load_5", Kind: KindFloat}, {Name: "load_15", Kind: KindFloat}, {Name: "custom_metrics", Kind: KindJSON}},
		},
		{
			Name: "AdminAgentMetrics", Description: "Newest-first history of agent metric samples.",
			Fields: []Field{{Name: "samples", Kind: KindObject, Ref: "AdminAgentMetricRecord", List: true, Required: true}},
		},
		{
			Name: "AdminAgentRegistrationInput", Description: "Initial admin agent identity and host information.", Input: true,
			Fields: []Field{{Name: "hostname", Kind: KindString, Required: true}, {Name: "os", Kind: KindString, Required: true}, {Name: "arch", Kind: KindString, Required: true}, {Name: "version", Kind: KindString, Required: true}, {Name: "interval_seconds", Kind: KindInt, Required: true}, {Name: "tags", Kind: KindString, List: true}, {Name: "display_name", Kind: KindString}},
		},
		{
			Name: "AdminAgentSigningKey", Description: "Server signing key metadata returned during agent registration.",
			Fields: []Field{{Name: "kid", Kind: KindString, Required: true}, {Name: "public_key", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminAgentRegistration", Description: "Registered admin agent identity and server verification key.",
			Fields: []Field{{Name: "agent_id", Kind: KindString, Required: true}, {Name: "name", Kind: KindString, Required: true}, {Name: "scope", Kind: KindString, Required: true}, {Name: "server_time", Kind: KindString, Required: true}, {Name: "signing_key", Kind: KindObject, Ref: "AdminAgentSigningKey", Required: true}},
		},
		{
			Name: "AdminAgentHeartbeatInput", Description: "Agent process liveness, release status, and discovered addresses.", Input: true,
			Fields: []Field{{Name: "uptime_seconds", Kind: KindInt, Required: true}, {Name: "interval_seconds", Kind: KindInt, Required: true}, {Name: "version", Kind: KindString, Required: true}, {Name: "update_available", Kind: KindString, Required: true}, {Name: "update_required", Kind: KindString, Required: true}, {Name: "policy_state", Kind: KindString, Description: "ok or key_unknown; omission defaults to ok."}, {Name: "network_addresses", Kind: KindString, List: true, Description: "Non-loopback IPv4 and IPv6 addresses assigned to active interfaces."}, {Name: "public_addresses", Kind: KindString, List: true, Description: "Public IPv4 and IPv6 addresses discovered by the configured lookup service."}},
		},
		{
			Name: "AdminAgentHeartbeat", Description: "Accepted agent liveness state.",
			Fields: []Field{{Name: "agent_id", Kind: KindString, Required: true}, {Name: "status", Kind: KindString, Required: true}, {Name: "last_seen_at", Kind: KindTime, Required: true}},
		},
		{
			Name: "AdminAgentReportInput", Description: "Batch of host metrics reported by an admin agent.", Input: true,
			Fields: []Field{{Name: "samples", Kind: KindObject, Ref: "AdminAgentMetric", List: true, Required: true}},
		},
		{
			Name: "AdminAgentReport", Description: "Number of accepted agent metric samples.",
			Fields: []Field{{Name: "accepted", Kind: KindInt, Required: true}},
		},
		{
			Name: "AdminAgentInstruction", Description: "Signed server-to-agent instruction envelope.",
			Fields: []Field{{Name: "payload", Kind: KindJSON, Required: true}, {Name: "signature", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminAgentTokenRotated", Description: "Replacement admin agent credential returned once.",
			Fields: []Field{{Name: "agent_id", Kind: KindString, Required: true}, {Name: "token", Kind: KindString, Required: true}, {Name: "scope", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminAgentSigningKeyRotateInput", Description: "Fresh authentication proof for server-wide agent signing-key rotation.", Input: true,
			Fields: []Field{{Name: "current_password", Kind: KindString, Required: true}, {Name: "totp_code", Kind: KindString, Description: "TOTP code or recovery key when configured."}, {Name: "challenge_id", Kind: KindString, Description: "Passkey reauthentication challenge ID when passkey is used."}, {Name: "credential", Kind: KindJSON, Description: "WebAuthn assertion when passkey is used."}},
		},
		{
			Name: "AdminAgentSigningKeyRevokeInput", Description: "Old key ID and fresh authentication proof for server-wide key revocation.", Input: true,
			Fields: []Field{{Name: "kid", Kind: KindString, Required: true, Description: "Exactly 16 lowercase hexadecimal characters; cannot identify the current signing key."}, {Name: "current_password", Kind: KindString, Required: true}, {Name: "totp_code", Kind: KindString, Description: "TOTP code or recovery key when configured."}, {Name: "challenge_id", Kind: KindString, Description: "Passkey reauthentication challenge ID when passkey is used."}, {Name: "credential", Kind: KindJSON, Description: "WebAuthn assertion when passkey is used."}},
		},
		{
			Name: "AdminAgentSigningKeyRotated", Description: "New public signing-key ID and number of agent rollover instructions queued.",
			Fields: []Field{{Name: "kid", Kind: KindString, Required: true}, {Name: "previous_kid", Kind: KindString, Required: true}, {Name: "agents", Kind: KindInt, Required: true}},
		},
		{
			Name: "AdminAgentSigningKeyRevoked", Description: "Revoked public signing-key ID and number of agent revocation instructions queued.",
			Fields: []Field{{Name: "kid", Kind: KindString, Required: true}, {Name: "agents", Kind: KindInt, Required: true}},
		},
		{
			Name:        "HealthStatus",
			Description: "Public health document served without authentication.",
			Fields: []Field{
				{Name: "project", Kind: KindObject, Ref: "HealthProject", Required: true},
				{Name: "status", Kind: KindString, Required: true, Description: "healthy, degraded, unhealthy, restart_required, maintenance, or shutting_down."},
				{Name: "pending_restart", Kind: KindBool},
				{Name: "restart_reason", Kind: KindString, List: true},
				{Name: "maintenance", Kind: KindObject, Ref: "HealthMaintenance"},
				{Name: "version", Kind: KindString, Required: true, Description: "SemVer application version."},
				{Name: "go_version", Kind: KindString, Required: true, Description: "Go runtime version of this build."},
				{Name: "build", Kind: KindObject, Ref: "HealthBuild", Required: true},
				{Name: "uptime", Kind: KindString, Required: true, Description: "Human readable uptime, for example 2d 5h 30m."},
				{Name: "mode", Kind: KindString, Required: true, Description: "Resolved application mode."},
				{Name: "timestamp", Kind: KindTime, Required: true, Description: "Current server time in UTC."},
				{Name: "cluster", Kind: KindObject, Ref: "HealthCluster", Required: true},
				{Name: "features", Kind: KindObject, Ref: "HealthFeatures", Required: true},
				{Name: "checks", Kind: KindObject, Ref: "HealthChecks", Required: true, GraphQLMapShape: GraphQLMapHealthCheck},
				{Name: "stats", Kind: KindObject, Ref: "HealthStats", Required: true, GraphQLMapShape: GraphQLMapHealthStat},
			},
		},
		{
			Name: "HealthProject", Description: "Branding identity of this server.",
			Fields: []Field{
				{Name: "name", Kind: KindString, Required: true},
				{Name: "tagline", Kind: KindString, Required: true},
				{Name: "description", Kind: KindString, Required: true},
			},
		},
		{
			Name: "HealthBuild", Description: "Build-time identity.",
			Fields: []Field{
				{Name: "commit", Kind: KindString, Required: true},
				{Name: "date", Kind: KindString, Required: true},
			},
		},
		{
			Name: "HealthMaintenance", Description: "Public-safe maintenance and recovery state.",
			Fields: []Field{
				{Name: "reason", Kind: KindString, Required: true},
				{Name: "message", Kind: KindString, Required: true},
				{Name: "since", Kind: KindTime, Required: true},
				{Name: "self_healing", Kind: KindObject, Ref: "HealthSelfHealing", Required: true},
			},
		},
		{
			Name: "HealthSelfHealing", Description: "Automatic recovery retry state.",
			Fields: []Field{
				{Name: "enabled", Kind: KindBool, Required: true},
				{Name: "exhausted", Kind: KindBool, Required: true},
				{Name: "attempts", Kind: KindInt, Required: true},
				{Name: "last_attempt", Kind: KindTime},
				{Name: "next_attempt", Kind: KindTime},
			},
		},
		{
			Name: "HealthCluster", Description: "Cluster membership view.",
			Fields: []Field{
				{Name: "enabled", Kind: KindBool, Required: true},
				{Name: "status", Kind: KindString},
				{Name: "primary", Kind: KindString},
				{Name: "nodes", Kind: KindString, List: true},
				{Name: "node_count", Kind: KindInt},
				{Name: "role", Kind: KindString},
			},
		},
		{
			Name: "HealthFeatures", Description: "Public feature availability.",
			Fields: []Field{
				{Name: "tor", Kind: KindObject, Ref: "HealthTor", Required: true},
				{Name: "i2p", Kind: KindObject, Ref: "HealthI2P", Required: true},
				{Name: "geoip", Kind: KindString, Required: true},
				{Name: "multi_user", Kind: KindBool, Required: true},
				{Name: "organizations", Kind: KindBool, Required: true},
				{Name: "custom_domains", Kind: KindBool, Required: true},
				{Name: "authoritative", Kind: KindBool, Required: true},
				{Name: "recursion", Kind: KindBool, Required: true},
				{Name: "forwarding", Kind: KindBool, Required: true},
				{Name: "dnssec", Kind: KindBool, Required: true},
				{Name: "dot", Kind: KindBool, Required: true},
				{Name: "doh", Kind: KindBool, Required: true},
				{Name: "doq", Kind: KindBool, Required: true},
				{Name: "dnscrypt", Kind: KindBool, Required: true},
				{Name: "filtering", Kind: KindBool, Required: true},
				{Name: "ddns", Kind: KindBool, Required: true},
				{Name: "redirects", Kind: KindBool, Required: true},
				{Name: "data_zones", Kind: KindBool, Required: true},
				{Name: "rdap", Kind: KindBool, Required: true},
			},
		},
		{
			Name: "HealthTor", Description: "Tor hidden service status.",
			Fields: []Field{
				{Name: "enabled", Kind: KindBool, Required: true},
				{Name: "running", Kind: KindBool, Required: true},
				{Name: "state", Kind: KindString, Required: true},
				{Name: "status", Kind: KindString, Required: true},
				{Name: "hostname", Kind: KindString, Required: true},
			},
		},
		{
			Name: "HealthI2P", Description: "I2P eepsite status.",
			Fields: []Field{
				{Name: "enabled", Kind: KindBool, Required: true},
				{Name: "running", Kind: KindBool, Required: true},
				{Name: "state", Kind: KindString, Required: true},
				{Name: "status", Kind: KindString, Required: true},
				{Name: "hostname", Kind: KindString, Required: true},
				{Name: "provider", Kind: KindString, Required: true},
			},
		},
		{
			Name: "HealthChecks", Description: "Core and registered public dependency checks.", AdditionalProperties: KindString,
			Fields: []Field{
				{Name: "database", Kind: KindString, Required: true},
				{Name: "cache", Kind: KindString, Required: true},
				{Name: "disk", Kind: KindString, Required: true},
				{Name: "scheduler", Kind: KindString, Required: true},
				{Name: "cluster", Kind: KindString},
				{Name: "tor", Kind: KindString},
				{Name: "i2p", Kind: KindString},
				{Name: "dns_listener", Kind: KindString, Required: true},
				{Name: "zones", Kind: KindString, Required: true},
				{Name: "forwarders", Kind: KindString},
				{Name: "blocklists", Kind: KindString},
			},
		},
		{
			Name: "HealthStats", Description: "Public aggregate counters, ratios, and registered project counters.", AdditionalProperties: KindInt,
			Fields: []Field{
				{Name: "requests_total", Kind: KindInt, Required: true},
				{Name: "requests_24h", Kind: KindInt, Required: true},
				{Name: "active_connections", Kind: KindInt, Required: true},
				{Name: "queries_total", Kind: KindInt, Required: true},
				{Name: "queries_24h", Kind: KindInt, Required: true},
				{Name: "blocked_24h", Kind: KindInt, Required: true},
				{Name: "zones_total", Kind: KindInt, Required: true},
				{Name: "records_total", Kind: KindInt, Required: true},
				{Name: "cache_hit_ratio", Kind: KindFloat, Required: true},
			},
		},
		{
			Name:        "AutodiscoverInfo",
			Description: "Server settings a client or agent needs before it picks an API version.",
			Fields: []Field{
				{Name: "name", Kind: KindString, Required: true, Description: "Branding title of this instance."},
				{Name: "tagline", Kind: KindString, Description: "Short branding slogan."},
				{Name: "api_version", Kind: KindString, Required: true, Description: "Current API version segment."},
				{Name: "api_base_path", Kind: KindString, Required: true, Description: "Versioned API prefix for this instance."},
				{Name: "health_path", Kind: KindString, Required: true, Description: "Path of the unauthenticated health endpoint."},
				{Name: "swagger_path", Kind: KindString, Required: true, Description: "Path of the OpenAPI JSON document."},
				{Name: "graphql_path", Kind: KindString, Required: true, Description: "Path that accepts GraphQL queries."},
			},
		},
		{
			Name: "ClusterNodeSettings", Description: "This node's configured identity.",
			Fields: []Field{
				{Name: "id", Kind: KindString, Required: true},
				{Name: "display_name", Kind: KindString, Required: true},
				{Name: "public_url", Kind: KindString, Required: true},
			},
		},
		{
			Name: "ClusterNodeSettingsPatch", Description: "Partial update of this node's identity.", Input: true,
			Fields: []Field{
				{Name: "node_id", Kind: KindString, Description: "Accepted only before joining a cluster."},
				{Name: "display_name", Kind: KindString},
				{Name: "public_url", Kind: KindString},
			},
		},
		{
			Name: "ClusterIdentity", Description: "Identity and routing information returned only to a valid cluster API key.",
			Fields: []Field{
				{Name: "instance_id", Kind: KindString, Required: true, Description: "Process-scoped random 128-bit identifier."},
				{Name: "node_id", Kind: KindString, Required: true},
				{Name: "cluster_id", Kind: KindJSON, Description: "Cluster identifier; standalone instances do not join a cluster."},
				{Name: "role", Kind: KindString, Required: true, Description: "primary, member, or standalone."},
				{Name: "primary_url", Kind: KindString, Required: true},
				{Name: "join_url", Kind: KindString, Required: true},
			},
		},
		{
			Name: "ClusterNode", Description: "Safe cluster node identity and heartbeat fields; private addresses are omitted.",
			Fields: []Field{
				{Name: "id", Kind: KindString, Required: true},
				{Name: "display_name", Kind: KindString, Required: true},
				{Name: "public_url", Kind: KindString, Required: true},
				{Name: "hostname", Kind: KindString, Required: true},
				{Name: "version", Kind: KindString, Required: true},
				{Name: "commit_hash", Kind: KindString, Required: true},
				{Name: "status", Kind: KindString, Required: true},
				{Name: "last_heartbeat", Kind: KindTime, Required: true},
				{Name: "joined_at", Kind: KindTime, Required: true},
				{Name: "uptime_seconds", Kind: KindInt, Required: true},
			},
		},
		{
			Name: "ClusterNodeSystem", Description: "Latest public-safe system sample; missing or stale values are null.",
			Fields: []Field{
				{Name: "cpu_percent", Kind: KindFloat, Required: true, Nullable: true}, {Name: "memory_used_bytes", Kind: KindInt, Required: true, Nullable: true},
				{Name: "memory_total_bytes", Kind: KindInt, Required: true, Nullable: true}, {Name: "disk_used_bytes", Kind: KindInt, Required: true, Nullable: true},
				{Name: "disk_total_bytes", Kind: KindInt, Required: true, Nullable: true},
			},
		},
		{
			Name: "ClusterNodeDatabase", Description: "Latest database health sample.",
			Fields: []Field{{Name: "status", Kind: KindString, Required: true}, {Name: "latency_ms", Kind: KindInt, Required: true, Nullable: true}},
		},
		{
			Name: "ClusterNodeTor", Description: "Latest Tor hidden-service state and public onion address.",
			Fields: []Field{{Name: "status", Kind: KindString, Required: true}, {Name: "onion_address", Kind: KindString, Required: true, Nullable: true}},
		},
		{
			Name: "ClusterNodeDetail", Description: "Safe node identity and latest heartbeat telemetry; private addresses are omitted.",
			Fields: []Field{{Name: "id", Kind: KindString, Required: true}, {Name: "display_name", Kind: KindString, Required: true}, {Name: "public_url", Kind: KindString, Required: true}, {Name: "hostname", Kind: KindString, Required: true}, {Name: "version", Kind: KindString, Required: true}, {Name: "commit_hash", Kind: KindString, Required: true}, {Name: "status", Kind: KindString, Required: true}, {Name: "last_heartbeat", Kind: KindTime, Required: true}, {Name: "joined_at", Kind: KindTime, Required: true}, {Name: "uptime_seconds", Kind: KindInt, Required: true}, {Name: "system", Kind: KindObject, Ref: "ClusterNodeSystem", Required: true}, {Name: "database", Kind: KindObject, Ref: "ClusterNodeDatabase", Required: true}, {Name: "tor", Kind: KindObject, Ref: "ClusterNodeTor", Required: true}},
		},
		{
			Name: "ClusterNodeList", Description: "Cluster node listing.",
			Fields: []Field{{Name: "nodes", Kind: KindObject, Ref: "ClusterNode", List: true, Required: true}},
		},
		{
			Name: "ClusterJoinTokenInput", Description: "Hostname-bound cluster enrollment token request.", Input: true,
			Fields: []Field{
				{Name: "hostname", Kind: KindString, Required: true, Description: "RFC 1123 hostname of the joining node."},
				{Name: "label", Kind: KindString, Description: "Optional operator label, up to 80 Unicode characters."},
			},
		},
		{
			Name: "ClusterJoinToken", Description: "One-time cluster enrollment token returned only at creation.",
			Fields: []Field{
				{Name: "token", Kind: KindString, Required: true},
				{Name: "hostname", Kind: KindString, Required: true},
				{Name: "label", Kind: KindString, Required: true},
				{Name: "expires_at", Kind: KindTime, Required: true},
			},
		},
		{
			Name: "AdminPasskeyView", Description: "Safe metadata for one active Server Admin passkey; WebAuthn credential material is never returned.",
			Fields: []Field{
				{Name: "id", Kind: KindString, Required: true, Description: "Opaque UUID from admin_passkeys.id; never the WebAuthn credential ID."},
				{Name: "name", Kind: KindString, Required: true, Description: "Admin-selected passkey label."},
				{Name: "created_at", Kind: KindTime, Required: true},
				{Name: "last_used_at", Kind: KindTime},
			},
		},
		{
			Name: "AdminMFAStatus", Description: "Safe own-profile MFA status and active passkeys.",
			Fields: []Field{
				{Name: "totp_enabled", Kind: KindBool, Required: true},
				{Name: "passkey_count", Kind: KindInt, Required: true},
				{Name: "recovery_keys_remaining", Kind: KindInt, Required: true},
				{Name: "passkeys", Kind: KindObject, Ref: "AdminPasskeyView", List: true, Required: true},
			},
		},
		{
			Name: "AdminPasskeySetupInput", Description: "Password-confirmed request to start admin passkey enrollment.", Input: true,
			Fields: []Field{
				{Name: "current_password", Kind: KindString, Required: true},
				{Name: "name", Kind: KindString, Required: true},
			},
		},
		{
			Name: "AdminPasskeySetupResult", Description: "WebAuthn registration options with a one-use server-side challenge ID.",
			Fields: []Field{
				{Name: "options", Kind: KindJSON, Required: true},
				{Name: "challenge_id", Kind: KindString, Required: true},
			},
		},
		{
			Name: "AdminPasskeyRegisterInput", Description: "WebAuthn attestation bound to an admin registration challenge.", Input: true,
			Fields: []Field{
				{Name: "challenge_id", Kind: KindString, Required: true},
				{Name: "credential", Kind: KindJSON, Required: true},
			},
		},
		{
			Name: "AdminPasskeyEnrollment", Description: "One-time recovery keys and the acknowledgement ID required to activate a pending passkey.",
			Fields: []Field{
				{Name: "recovery_keys", Kind: KindString, List: true, Required: true},
				{Name: "acknowledgement_id", Kind: KindString, Required: true},
			},
		},
		{
			Name: "AdminPasskeyRenameInput", Description: "New label for an active passkey.", Input: true,
			Fields: []Field{{Name: "name", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminMFAAcknowledgmentInput", Description: "One-use acknowledgement for recovery keys shown during enrollment.", Input: true,
			Fields: []Field{
				{Name: "acknowledgement_id", Kind: KindString, Required: true},
				{Name: "acknowledged", Kind: KindBool, Required: true},
			},
		},
		{
			Name: "AdminTOTPSetupInput", Description: "Password-confirmed request to start admin TOTP enrollment.", Input: true,
			Fields: []Field{{Name: "current_password", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminTOTPSetupResult", Description: "TOTP secret and QR payload shown during enrollment.",
			Fields: []Field{
				{Name: "secret", Kind: KindString, Required: true},
				{Name: "qr_payload", Kind: KindString, Required: true},
			},
		},
		{
			Name: "AdminTOTPVerifyInput", Description: "Six-digit TOTP code to verify enrollment.", Input: true,
			Fields: []Field{{Name: "code", Kind: KindString, Required: true}},
		},
		{
			Name: "AdminTOTPDisableInput", Description: "Current password and exactly one TOTP code or recovery key.", Input: true,
			Fields: []Field{
				{Name: "current_password", Kind: KindString, Required: true},
				{Name: "totp_code", Kind: KindString},
				{Name: "recovery_key", Kind: KindString},
			},
		},
		{
			Name: "AdminRecoveryKeysInput", Description: "Current TOTP code or unused recovery key to regenerate recovery keys.", Input: true,
			Fields: []Field{
				{Name: "code", Kind: KindString},
				{Name: "recovery_key", Kind: KindString},
			},
		},
		{
			Name: "AdminRecoveryKeysResult", Description: "One-time replacement recovery keys.",
			Fields: []Field{{Name: "recovery_keys", Kind: KindString, List: true, Required: true}},
		},
	}
	types = append(types,
		ObjectType{Name: "AdminGeoIPDatabaseState", Description: "Public-safe state for one loaded GeoIP database.", Fields: []Field{
			{Name: "id", Kind: KindString, Required: true, Description: "Stable database identifier."},
			{Name: "file", Kind: KindString, Required: true, Description: "Database file name."},
			{Name: "database_type", Kind: KindString, Required: true, Description: "Database type reported by the reader."},
			{Name: "build_epoch", Kind: KindInt, Required: true, Description: "Database build timestamp as Unix seconds."},
			{Name: "size", Kind: KindInt, Required: true, Description: "Database size in bytes."},
		}},
		ObjectType{Name: "AdminGeoIPSettings", Description: "GeoIP policy and loaded database state.", Fields: []Field{
			{Name: "deny_countries", Kind: KindString, List: true, Required: true},
			{Name: "allow_countries", Kind: KindString, List: true, Required: true},
			{Name: "unknown_behavior", Kind: KindString, Required: true},
			{Name: "tor_behavior", Kind: KindString, Required: true},
			{Name: "content_restrictions", AdditionalProperties: true, ValueKind: KindString, ValueList: true, Required: true},
			{Name: "presets", AdditionalProperties: true, ValueKind: KindString, ValueList: true, Required: true},
			{Name: "databases", Kind: KindObject, Ref: "AdminGeoIPDatabaseState", List: true, Required: true},
		}},
		ObjectType{Name: "AdminGeoIPPolicyInput", Description: "Optional GeoIP policy fields; supplied fields replace the existing values.", Input: true, Fields: []Field{
			{Name: "deny_countries", Kind: KindString, List: true, Description: "Uppercase ISO 3166-1 alpha-2 codes; at most 250."},
			{Name: "allow_countries", Kind: KindString, List: true, Description: "Uppercase ISO 3166-1 alpha-2 codes; at most 250."},
			{Name: "unknown_behavior", Kind: KindString, Description: "allow or block."},
			{Name: "tor_behavior", Kind: KindString, Description: "allow or block."},
			{Name: "content_restrictions", AdditionalProperties: true, ValueKind: KindString, ValueList: true},
			{Name: "presets", AdditionalProperties: true, ValueKind: KindString, ValueList: true, Description: "Replaces the complete preset map; at most 250 presets and codes per preset."},
		}},
		ObjectType{Name: "AdminAnnouncement", Description: "One scheduled public announcement.", Fields: []Field{
			{Name: "id", Kind: KindString, Required: true},
			{Name: "type", Kind: KindString, Required: true},
			{Name: "title", Kind: KindString},
			{Name: "message", Kind: KindString},
			{Name: "start", Kind: KindString, Required: true, Description: "RFC 3339 start time."},
			{Name: "end", Kind: KindString, Required: true, Description: "RFC 3339 end time, after start."},
			{Name: "dismissible", Kind: KindBool},
		}},
		ObjectType{Name: "AdminAnnouncements", Description: "Public announcement settings.", Fields: []Field{
			{Name: "enabled", Kind: KindBool, Required: true},
			{Name: "messages", Kind: KindObject, Ref: "AdminAnnouncement", List: true, Required: true},
		}},
		ObjectType{Name: "AdminAnnouncementsWeb", Description: "Web settings wrapper returned by the announcements API.", Fields: []Field{
			{Name: "announcements", Kind: KindObject, Ref: "AdminAnnouncements", Required: true},
		}},
		ObjectType{Name: "AdminAnnouncementsResponse", Description: "Current public announcement settings.", Fields: []Field{
			{Name: "web", Kind: KindObject, Ref: "AdminAnnouncementsWeb", Required: true},
		}},
		ObjectType{Name: "AdminAnnouncementsInput", Description: "Replacement announcement settings request.", Input: true, Fields: []Field{
			{Name: "web", Kind: KindObject, Ref: "AdminAnnouncementsInputWeb", Required: true},
		}},
		ObjectType{Name: "AdminAnnouncementsInputWeb", Description: "Announcements request wrapper.", Input: true, Fields: []Field{
			{Name: "announcements", Kind: KindObject, Ref: "AdminAnnouncementsInputSettings", Required: true},
		}},
		ObjectType{Name: "AdminAnnouncementsInputSettings", Description: "Replacement public announcement settings.", Input: true, Fields: []Field{
			{Name: "enabled", Kind: KindBool},
			{Name: "messages", Kind: KindObject, Ref: "AdminAnnouncement", List: true},
		}},
		ObjectType{Name: "AdminSecurityPolicy", Description: "Effective disclosure policy Markdown source.", Fields: []Field{
			{Name: "policy", Kind: KindString, Required: true, Description: "Markdown source with application and FQDN placeholders resolved."},
			{Name: "is_default", Kind: KindBool, Required: true, Description: "Whether the built-in policy is in use."},
		}},
		ObjectType{Name: "AdminSecurityPolicyInput", Description: "Replacement disclosure policy Markdown.", Input: true, Fields: []Field{
			{Name: "policy", Kind: KindString, Required: true, Description: "Markdown source, at most 65,536 bytes."},
		}},
		ObjectType{Name: "AdminSecurityRequestCount", Description: "A request-count limit with its fixed window defined by the server policy.", Fields: []Field{{Name: "requests", Kind: KindInt, Required: true}}},
		ObjectType{Name: "AdminSecurityAuthFailures", Description: "Failed authentication limit per client IP.", Fields: []Field{{Name: "per_ip", Kind: KindInt, Required: true}}},
		ObjectType{Name: "AdminSecurityRate", Description: "The configurable request counts under limit.rate.*.", Fields: []Field{
			{Name: "read", Kind: KindObject, Ref: "AdminSecurityRequestCount", Required: true}, {Name: "write", Kind: KindObject, Ref: "AdminSecurityRequestCount", Required: true},
			{Name: "health", Kind: KindObject, Ref: "AdminSecurityRequestCount", Required: true}, {Name: "token_ops", Kind: KindObject, Ref: "AdminSecurityRequestCount", Required: true},
			{Name: "auth_failures", Kind: KindObject, Ref: "AdminSecurityAuthFailures", Required: true}, {Name: "upload", Kind: KindObject, Ref: "AdminSecurityRequestCount", Required: true},
			{Name: "per_client_max", Kind: KindInt, Required: true},
		}},
		ObjectType{Name: "AdminSecurityTimeout", Description: "Ordinary HTTP read and write timeouts.", Fields: []Field{{Name: "read", Kind: KindString, Required: true}, {Name: "write", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminSecurityLimitSettings", Description: "The canonical limit.rate, limit.timeout, and request-size settings.", Fields: []Field{
			{Name: "rate", Kind: KindObject, Ref: "AdminSecurityRate", Required: true}, {Name: "timeout", Kind: KindObject, Ref: "AdminSecurityTimeout", Required: true},
			{Name: "max_body_size", Kind: KindString, Required: true}, {Name: "max_active_requests", Kind: KindInt, Required: true},
		}},
		ObjectType{Name: "AdminSecuritySettings", Description: "Security settings with the exact server, limit, web, lockout, and IP block keys in AI.md.", Fields: []Field{
			{Name: "server", Kind: KindObject, Ref: "AdminSecurityServerSettings", Required: true}, {Name: "limit", Kind: KindObject, Ref: "AdminSecurityLimitSettings", Required: true},
			{Name: "web", Kind: KindObject, Ref: "AdminSecurityWebSettings", Required: true}, {Name: "security", Kind: KindObject, Ref: "AdminSecurityPolicySettings", Required: true},
		}},
		ObjectType{Name: "AdminSecuritySettingsResponse", Description: "Current or updated security settings.", Fields: []Field{{Name: "settings", Kind: KindObject, Ref: "AdminSecuritySettings", Required: true}}},
		ObjectType{Name: "AdminBrowserReportSettings", Description: "Browser report collection and response-header settings.", Fields: []Field{{Name: "web", Kind: KindObject, Ref: "AdminBrowserReportWebSettings", Required: true}}},
		ObjectType{Name: "AdminBrowserReportSettingsResponse", Description: "Current or updated browser report settings.", Fields: []Field{{Name: "settings", Kind: KindObject, Ref: "AdminBrowserReportSettings", Required: true}}},
		ObjectType{Name: "AdminBrowserReportWebSettings", Description: "Report limits, CSP reporting, and response-header reporting settings.", Fields: []Field{
			{Name: "reports", Kind: KindObject, Ref: "AdminBrowserReports", Required: true}, {Name: "csp", Kind: KindObject, Ref: "AdminBrowserCSPReports", Required: true}, {Name: "headers", Kind: KindObject, Ref: "AdminBrowserReportHeaders", Required: true},
		}},
		ObjectType{Name: "AdminBrowserReports", Description: "Per-IP public browser report rate limits.", Fields: []Field{{Name: "rate_limit_per_minute", Kind: KindInt, Required: true}, {Name: "rate_limit_per_ip_burst", Kind: KindInt, Required: true}}},
		ObjectType{Name: "AdminBrowserCSPReports", Description: "CSP report acceptance and sampling settings.", Fields: []Field{{Name: "reports_enabled", Kind: KindBool, Required: true}, {Name: "reports_sample_rate", Kind: KindFloat, Required: true}}},
		ObjectType{Name: "AdminBrowserReportHeaders", Description: "NEL and debug-only Server-Timing settings.", Fields: []Field{{Name: "server_timing_in_debug_only", Kind: KindBool, Required: true}, {Name: "nel_enabled", Kind: KindBool, Required: true}, {Name: "nel_max_age_seconds", Kind: KindInt, Required: true}, {Name: "nel_include_subdomains", Kind: KindBool, Required: true}, {Name: "nel_sample_rate", Kind: KindFloat, Required: true}}},
		ObjectType{Name: "AdminBrowserReportSettingsPatch", Description: "Partial browser report settings update using canonical nested config keys.", Input: true, Fields: []Field{{Name: "web", Kind: KindObject, Ref: "AdminBrowserReportWebPatch"}}},
		ObjectType{Name: "AdminBrowserReportWebPatch", Description: "Optional browser report settings.", Input: true, Fields: []Field{{Name: "reports", Kind: KindObject, Ref: "AdminBrowserReportsPatch"}, {Name: "csp", Kind: KindObject, Ref: "AdminBrowserCSPReportsPatch"}, {Name: "headers", Kind: KindObject, Ref: "AdminBrowserReportHeadersPatch"}}},
		ObjectType{Name: "AdminBrowserReportsPatch", Description: "Optional per-IP report rate limits.", Input: true, Fields: []Field{{Name: "rate_limit_per_minute", Kind: KindInt}, {Name: "rate_limit_per_ip_burst", Kind: KindInt}}},
		ObjectType{Name: "AdminBrowserCSPReportsPatch", Description: "Optional CSP report acceptance and sampling settings.", Input: true, Fields: []Field{{Name: "reports_enabled", Kind: KindBool}, {Name: "reports_sample_rate", Kind: KindFloat}}},
		ObjectType{Name: "AdminBrowserReportHeadersPatch", Description: "Optional NEL and debug-only Server-Timing settings.", Input: true, Fields: []Field{{Name: "server_timing_in_debug_only", Kind: KindBool}, {Name: "nel_enabled", Kind: KindBool}, {Name: "nel_max_age_seconds", Kind: KindInt}, {Name: "nel_include_subdomains", Kind: KindBool}, {Name: "nel_sample_rate", Kind: KindFloat}}},
		ObjectType{Name: "AdminLDAPProviderTestInput", Description: "Live LDAP provider test credentials. Password is used only for this request and is never stored.", Input: true, Fields: []Field{
			{Name: "username", Kind: KindString, Required: true}, {Name: "password", Kind: KindString, Required: true},
		}},
		ObjectType{Name: "AdminLDAPProviderTestResult", Description: "LDAP bind, lookup, TLS, and resolved group test result.", Fields: []Field{
			{Name: "provider", Kind: KindString, Required: true}, {Name: "tls_mode", Kind: KindString, Required: true},
			{Name: "bind_result", Kind: KindString, Required: true}, {Name: "user_lookup", Kind: KindString, Required: true},
			{Name: "group_sample", Kind: KindString, List: true, Required: true},
		}},
		ObjectType{Name: "AdminSecurityServerSettings", Description: "Server security settings.", Fields: []Field{{Name: "admin_path", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminSecurityWebSettings", Description: "CORS, CSP mode, and HSTS settings.", Fields: []Field{
			{Name: "cors", Kind: KindString, Required: true}, {Name: "csp", Kind: KindObject, Ref: "AdminSecurityCSP", Required: true},
			{Name: "hsts", Kind: KindObject, Ref: "AdminSecurityHSTS", Required: true},
		}},
		ObjectType{Name: "AdminSecurityCSP", Description: "CSP enforcement mode: enforce, report-only, or off.", Fields: []Field{{Name: "mode", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminSecurityHSTS", Description: "HSTS settings.", Fields: []Field{{Name: "enabled", Kind: KindBool, Required: true}, {Name: "max_age_seconds", Kind: KindInt, Required: true}}},
		ObjectType{Name: "AdminSecurityPolicySettings", Description: "Account lockout, IP blocking, and report retention settings.", Fields: []Field{
			{Name: "account_lockout", Kind: KindObject, Ref: "AdminSecurityLockout", Required: true}, {Name: "ip_block", Kind: KindObject, Ref: "AdminSecurityIPBlock", Required: true},
			{Name: "reports", Kind: KindObject, Ref: "AdminSecurityReports", Required: true},
		}},
		ObjectType{Name: "AdminSecurityLockout", Description: "Nested account lockout attempts and durations.", Fields: []Field{
			{Name: "soft", Kind: KindObject, Ref: "AdminSecurityLockoutTier", Required: true}, {Name: "hard", Kind: KindObject, Ref: "AdminSecurityLockoutTier", Required: true},
			{Name: "permanent", Kind: KindObject, Ref: "AdminSecurityPermanentLockout", Required: true},
		}},
		ObjectType{Name: "AdminSecurityLockoutTier", Description: "Attempts and duration for a soft or hard account lockout.", Fields: []Field{{Name: "attempts", Kind: KindInt, Required: true}, {Name: "duration", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminSecurityPermanentLockout", Description: "Attempts before an account is permanently locked.", Fields: []Field{{Name: "attempts", Kind: KindInt, Required: true}}},
		ObjectType{Name: "AdminSecurityReports", Description: "How long closed security reports are retained.", Fields: []Field{{Name: "retention", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminSecurityIPBlock", Description: "IP block policy and durations in seconds.", Fields: []Field{
			{Name: "enabled", Kind: KindBool, Required: true}, {Name: "escalation", Kind: KindBool, Required: true},
			{Name: "first_duration", Kind: KindInt, Required: true}, {Name: "max_duration", Kind: KindInt, Required: true},
		}},
		ObjectType{Name: "AdminSecuritySettingsPatch", Description: "Partial security settings update using canonical nested config keys.", Input: true, Fields: []Field{
			{Name: "server", Kind: KindObject, Ref: "AdminSecurityServerPatch"}, {Name: "limit", Kind: KindObject, Ref: "AdminSecurityLimitPatch"},
			{Name: "web", Kind: KindObject, Ref: "AdminSecurityWebPatch"}, {Name: "security", Kind: KindObject, Ref: "AdminSecurityPolicyPatch"},
		}},
		ObjectType{Name: "AdminSecurityServerPatch", Description: "Optional server settings.", Input: true, Fields: []Field{{Name: "admin_path", Kind: KindString}}},
		ObjectType{Name: "AdminSecurityRequestCountPatch", Description: "Optional request count.", Input: true, Fields: []Field{{Name: "requests", Kind: KindInt}}},
		ObjectType{Name: "AdminSecurityAuthFailuresPatch", Description: "Optional failed-login budget per client IP.", Input: true, Fields: []Field{{Name: "per_ip", Kind: KindInt}}},
		ObjectType{Name: "AdminSecurityRatePatch", Description: "Partial updates for canonical limit.rate.* fields.", Input: true, Fields: []Field{
			{Name: "read", Kind: KindObject, Ref: "AdminSecurityRequestCountPatch"}, {Name: "write", Kind: KindObject, Ref: "AdminSecurityRequestCountPatch"},
			{Name: "health", Kind: KindObject, Ref: "AdminSecurityRequestCountPatch"}, {Name: "token_ops", Kind: KindObject, Ref: "AdminSecurityRequestCountPatch"},
			{Name: "auth_failures", Kind: KindObject, Ref: "AdminSecurityAuthFailuresPatch"}, {Name: "upload", Kind: KindObject, Ref: "AdminSecurityRequestCountPatch"}, {Name: "per_client_max", Kind: KindInt},
		}},
		ObjectType{Name: "AdminSecurityTimeoutPatch", Description: "Optional ordinary HTTP read and write timeouts.", Input: true, Fields: []Field{{Name: "read", Kind: KindString}, {Name: "write", Kind: KindString}}},
		ObjectType{Name: "AdminSecurityLimitPatch", Description: "Partial updates for canonical limit.rate and limit.timeout settings.", Input: true, Fields: []Field{
			{Name: "rate", Kind: KindObject, Ref: "AdminSecurityRatePatch"}, {Name: "timeout", Kind: KindObject, Ref: "AdminSecurityTimeoutPatch"},
		}},
		ObjectType{Name: "AdminSecurityTogglePatch", Description: "Optional enabled flag.", Input: true, Fields: []Field{{Name: "enabled", Kind: KindBool}}},
		ObjectType{Name: "AdminSecurityHSTSPatch", Description: "Optional HSTS settings.", Input: true, Fields: []Field{{Name: "enabled", Kind: KindBool}, {Name: "max_age_seconds", Kind: KindInt}}},
		ObjectType{Name: "AdminSecurityCSPPatch", Description: "Optional CSP mode.", Input: true, Fields: []Field{{Name: "mode", Kind: KindString}}},
		ObjectType{Name: "AdminSecurityWebPatch", Description: "Optional web security settings.", Input: true, Fields: []Field{{Name: "cors", Kind: KindString}, {Name: "csp", Kind: KindObject, Ref: "AdminSecurityCSPPatch"}, {Name: "hsts", Kind: KindObject, Ref: "AdminSecurityHSTSPatch"}}},
		ObjectType{Name: "AdminSecurityLockoutTierPatch", Description: "Optional soft or hard lockout fields.", Input: true, Fields: []Field{{Name: "attempts", Kind: KindInt}, {Name: "duration", Kind: KindString}}},
		ObjectType{Name: "AdminSecurityPermanentLockoutPatch", Description: "Optional permanent lockout threshold.", Input: true, Fields: []Field{{Name: "attempts", Kind: KindInt}}},
		ObjectType{Name: "AdminSecurityLockoutPatch", Description: "Optional nested account lockout settings.", Input: true, Fields: []Field{
			{Name: "soft", Kind: KindObject, Ref: "AdminSecurityLockoutTierPatch"}, {Name: "hard", Kind: KindObject, Ref: "AdminSecurityLockoutTierPatch"}, {Name: "permanent", Kind: KindObject, Ref: "AdminSecurityPermanentLockoutPatch"},
		}},
		ObjectType{Name: "AdminSecurityIPBlockPatch", Description: "Optional IP block settings.", Input: true, Fields: []Field{{Name: "enabled", Kind: KindBool}, {Name: "escalation", Kind: KindBool}, {Name: "first_duration", Kind: KindInt}, {Name: "max_duration", Kind: KindInt}}},
		ObjectType{Name: "AdminSecurityReportsPatch", Description: "Optional closed security report retention.", Input: true, Fields: []Field{{Name: "retention", Kind: KindString}}},
		ObjectType{Name: "AdminSecurityPolicyPatch", Description: "Optional account lockout, IP block, and report retention settings.", Input: true, Fields: []Field{{Name: "account_lockout", Kind: KindObject, Ref: "AdminSecurityLockoutPatch"}, {Name: "ip_block", Kind: KindObject, Ref: "AdminSecurityIPBlockPatch"}, {Name: "reports", Kind: KindObject, Ref: "AdminSecurityReportsPatch"}}},
		ObjectType{Name: "AdminUpdateSettings", Description: "Configured server update channel, install policy, deferral, and CLI/agent minimum versions.", Fields: []Field{
			{Name: "branch", Kind: KindString, Required: true, Description: "Configured update channel."},
			{Name: "auto_install", Kind: KindBool, Required: true, Description: "Whether eligible server updates install automatically."},
			{Name: "defer_days", Kind: KindInt, Required: true, Description: "Configured release deferral in days."},
			{Name: "cli_min_version", Kind: KindString, Required: true, Description: "Minimum supported CLI version, or empty."},
			{Name: "agent_min_version", Kind: KindString, Required: true, Description: "Minimum supported agent version, or empty."},
		}},
		ObjectType{Name: "AdminUpdateSettingsEnvelope", Description: "Settings portion of the updates API response.", Fields: []Field{{Name: "update", Kind: KindObject, Ref: "AdminUpdateSettings", Required: true}}},
		ObjectType{Name: "AdminUpdateSettingsPatch", Description: "Optional update settings fields to change.", Input: true, Fields: []Field{
			{Name: "branch", Kind: KindString, Description: "stable, beta, or devel."},
			{Name: "auto_install", Kind: KindBool},
			{Name: "defer_days", Kind: KindInt, Description: "0 through 365."},
			{Name: "cli_min_version", Kind: KindString},
			{Name: "agent_min_version", Kind: KindString},
		}},
		ObjectType{Name: "AdminUpdateSettingsPatchInput", Description: "Partial update settings request.", Input: true, Fields: []Field{
			{Name: "update", Kind: KindObject, Ref: "AdminUpdateSettingsPatch", Required: true},
		}},
		ObjectType{Name: "AdminUpdateSettingsResponse", Description: "Updated server update settings.", Fields: []Field{
			{Name: "settings", Kind: KindObject, Ref: "AdminUpdateSettingsEnvelope", Required: true},
		}},
		ObjectType{Name: "AdminUpdateCheckResult", Description: "Result of checking for a newer eligible server release.", Fields: []Field{
			{Name: "current", Kind: KindString, Required: true},
			{Name: "latest", Kind: KindString, Required: true, Nullable: true},
			{Name: "channel", Kind: KindString, Required: true},
			{Name: "update_available", Kind: KindBool, Required: true},
		}},
		ObjectType{Name: "AdminUpdateApplyResult", Description: "Result of applying or staging a server release.", Fields: []Field{
			{Name: "applied", Kind: KindBool, Required: true},
			{Name: "staged", Kind: KindBool, Required: true},
			{Name: "version", Kind: KindString, Required: true},
			{Name: "restarting", Kind: KindBool, Required: true},
		}},
		ObjectType{Name: "AdminUpdateStatus", Description: "Current server release and update state.", Fields: []Field{
			{Name: "current", Kind: KindString, Required: true, Description: "Running server version."},
			{Name: "channel", Kind: KindString, Required: true, Description: "Effective release channel."},
			{Name: "staged", Kind: KindString, Required: true, Nullable: true, Description: "The release version staged for activation, when one exists."},
			{Name: "update_pending", Kind: KindBool, Required: true, Description: "Whether a server update is awaiting finalization."},
			{Name: "settings", Kind: KindObject, Ref: "AdminUpdateSettingsEnvelope", Required: true},
		}},
		ObjectType{Name: "AdminBlocklistSource", Description: "Safe status and configuration for one IP/domain blocklist source.", Fields: []Field{
			{Name: "id", Kind: KindString, Required: true}, {Name: "type", Kind: KindString, Required: true},
			{Name: "url", Kind: KindString, Required: true}, {Name: "format", Kind: KindString, Required: true},
			{Name: "enabled", Kind: KindBool, Required: true}, {Name: "rule_count", Kind: KindInt, Required: true},
			{Name: "last_updated", Kind: KindString, Required: true, Description: "UTC timestamp, or empty when never updated."},
			{Name: "last_error", Kind: KindString, Required: true, Description: "Last source error, or empty when clear."},
			{Name: "file_size", Kind: KindInt, Required: true}, {Name: "read_only", Kind: KindBool, Description: "Present for the built-in source."},
		}},
		ObjectType{Name: "AdminBlocklistSummary", Description: "Blocklist settings, aggregate counts, and source status.", Fields: []Field{
			{Name: "enabled", Kind: KindBool, Required: true}, {Name: "auto_update", Kind: KindBool, Required: true},
			{Name: "action", Kind: KindString, Required: true}, {Name: "reject_message", Kind: KindString, Required: true},
			{Name: "log_blocked", Kind: KindBool, Required: true}, {Name: "total_sources", Kind: KindInt, Required: true},
			{Name: "active_sources", Kind: KindInt, Required: true}, {Name: "total_rules", Kind: KindInt, Required: true},
			{Name: "last_updated", Kind: KindString, Required: true}, {Name: "blocked_today", Kind: KindInt, Required: true},
			{Name: "sources", Kind: KindObject, Ref: "AdminBlocklistSource", List: true, Required: true},
		}},
		ObjectType{Name: "AdminBlocklistStats", Description: "Aggregate counts for the active blocklist state.", Fields: []Field{
			{Name: "enabled", Kind: KindBool, Required: true}, {Name: "total_sources", Kind: KindInt, Required: true},
			{Name: "active_sources", Kind: KindInt, Required: true}, {Name: "total_rules", Kind: KindInt, Required: true},
			{Name: "last_updated", Kind: KindString, Required: true}, {Name: "blocked_today", Kind: KindInt, Required: true},
		}},
		ObjectType{Name: "AdminBlocklistSettingsPatch", Description: "Partial update to global blocklist policy.", Input: true, Fields: []Field{
			{Name: "enabled", Kind: KindBool}, {Name: "auto_update", Kind: KindBool}, {Name: "action", Kind: KindString, Description: "reject or drop."},
			{Name: "reject_message", Kind: KindString, Description: "UTF-8 message, at most 512 bytes."}, {Name: "log_blocked", Kind: KindBool},
		}},
		ObjectType{Name: "AdminBlocklistSourceCreate", Description: "Create an HTTPS blocklist source.", Input: true, Fields: []Field{
			{Name: "id", Kind: KindString, Required: true, Description: "Immutable lowercase source identifier."}, {Name: "type", Kind: KindString, Required: true, Description: "ip or domain."},
			{Name: "url", Kind: KindString, Required: true, Description: "HTTPS source URL."}, {Name: "format", Kind: KindString, Description: "auto, plain, cidr, or hosts."}, {Name: "enabled", Kind: KindBool},
		}},
		ObjectType{Name: "AdminBlocklistSourcePatch", Description: "Partial update to a source; its ID is immutable.", Input: true, Fields: []Field{
			{Name: "enabled", Kind: KindBool}, {Name: "type", Kind: KindString}, {Name: "url", Kind: KindString}, {Name: "format", Kind: KindString},
		}},
		ObjectType{Name: "AdminBlocklistUpdateInput", Description: "Optional blocklist refresh controls.", Input: true, Fields: []Field{{Name: "force", Kind: KindBool, Description: "Bypass the hourly refresh throttle only."}}},
		ObjectType{Name: "AdminBlocklistUpdateResult", Description: "Result for one source refresh.", Fields: []Field{
			{Name: "id", Kind: KindString, Required: true}, {Name: "status", Kind: KindString, Required: true}, {Name: "error_code", Kind: KindString},
		}},
		ObjectType{Name: "AdminBlocklistUpdateResponse", Description: "Synchronous refresh results for one or more sources.", Fields: []Field{
			{Name: "started", Kind: KindBool, Required: true}, {Name: "results", Kind: KindObject, Ref: "AdminBlocklistUpdateResult", List: true, Required: true},
		}},
		ObjectType{Name: "AdminBlocklistCheckResponse", Description: "Blocklist match result for one IP address.", Fields: []Field{
			{Name: "ip", Kind: KindString, Required: true}, {Name: "blocked", Kind: KindBool, Required: true},
			{Name: "matched_lists", Kind: KindString, List: true, Required: true}, {Name: "matched_range", Kind: KindString, Required: true},
		}},
		ObjectType{Name: "AdminBlockedIP", Description: "One manually or automatically blocked IP address or CIDR.", Fields: []Field{
			{Name: "ip", Kind: KindString, Required: true}, {Name: "cidr", Kind: KindString}, {Name: "type", Kind: KindString, Required: true},
			{Name: "reason", Kind: KindString, Required: true}, {Name: "blocked_at", Kind: KindTime, Required: true},
			{Name: "expires_at", Kind: KindTime, Nullable: true}, {Name: "offense_count", Kind: KindInt, Required: true},
			{Name: "auto_blocked", Kind: KindBool, Required: true}, {Name: "blocked_by", Kind: KindString},
		}},
		ObjectType{Name: "AdminBlockedIPList", Description: "Current IP block records.", Fields: []Field{{Name: "blocks", Kind: KindObject, Ref: "AdminBlockedIP", List: true, Required: true}}},
		ObjectType{Name: "AdminBlockedIPCreate", Description: "Manually block an address or CIDR.", Input: true, Fields: []Field{
			{Name: "ip", Kind: KindString, Required: true}, {Name: "reason", Kind: KindString, Description: "At most 500 characters; defaults to manual."},
			{Name: "duration", Kind: KindString, Description: "Optional duration from one minute to 365 days, using m, h, or d."},
		}},
		ObjectType{Name: "AdminBlockedIPPatch", Description: "Extend a block or make it permanent; provide exactly one field.", Input: true, Fields: []Field{
			{Name: "extend", Kind: KindString, Description: "Duration from one minute to 365 days, using m, h, or d."}, {Name: "permanent", Kind: KindBool, Description: "Must be true when supplied."},
		}},
		ObjectType{Name: "AdminBlockedIPBulkInput", Description: "Unblock up to 500 addresses or CIDRs.", Input: true, Fields: []Field{
			{Name: "action", Kind: KindString, Required: true, Description: "Must be unblock."}, {Name: "ips", Kind: KindString, List: true, Required: true},
		}},
		ObjectType{Name: "AdminBlockedIPBulkResult", Description: "Bulk unblock result including addresses not currently blocked.", Fields: []Field{
			{Name: "unblocked", Kind: KindInt, Required: true}, {Name: "not_found", Kind: KindString, List: true, Required: true},
		}},
		ObjectType{Name: "AdminCountResult", Description: "Number of records deleted by a purge operation.", Fields: []Field{{Name: "deleted", Kind: KindInt, Required: true}}},
		ObjectType{Name: "AdminAllowlistEntry", Description: "One normalized allowlisted IP or CIDR and its provenance.", Fields: []Field{
			{Name: "id", Kind: KindString, Required: true, Description: "Unpadded base64url of the normalized CIDR."}, {Name: "cidr", Kind: KindString, Required: true},
			{Name: "description", Kind: KindString}, {Name: "added_at", Kind: KindTime, Required: true}, {Name: "added_by", Kind: KindString, Required: true},
		}},
		ObjectType{Name: "AdminAllowlist", Description: "Current allowlist entries.", Fields: []Field{{Name: "entries", Kind: KindObject, Ref: "AdminAllowlistEntry", List: true, Required: true}}},
		ObjectType{Name: "AdminAllowlistCreate", Description: "Add an IP address or CIDR to the allowlist.", Input: true, Fields: []Field{{Name: "cidr", Kind: KindString, Required: true}, {Name: "description", Kind: KindString}}},
		ObjectType{Name: "AdminAllowlistMatchedEntry", Description: "The matched allowlist entry without its list-only stable ID.", Fields: []Field{
			{Name: "cidr", Kind: KindString, Required: true}, {Name: "description", Kind: KindString}, {Name: "added_at", Kind: KindTime, Required: true}, {Name: "added_by", Kind: KindString, Required: true},
		}},
		ObjectType{Name: "AdminAllowlistCheck", Description: "Allowlist match result for one IP address.", Fields: []Field{
			{Name: "ip", Kind: KindString, Required: true}, {Name: "allowlisted", Kind: KindBool, Required: true},
			{Name: "entry", Kind: KindObject, Ref: "AdminAllowlistMatchedEntry", Required: true, Nullable: true},
		}},
		ObjectType{Name: "AdminDeleteResult", Description: "Whether a configuration entry was deleted.", Fields: []Field{{Name: "deleted", Kind: KindBool, Required: true}}},
		ObjectType{Name: "AdminLockedAccount", Description: "One currently locked user or Server Admin account.", Fields: []Field{
			{Name: "kind", Kind: KindString, Required: true}, {Name: "id", Kind: KindInt, Required: true},
			{Name: "locked_until", Kind: KindTime}, {Name: "permanent", Kind: KindBool, Required: true},
		}},
		ObjectType{Name: "AdminUnlockResult", Description: "Result of unlocking a user or Server Admin account.", Fields: []Field{
			{Name: "kind", Kind: KindString, Required: true}, {Name: "id", Kind: KindInt, Required: true}, {Name: "unlocked", Kind: KindBool, Required: true},
		}},
		ObjectType{Name: "AdminPageContent", Description: "Localized content for one public page.", Fields: []Field{
			{Name: "format", Kind: KindString, Required: true}, {Name: "body", Kind: KindJSON, Required: true, Description: "A string or locale-to-string map."},
		}},
		ObjectType{Name: "AdminPageContentPatch", Description: "Page content update; body is a string or locale-to-string map.", Input: true, Fields: []Field{
			{Name: "format", Kind: KindString, Description: "md, html, or txt; defaults to md."}, {Name: "body", Kind: KindJSON, Required: true},
		}},
		ObjectType{Name: "AdminContactPageSettings", Description: "Public contact form settings, without CAPTCHA secrets.", Fields: []Field{
			{Name: "enabled", Kind: KindBool, Required: true}, {Name: "recipient_email", Kind: KindString, Required: true},
			{Name: "captcha", Kind: KindString, Required: true}, {Name: "success_message", Kind: KindString, Required: true},
		}},
		ObjectType{Name: "AdminContactPagePatch", Description: "Partial update of the contact form's public settings.", Input: true, Fields: []Field{
			{Name: "enabled", Kind: KindBool}, {Name: "recipient_email", Kind: KindString, Description: "An empty value clears the override; a non-empty value must be a valid email address."},
			{Name: "captcha", Kind: KindString}, {Name: "success_message", Kind: KindString},
		}},
		ObjectType{Name: "AdminHelpPageSettings", Description: "Project-specific MCP help content.", Fields: []Field{{Name: "mcp", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminHelpPagePatch", Description: "Replace the project-specific MCP help content.", Input: true, Fields: []Field{{Name: "mcp", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminPages", Description: "Public page overrides and page-specific settings.", Fields: []Field{
			{Name: "content", Kind: KindJSON, Required: true, Description: "Map of page names to AdminPageContent values."},
			{Name: "contact", Kind: KindObject, Ref: "AdminContactPageSettings", Required: true},
			{Name: "help", Kind: KindObject, Ref: "AdminHelpPageSettings", Required: true},
		}},
		ObjectType{Name: "AdminPagePreviewInput", Description: "Content to render without saving it.", Input: true, Fields: []Field{
			{Name: "format", Kind: KindString, Description: "md, html, or txt; help is always Markdown."}, {Name: "body", Kind: KindString},
		}},
		ObjectType{Name: "AdminPagePreview", Description: "Sanitized HTML preview of submitted page content.", Fields: []Field{{Name: "html", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminPageResetResult", Description: "Whether the page override was reset to its default.", Fields: []Field{{Name: "reset", Kind: KindBool, Required: true}}},
		ObjectType{Name: "AdminBackupFile", Description: "Metadata for one verified backup archive.", Fields: []Field{
			{Name: "filename", Kind: KindString, Required: true}, {Name: "size_bytes", Kind: KindInt, Required: true},
			{Name: "created_at", Kind: KindTime, Required: true}, {Name: "encrypted", Kind: KindBool, Required: true},
		}},
		ObjectType{Name: "AdminBackupList", Description: "Recognized backup archives, newest first.", Fields: []Field{{Name: "backups", Kind: KindObject, Ref: "AdminBackupFile", List: true, Required: true}}},
		ObjectType{Name: "AdminBackupCreateInput", Description: "Create and verify a manual backup archive.", Input: true, Fields: []Field{
			{Name: "filename", Kind: KindString}, {Name: "password", Kind: KindString, Description: "Optional archive encryption password; never returned."},
			{Name: "include_ssl", Kind: KindBool}, {Name: "include_data", Kind: KindBool},
		}},
		ObjectType{Name: "AdminBackupCreateResult", Description: "Metadata for the newly created archive.", Fields: []Field{{Name: "backup", Kind: KindObject, Ref: "AdminBackupFile", Required: true}}},
		ObjectType{Name: "AdminBackupDeleteResult", Description: "Whether the archive was deleted.", Fields: []Field{{Name: "deleted", Kind: KindBool, Required: true}}},
		ObjectType{Name: "AdminBackupRestoreInput", Description: "Verify and restore an archive, then restart the server.", Input: true, Fields: []Field{
			{Name: "backup_file", Kind: KindString, Required: true}, {Name: "password", Kind: KindString, Description: "Archive password when encrypted; never returned."},
			{Name: "scheduled_backup_password", Kind: KindString, Description: "New scheduled-backup password required for encrypted archives; never returned."},
			{Name: "confirm", Kind: KindString, Required: true, Description: "Must be RESTORE."},
		}},
		ObjectType{Name: "AdminBackupRestoreResult", Description: "Accepted restore and restart status.", Fields: []Field{
			{Name: "restored", Kind: KindBool, Required: true}, {Name: "backup_file", Kind: KindString, Required: true}, {Name: "restart_required", Kind: KindBool, Required: true},
		}},
		ObjectType{Name: "AdminBackupTestInput", Description: "Test one named archive or the default restore set.", Input: true, Fields: []Field{
			{Name: "backup_file", Kind: KindString, Description: "Omit to test the default set; a name tests only that archive and its base."},
			{Name: "password", Kind: KindString, Description: "One password for encrypted archives in this test run; never returned."},
		}},
		ObjectType{Name: "AdminBackupTestResult", Description: "Verification result for a named archive or the default archive set.", Fields: []Field{
			{Name: "backup_file", Kind: KindString}, {Name: "result", Kind: KindString}, {Name: "report", Kind: KindJSON},
			{Name: "failed_check", Kind: KindString}, {Name: "backups", Kind: KindJSON},
		}},
		ObjectType{Name: "AdminBackupRetention", Description: "Backup retention policy.", Fields: []Field{
			{Name: "max_backups", Kind: KindInt, Required: true}, {Name: "keep_weekly", Kind: KindInt, Required: true},
			{Name: "keep_monthly", Kind: KindInt, Required: true}, {Name: "keep_yearly", Kind: KindInt, Required: true},
			{Name: "max_total_size", Kind: KindString, Required: true},
		}},
		ObjectType{Name: "AdminBackupEncryption", Description: "Read-only backup encryption status; no credential is returned.", Fields: []Field{{Name: "enabled", Kind: KindBool, Required: true}}},
		ObjectType{Name: "AdminBackupPolicy", Description: "Scheduled backup settings.", Fields: []Field{
			{Name: "enabled", Kind: KindBool, Required: true}, {Name: "hourly_enabled", Kind: KindBool, Required: true},
			{Name: "schedule", Kind: KindString, Required: true}, {Name: "retention", Kind: KindObject, Ref: "AdminBackupRetention", Required: true},
			{Name: "encryption", Kind: KindObject, Ref: "AdminBackupEncryption", Required: true},
		}},
		ObjectType{Name: "AdminBackupSettings", Description: "Current backup settings.", Fields: []Field{
			{Name: "backup", Kind: KindObject, Ref: "AdminBackupPolicy", Required: true},
		}},
		ObjectType{Name: "AdminBackupSettingsResponse", Description: "Backup settings envelope.", Fields: []Field{{Name: "settings", Kind: KindObject, Ref: "AdminBackupSettings", Required: true}}},
		ObjectType{Name: "AdminBackupRetentionPatch", Description: "Partial backup retention update.", Input: true, Fields: []Field{
			{Name: "max_backups", Kind: KindInt}, {Name: "keep_weekly", Kind: KindInt}, {Name: "keep_monthly", Kind: KindInt},
			{Name: "keep_yearly", Kind: KindInt}, {Name: "max_total_size", Kind: KindString},
		}},
		ObjectType{Name: "AdminBackupPolicyPatch", Description: "Partial scheduled backup update.", Input: true, Fields: []Field{
			{Name: "enabled", Kind: KindBool}, {Name: "hourly_enabled", Kind: KindBool}, {Name: "schedule", Kind: KindString},
			{Name: "retention", Kind: KindObject, Ref: "AdminBackupRetentionPatch"},
		}},
		ObjectType{Name: "AdminBackupSettingsPatch", Description: "Partial backup settings update.", Input: true, Fields: []Field{
			{Name: "backup", Kind: KindObject, Ref: "AdminBackupPolicyPatch"},
		}},
		ObjectType{Name: "AdminBrandingSettings", Description: "Public brand identity values returned by the admin API.", Fields: []Field{
			{Name: "title", Kind: KindString, Required: true},
			{Name: "tagline", Kind: KindJSON, Required: true, Description: "A string or locale-to-string map."},
			{Name: "description", Kind: KindJSON, Required: true, Description: "A string or locale-to-string map."},
			{Name: "favicon", Kind: KindString, Required: true}, {Name: "logo", Kind: KindString, Required: true},
		}},
		ObjectType{Name: "AdminBrandingResponse", Description: "Branding, SEO, and UI configuration returned by the admin API.", Fields: []Field{
			{Name: "branding", Kind: KindObject, Ref: "AdminBrandingSettings", Required: true},
			{Name: "seo", Kind: KindJSON, Required: true, Description: "SEO configuration object."},
			{Name: "web", Kind: KindJSON, Required: true, Description: "Web UI configuration object."},
		}},
		ObjectType{Name: "AdminBrandingPatch", Description: "Partial public branding and SEO update. Unknown fields are rejected.", Input: true, Fields: []Field{
			{Name: "branding", Kind: KindJSON, Description: "Partial title, tagline, description, favicon, logo, theme, and accent values."},
			{Name: "seo", Kind: KindJSON, Description: "Partial SEO metadata and social preview values."},
		}},
		ObjectType{Name: "AdminURLSettingsServer", Description: "URL settings. Only public_origin is writable.", Fields: []Field{
			{Name: "public_origin", Kind: KindString, Required: true},
		}},
		ObjectType{Name: "AdminURLSettingsPatchInput", Description: "URL settings update. Only public_origin is writable.", Input: true, Fields: []Field{
			{Name: "server", Kind: KindObject, Ref: "AdminURLSettingsServer", Required: true},
		}},
		ObjectType{Name: "AdminURLSettingsEnvelope", Description: "Settings portion of the URL settings response.", Fields: []Field{{Name: "server", Kind: KindObject, Ref: "AdminURLSettingsServer", Required: true}}},
		ObjectType{Name: "AdminURLSettings", Description: "Public origin and readonly inferred public origins.", Fields: []Field{
			{Name: "settings", Kind: KindObject, Ref: "AdminURLSettingsEnvelope", Required: true},
			{Name: "detected_domains", Kind: KindString, List: true, Required: true, Description: "Readonly domains detected from DOMAIN and trusted proxy requests."},
			{Name: "inferred_wildcard", Kind: KindString, Required: true, Description: "Readonly wildcard inferred from detected domains."},
		}},
	)
	includeRegularUsers := len(regularUsers) > 0 && regularUsers[0]
	includeOrganizations := includeRegularUsers && len(regularUsers) > 1 && regularUsers[1]
	if includeRegularUsers {
		types = append(types,
			ObjectType{Name: "AdminCreateUserInput", Description: "Regular-user account fields selected by a Server Admin.", Input: true, Fields: []Field{{Name: "username", Kind: KindString, Required: true}, {Name: "email", Kind: KindString, Required: true}, {Name: "role", Kind: KindString, Description: "admin, moderator, or user; defaults to user."}}},
			ObjectType{Name: "AdminCreatedUser", Description: "New pending user and one-time activation delivery result.", Fields: []Field{{Name: "id", Kind: KindInt, Required: true}, {Name: "username", Kind: KindString, Required: true}, {Name: "email", Kind: KindString, Required: true}, {Name: "status", Kind: KindString, Required: true}, {Name: "activation_url", Kind: KindString}, {Name: "delivery", Kind: KindString, Required: true}}},
			ObjectType{Name: "AdminUserListItem", Description: "One masked Regular User account in the admin listing.", Fields: []Field{{Name: "id", Kind: KindInt, Required: true}, {Name: "username", Kind: KindString, Required: true}, {Name: "email", Kind: KindString, Required: true}, {Name: "role", Kind: KindString, Required: true}, {Name: "status", Kind: KindString, Required: true}}},
		)
	}
	if includeRegularUsers {
		types = append(types,
			ObjectType{Name: "AdminCustomDomain", Description: "Safe custom-domain metadata; provider credentials and certificate keys are excluded.", Fields: []Field{
				{Name: "id", Kind: KindInt, Required: true}, {Name: "owner_type", Kind: KindString, Required: true},
				{Name: "owner_id", Kind: KindInt, Required: true}, {Name: "org_id", Kind: KindInt, Required: true},
				{Name: "domain", Kind: KindString, Required: true}, {Name: "purpose", Kind: KindString, Required: true},
				{Name: "verification_status", Kind: KindString, Required: true}, {Name: "status", Kind: KindString, Required: true},
				{Name: "ssl_enabled", Kind: KindBool, Required: true}, {Name: "ssl_status", Kind: KindString, Required: true},
				{Name: "ssl_expires_at", Kind: KindTime}, {Name: "suspend_reason", Kind: KindString},
			}},
			ObjectType{Name: "AdminDomainAudit", Description: "One custom-domain audit event.", Fields: []Field{
				{Name: "id", Kind: KindInt, Required: true}, {Name: "domain_id", Kind: KindInt, Required: true},
				{Name: "action", Kind: KindString, Required: true}, {Name: "actor_type", Kind: KindString, Required: true},
				{Name: "actor_id", Kind: KindInt}, {Name: "details", Kind: KindString, Required: true},
				{Name: "created_at", Kind: KindTime, Required: true},
			}},
			ObjectType{Name: "AdminCustomDomainDetail", Description: "One custom domain and its recent audit events.", Fields: []Field{
				{Name: "domain", Kind: KindObject, Ref: "AdminCustomDomain", Required: true},
				{Name: "audit", Kind: KindObject, Ref: "AdminDomainAudit", List: true, Required: true},
			}},
			ObjectType{Name: "AdminCustomDomainResult", Description: "A single domain returned by an administrator operation.", Fields: []Field{{Name: "domain", Kind: KindObject, Ref: "AdminCustomDomain", Required: true}}},
			ObjectType{Name: "AdminCustomDomainDeleteInput", Description: "Typed confirmation for force-deleting a domain.", Input: true, Fields: []Field{{Name: "confirm", Kind: KindString, Required: true}}},
			ObjectType{Name: "AdminCustomDomainSuspendInput", Description: "Optional reason for suspending a custom domain.", Input: true, Fields: []Field{{Name: "reason", Kind: KindString}}},
			ObjectType{Name: "AdminCustomDomainActionResult", Description: "Result of an administrator custom-domain action.", Fields: []Field{{Name: "removed", Kind: KindBool}, {Name: "suspended", Kind: KindBool}}},
		)
	}
	types = append(types,
		ObjectType{Name: "AdminWebSettings", Description: "Web settings and read-only well-known file status.", Fields: []Field{{Name: "web", Kind: KindJSON, Required: true}, {Name: "healthz", Kind: KindJSON, Required: true}, {Name: "well_known", Kind: KindJSON, Required: true}}},
		ObjectType{Name: "AdminRobotsSettings", Description: "Crawler allow and deny path lists.", Fields: []Field{{Name: "allow", Kind: KindString, List: true, Required: true}, {Name: "deny", Kind: KindString, List: true, Required: true}}},
		ObjectType{Name: "AdminWebSecuritySettings", Description: "RFC 9116 security.txt publication inputs.", Fields: []Field{{Name: "contact", Kind: KindString, List: true, Required: true}, {Name: "expires", Kind: KindString, Required: true}, {Name: "keyservers", Kind: KindString, List: true, Required: true}}},
		ObjectType{Name: "AdminWellKnownPreview", Description: "Rendered public well-known document preview.", Fields: []Field{{Name: "path", Kind: KindString, Required: true}, {Name: "content_type", Kind: KindString, Required: true}, {Name: "body", Kind: KindString, Required: true}, {Name: "source", Kind: KindString, Required: true}, {Name: "status", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminRobotsPatch", Description: "Partial robots.txt allow and deny path lists.", Input: true, Fields: []Field{{Name: "allow", Kind: KindString, List: true}, {Name: "deny", Kind: KindString, List: true}}},
		ObjectType{Name: "AdminWebSecurityPatch", Description: "Partial security.txt publication inputs.", Input: true, Fields: []Field{{Name: "contact", Kind: KindString, List: true}, {Name: "expires", Kind: KindString}, {Name: "keyservers", Kind: KindString, List: true}}},
		ObjectType{Name: "AdminWebPatch", Description: "Partial web settings update using canonical nested config keys.", Input: true, Fields: []Field{{Name: "web", Kind: KindJSON}, {Name: "healthz", Kind: KindJSON}}},
		ObjectType{Name: "AdminDNSDnstapSettings", Description: "Opt-in local dnstap export settings.", Fields: []Field{{Name: "enabled", Kind: KindBool, Required: true}, {Name: "socket", Kind: KindString, Required: true}}},
		ObjectType{Name: "AdminDNSDnstapPatch", Description: "Partial dnstap settings update.", Input: true, Fields: []Field{{Name: "enabled", Kind: KindBool}, {Name: "socket", Kind: KindString}}},
		ObjectType{Name: "AdminSchedulerTask", Description: "One scheduled task and its current execution state.", Fields: []Field{{Name: "id", Kind: KindString, Required: true}, {Name: "name", Kind: KindString, Required: true}, {Name: "description", Kind: KindString, Required: true}, {Name: "schedule", Kind: KindString, Required: true}, {Name: "enabled", Kind: KindBool, Required: true}, {Name: "running", Kind: KindBool, Required: true}, {Name: "last_run_at", Kind: KindTime, Nullable: true}, {Name: "last_status", Kind: KindString, Required: true}, {Name: "next_run_at", Kind: KindTime, Nullable: true}}},
		ObjectType{Name: "AdminSchedulerRun", Description: "One scheduled task execution record.", Fields: []Field{{Name: "task_name", Kind: KindString, Required: true}, {Name: "node_id", Kind: KindString, Required: true}, {Name: "status", Kind: KindString, Required: true}, {Name: "message", Kind: KindString, Required: true}, {Name: "duration_ms", Kind: KindInt, Required: true}, {Name: "started_at", Kind: KindTime, Required: true}, {Name: "finished_at", Kind: KindTime, Nullable: true}}},
		ObjectType{Name: "AdminSchedulerPatch", Description: "Update one task schedule.", Input: true, Fields: []Field{{Name: "schedule", Kind: KindString, Required: true}}},
	)
	for _, t := range types {
		if err := r.RegisterType(t); err != nil {
			return err
		}
	}

	ops := []Operation{
		{ID: "admin.scheduler.list", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/scheduler", Summary: "List scheduled tasks", Description: "Lists registered scheduler tasks and their current state.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminSchedulerTask", ResponseList: true},
		{ID: "admin.scheduler.get", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/scheduler/{id}", Summary: "Get scheduled task", Description: "Returns one registered task and its current state.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminSchedulerTask"},
		{ID: "admin.scheduler.patch", Method: "PATCH", Scope: ScopeAPI, Path: "/server/{admin_path}/scheduler/{id}", Summary: "Update scheduled task", Description: "Updates one task schedule.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminSchedulerPatch", ResponseKind: KindObject, ResponseType: "AdminSchedulerTask"},
		{ID: "admin.scheduler.run", Method: "POST", Scope: ScopeAPI, Path: "/server/{admin_path}/scheduler/{id}/run", Summary: "Run scheduled task", Description: "Starts one task immediately and returns without waiting for completion.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminSchedulerTask"},
		{ID: "admin.scheduler.enable", Method: "POST", Scope: ScopeAPI, Path: "/server/{admin_path}/scheduler/{id}/enable", Summary: "Enable scheduled task", Description: "Enables one task.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminSchedulerTask"},
		{ID: "admin.scheduler.disable", Method: "POST", Scope: ScopeAPI, Path: "/server/{admin_path}/scheduler/{id}/disable", Summary: "Disable scheduled task", Description: "Disables one task.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminSchedulerTask"},
		{ID: "admin.scheduler.history", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/scheduler/{id}/history", Summary: "Get scheduled task history", Description: "Returns newest-first execution history with page and limit pagination.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}, {Name: "page", In: ParamQuery, Kind: KindInt, Description: "One-based page number; defaults to 1."}, {Name: "limit", In: ParamQuery, Kind: KindInt, Description: "Page size from 1 to 100; defaults to 50."}}, ResponseKind: KindObject, ResponseType: "AdminSchedulerRun", ResponseList: true, Paginated: true},
		{ID: "admin.dns.dnstap.get", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/dns/dnstap", Summary: "Read DNS dnstap settings", Description: "Returns the opt-in local DNS dnstap exporter state and socket basename.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminDNSDnstapSettings"},
		{ID: "admin.dns.dnstap.patch", Method: "PATCH", Scope: ScopeAPI, Path: "/server/{admin_path}/dns/dnstap", Summary: "Update DNS dnstap settings", Description: "Updates the opt-in local DNS dnstap exporter and safely applies it without restarting DNS listeners.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminDNSDnstapPatch", ResponseKind: KindObject, ResponseType: "AdminDNSDnstapSettings"},
		{ID: "admin.web.read", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/web", Summary: "Read web settings", Description: "Returns CORS, Clear-Site-Data and root health settings with read-only well-known status.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminWebSettings"},
		{ID: "admin.web.patch", Method: "PATCH", Scope: ScopeAPI, Path: "/server/{admin_path}/web", Summary: "Update web settings", Description: "Updates one or more web CORS, Clear-Site-Data or root health settings.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminWebPatch", ResponseKind: KindObject, ResponseType: "AdminWebSettings"},
		{ID: "admin.web.robots.read", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/web/robots", Summary: "Read robots.txt settings", Description: "Returns crawler allow and deny paths.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminRobotsSettings"},
		{ID: "admin.web.robots.patch", Method: "PATCH", Scope: ScopeAPI, Path: "/server/{admin_path}/web/robots", Summary: "Update robots.txt settings", Description: "Replaces supplied allow or deny path lists after validation.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminRobotsPatch", ResponseKind: KindObject, ResponseType: "AdminRobotsSettings"},
		{ID: "admin.web.robots.preview", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/web/robots/preview", Summary: "Preview robots.txt", Description: "Returns the generated robots.txt preview.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindJSON},
		{ID: "admin.web.security.read", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/web/security", Summary: "Read security.txt settings", Description: "Returns configured security contact, expiry and keyservers.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminWebSecuritySettings"},
		{ID: "admin.web.security.patch", Method: "PATCH", Scope: ScopeAPI, Path: "/server/{admin_path}/web/security", Summary: "Update security.txt settings", Description: "Updates the security.txt contact, expiry or keyservers.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminWebSecurityPatch", ResponseKind: KindObject, ResponseType: "AdminWebSecuritySettings"},
		{ID: "admin.web.security.preview", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/web/security/preview", Summary: "Preview security.txt", Description: "Returns the rendered security.txt preview.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminWellKnownPreview"},
		{ID: "admin.web.well_known.read", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/web/well-known", Summary: "Read well-known status", Description: "Returns supported well-known entries and their source and status.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindJSON},
		{ID: "admin.web.well_known.preview", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/web/well-known/preview/{name}", Summary: "Preview a well-known document", Description: "Returns the rendered body and metadata for a supported well-known document.", Tag: "admin", Auth: AuthBearer, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "name", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminWellKnownPreview"},
		{
			ID: "admin.boot_assets.list", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/boot-assets", Summary: "List PXE boot assets",
			Description: "Returns paged asset metadata without storage paths or complete import URLs.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "limit", In: ParamQuery, Kind: KindInt, Description: "Page size from 1 to 200."}, {Name: "offset", In: ParamQuery, Kind: KindInt, Description: "Number of assets to skip."}},
			ResponseKind: KindObject, ResponseType: "AdminBootAssetList",
		},
		{
			ID: "admin.boot_assets.upload", Method: "POST", Scope: ScopeAPI,
			Class: "upload",
			Path:  "/server/{admin_path}/boot-assets", Summary: "Upload a PXE boot asset",
			Description: "Stores a bounded multipart file, optionally verifying its SHA-256 digest.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", SuccessStatus: http.StatusCreated,
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminBootAssetUploadInput", RequestContentType: "multipart/form-data",
			ResponseKind: KindObject, ResponseType: "AdminBootAsset",
		},
		{
			ID: "admin.boot_assets.import", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/boot-assets/import", Summary: "Import a PXE boot asset",
			Description: "Fetches a public HTTP(S) URL with a required byte limit and optional SHA-256 digest.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", SuccessStatus: http.StatusCreated,
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminBootAssetImportInput",
			ResponseKind: KindObject, ResponseType: "AdminBootAsset",
		},
		{
			ID: "admin.boot_assets.content", Method: "GET", Scope: ScopeAPI,
			Class: "download",
			Path:  "/server/{admin_path}/boot-assets/{asset_id}/content", Summary: "Download a published PXE asset for cluster replication",
			Description: "Streams one published, verified asset to an authenticated Server Admin without exposing its storage key.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "asset_id", In: ParamPath, Kind: KindInt, Required: true}},
			ResponseKind: KindString, ResponseContentType: "application/octet-stream", Binary: "application/octet-stream",
		},
		{
			ID: "admin.boot_assets.read", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/boot-assets/{asset_id}", Summary: "Read PXE boot asset metadata",
			Description: "Returns safe asset metadata without its internal storage key.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "asset_id", In: ParamPath, Kind: KindInt, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBootAsset",
		},
		{
			ID: "admin.boot_assets.delete", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/boot-assets/{asset_id}", Summary: "Revoke a PXE boot asset",
			Description: "Revokes and removes an asset after checking profile references.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "asset_id", In: ParamPath, Kind: KindInt, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBootAssetDeleteResult",
		},
		{
			ID: "admin.i2p.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/i2p", Summary: "Read I2P provider settings and status",
			Description: "Returns the runtime provider state and the editable enabled, binary, and SAM address settings.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminI2PGet",
		},
		{
			ID: "admin.i2p.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/i2p", Summary: "Update I2P provider settings",
			Description: "Validates and persists the supplied settings, then applies them to the running provider.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminI2PSettingsPatch",
			ResponseKind: KindObject, ResponseType: "AdminI2PActionResult",
		},
		{
			ID: "admin.i2p.validate", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/i2p/validate", Summary: "Validate I2P settings",
			Description: "Validates supplied I2P settings without saving or applying them.", Tag: "admin", Auth: AuthBearer,
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminI2PSettingsPatch",
			ResponseKind: KindObject, ResponseType: "AdminI2PValidationResult",
		},
		{
			ID: "admin.i2p.restart", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/i2p/restart", Summary: "Restart the I2P provider",
			Description: "Restarts the enabled I2P provider and rebinds its backend listener.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminI2PActionResult",
		},
		{
			ID: "admin.i2p.regenerate", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/i2p/regenerate", Summary: "Regenerate the I2P destination",
			Description: "Replaces the persistent destination key and restarts the eepsite, invalidating the prior address.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminI2PActionResult",
		},
		{
			ID: "admin.tftp.access.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/tftp/access", Summary: "Read TFTP access policy",
			Description: "Returns the TFTP-only source mode and allowlist.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminTFTPAccessPolicy",
		},
		{
			ID: "admin.tftp.access.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/tftp/access", Summary: "Update TFTP access policy",
			Description: "Sets all, private, or a custom TFTP-only source allowlist; HTTP(S) boot access is unaffected.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminTFTPAccessPatch",
			ResponseKind: KindObject, ResponseType: "AdminTFTPAccessPolicy",
		},
		{
			ID: "admin.dns.conditional_forwarders.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/dns/conditional-forwards", Summary: "List conditional DNS forwarding rules",
			Description: "Returns enabled and disabled subnet, domain, TLD, and regex rules with their upstream pairs.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminDNSConditionalForwarders",
		},
		{
			ID: "admin.dns.conditional_forwarders.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/dns/conditional-forwards", Summary: "Replace conditional DNS forwarding rules",
			Description: "Validates and atomically replaces the complete rule set, then applies it to the running resolver.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminDNSConditionalForwardersPatch",
			ResponseKind: KindObject, ResponseType: "AdminDNSConditionalForwarders",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge},
		},
		{
			ID: "admin.dns.client_groups.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/dns/client-groups", Summary: "List DNS client-group forwarding overrides",
			Description: "Returns enabled and disabled credential/IP/subnet client groups with their upstream pairs.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminDNSClientGroups",
		},
		{
			ID: "admin.dns.client_groups.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/dns/client-groups", Summary: "Replace DNS client-group forwarding overrides",
			Description: "Validates and atomically replaces credential/IP/subnet client groups, then applies them to the running resolver. Credential matches precede exact IP and the most-specific subnet; client-group pairs precede conditional and default forwarding.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminDNSClientGroupsPatch",
			ResponseKind: KindObject, ResponseType: "AdminDNSClientGroups",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge},
		},
		{
			ID: "admin.dns.client_credentials.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/dns/client-credentials", Summary: "List DNS client credential metadata",
			Description: "Returns safe credential metadata and group assignments. Digests, secrets, and certificate fingerprints are never returned.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminDNSClientCredentials",
		},
		{
			ID: "admin.dns.client_credentials.post", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/dns/client-credentials", Summary: "Create DNS client credentials",
			Description: "Creates optional DoH Bearer and DoT certificate authentication. A generated DoH secret is returned once; only its SHA-256 digest is stored.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminDNSClientCredentialCreate", ResponseKind: KindObject, ResponseType: "AdminDNSClientCredentialCreated",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusRequestEntityTooLarge},
		},
		{
			ID: "admin.dns.client_credentials.rotate", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/dns/client-credentials/{credential_id}/rotate", Summary: "Rotate DNS client DoH secret",
			Description: "Replaces the DoH secret immediately while retaining the DoT certificate identity; returns the new secret once.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "credential_id", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminDNSClientCredentialRotated",
			ErrorStatuses: []int{http.StatusNotFound},
		},
		{
			ID: "admin.dns.client_credentials.delete", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/dns/client-credentials/{credential_id}", Summary: "Revoke DNS client credentials",
			Description: "Revokes the DoH token and DoT certificate identity and removes client-group references atomically.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "credential_id", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminDNSClientCredentialRevoked",
		},
		{
			ID: "admin.updates.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/updates", Summary: "Read server update settings",
			Description: "Returns the current server version, effective update channel, staged release, pending state, and configured update settings.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminUpdateStatus",
		},
		{
			ID: "admin.updates.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/updates", Summary: "Update server update settings",
			Description: "Updates supplied release channel, installation, deferral, and minimum-version settings.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType:  "AdminUpdateSettingsPatchInput",
			ResponseKind: KindObject, ResponseType: "AdminUpdateSettingsResponse",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge},
		},
		{
			ID: "admin.updates.check", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/updates/check", Summary: "Check for server updates",
			Description: "Checks the configured release channel and reports the current and latest eligible versions.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminUpdateCheckResult",
			ErrorStatuses: []int{http.StatusBadGateway, http.StatusServiceUnavailable},
		},
		{
			ID: "admin.updates.apply", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/updates/apply", Summary: "Apply a server update",
			Description: "Stages or applies the eligible release and restarts when required. Returns NOT_ELEVATED with a manual command only when neither elevated nor owner-writable installation is available.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminUpdateApplyResult",
			ErrorStatuses: []int{http.StatusConflict, http.StatusBadGateway, http.StatusServiceUnavailable},
		},
		{
			ID: "admin.blocklists.list", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/blocklists", Summary: "List server blocklist sources",
			Description: "Returns configured blocklist policy, aggregate counts, and source status without exposing local file paths.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBlocklistSummary",
		},
		{
			ID: "admin.blocklists.stats", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/blocklists/stats", Summary: "Read server blocklist statistics",
			Description: "Returns aggregate blocklist source and blocking counts.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBlocklistStats",
		},
		{
			ID: "admin.blocklists.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/blocklists", Summary: "Update server blocklist settings",
			Description: "Applies supplied global policy fields and returns the current blocklist summary.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBlocklistSettingsPatch", ResponseKind: KindObject, ResponseType: "AdminBlocklistSummary",
			ErrorStatuses: []int{http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.blocklists.sources.create", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/blocklists/sources", Summary: "Add a blocklist source",
			Description: "Creates a validated HTTPS source without fetching it and returns the source using its canonical ID.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBlocklistSourceCreate", ResponseKind: KindObject, ResponseType: "AdminBlocklistSource", SuccessStatus: http.StatusCreated,
			ErrorStatuses: []int{http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
		},
		{
			ID: "admin.blocklists.sources.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/blocklists/sources/{id}", Summary: "Update a blocklist source",
			Description: "Applies supplied source fields after validation; source ID is immutable.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBlocklistSourcePatch", ResponseKind: KindObject, ResponseType: "AdminBlocklistSource",
			ErrorStatuses: []int{http.StatusConflict, http.StatusNotFound, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
		},
		{
			ID: "admin.blocklists.sources.delete", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/blocklists/sources/{id}", Summary: "Remove a blocklist source",
			Description: "Removes the source configuration while retaining its last good cache data.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindJSON, SuccessStatus: http.StatusNoContent, ResponseBodyless: true,
			ErrorStatuses: []int{http.StatusConflict, http.StatusNotFound, http.StatusServiceUnavailable},
		},
		{
			ID: "admin.blocklists.update", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/blocklists/update", Summary: "Update enabled blocklist sources",
			Description: "Refreshes all enabled sources synchronously and returns per-source success or sanitized error codes.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBlocklistUpdateInput", ResponseKind: KindObject, ResponseType: "AdminBlocklistUpdateResponse",
			ErrorStatuses: []int{http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusServiceUnavailable},
		},
		{
			ID: "admin.blocklists.update_source", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/blocklists/update/{id}", Summary: "Update one blocklist source",
			Description: "Refreshes one enabled source synchronously and returns its result.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBlocklistUpdateInput", ResponseKind: KindObject, ResponseType: "AdminBlocklistUpdateResponse",
			ErrorStatuses: []int{http.StatusConflict, http.StatusNotFound, http.StatusRequestEntityTooLarge, http.StatusServiceUnavailable},
		},
		{
			ID: "admin.blocklists.check", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/blocklists/check/{ip}", Summary: "Check an IP against server blocklists",
			Description: "Returns whether the normalized IP matches a currently active blocklist range.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "ip", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBlocklistCheckResponse",
		},
		{
			ID: "admin.security.blocked_ips.list", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/blocked-ips", Summary: "List blocked IP addresses",
			Description: "Returns active manual and automatic IP/CIDR blocks.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBlockedIPList",
		},
		{
			ID: "admin.security.blocked_ips.create", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/blocked-ips", Summary: "Block an IP address or CIDR",
			Description: "Creates a manual temporary or permanent block and returns the normalized record.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBlockedIPCreate", ResponseKind: KindObject, ResponseType: "AdminBlockedIP", SuccessStatus: http.StatusCreated,
			ErrorStatuses: []int{http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.security.blocked_ips.read", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/blocked-ips/{ip}", Summary: "Read a blocked IP address or CIDR",
			Description: "Reads one block; CIDR path segments encode slash as underscore.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "ip", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBlockedIP",
		},
		{
			ID: "admin.security.blocked_ips.update", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/blocked-ips/{ip}", Summary: "Extend or make a block permanent",
			Description: "Accepts exactly one of extend or permanent=true and returns the updated block.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "ip", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBlockedIPPatch", ResponseKind: KindObject, ResponseType: "AdminBlockedIP",
			ErrorStatuses: []int{http.StatusNotFound, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.security.blocked_ips.delete", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/blocked-ips/{ip}", Summary: "Unblock an IP address or CIDR",
			Description: "Removes the active block and records its release in history.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "ip", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindJSON, SuccessStatus: http.StatusNoContent, ResponseBodyless: true,
			ErrorStatuses: []int{http.StatusNotFound},
		},
		{
			ID: "admin.security.blocked_ips.bulk", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/blocked-ips/bulk", Summary: "Unblock multiple IP addresses or CIDRs",
			Description: "Unblocks 1–500 entries and reports entries that were not active without failing the batch.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBlockedIPBulkInput", ResponseKind: KindObject, ResponseType: "AdminBlockedIPBulkResult",
			ErrorStatuses: []int{http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.security.blocked_ips.export", Method: "GET", Scope: ScopeAPI,
			Class: "download",
			Path:  "/server/{admin_path}/security/blocked-ips/export", Summary: "Export blocked IP records",
			Description: "Downloads CSV by default or JSON when format=json, with Content-Disposition attachment.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "format", In: ParamQuery, Kind: KindString, Description: "csv (default) or json."}},
			ResponseKind: KindString, ResponseContentType: "text/csv", Binary: "text/csv",
			ErrorStatuses: []int{http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.security.blocked_ips.purge_expired", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/blocked-ips/expired", Summary: "Purge expired IP blocks",
			Description: "Purges only expired blocks and leaves active, permanent, and released history untouched.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminCountResult",
		},
		{
			ID: "admin.security.allowlist.list", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/allowlist", Summary: "List allowlisted IP addresses and CIDRs",
			Description: "Returns entries with stable IDs encoded as unpadded base64url of normalized CIDRs.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminAllowlist",
		},
		{
			ID: "admin.security.allowlist.create", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/allowlist", Summary: "Add an IP address or CIDR to the allowlist",
			Description: "Adds one normalized entry and rejects duplicates with conflict.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminAllowlistCreate", ResponseKind: KindObject, ResponseType: "AdminAllowlistEntry", SuccessStatus: http.StatusCreated,
			ErrorStatuses: []int{http.StatusConflict, http.StatusRequestEntityTooLarge},
		},
		{
			ID: "admin.security.allowlist.delete", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/allowlist/{id}", Summary: "Remove an allowlist entry",
			Description: "Decodes the unpadded base64url ID, normalizes it, and removes the exact matching CIDR.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminDeleteResult", ErrorStatuses: []int{http.StatusNotFound},
		},
		{
			ID: "admin.security.allowlist.check", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/allowlist/check/{ip}", Summary: "Check an IP against the allowlist",
			Description: "Returns whether an address is allowlisted and its matching entry, when present.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "ip", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminAllowlistCheck",
		},
		{
			ID: "admin.security.locked_accounts.list", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/locked-accounts", Summary: "List locked accounts",
			Description: "Lists currently locked regular-user and Server Admin accounts.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "page", In: ParamQuery, Kind: KindInt}, {Name: "limit", In: ParamQuery, Kind: KindInt}},
			ResponseKind: KindObject, ResponseType: "AdminLockedAccount", ResponseList: true, Paginated: true,
		},
		{
			ID: "admin.security.locked_accounts.unlock", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/locked-accounts/{kind}/{id}", Summary: "Unlock an account",
			Description: "Unlocks a user or Server Admin account by decimal database ID.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "kind", In: ParamPath, Kind: KindString, Required: true, Description: "user or admin."}, {Name: "id", In: ParamPath, Kind: KindInt, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminUnlockResult",
			ErrorStatuses: []int{http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.pages.list", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages", Summary: "Read public page settings",
			Description: "Returns public page overrides, contact settings, and project-specific MCP help content without exposing CAPTCHA secrets.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminPages",
		},
		{
			ID: "admin.pages.about.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/about", Summary: "Read About page content",
			Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminPageContent",
		},
		{
			ID: "admin.pages.about.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/about", Summary: "Update About page content",
			Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminPageContentPatch", ResponseKind: KindObject, ResponseType: "AdminPageContent",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.pages.privacy.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/privacy", Summary: "Read Privacy page content",
			Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminPageContent",
		},
		{
			ID: "admin.pages.privacy.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/privacy", Summary: "Update Privacy page content",
			Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminPageContentPatch", ResponseKind: KindObject, ResponseType: "AdminPageContent",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.pages.contact.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/contact", Summary: "Read contact form settings",
			Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminContactPageSettings",
		},
		{
			ID: "admin.pages.contact.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/contact", Summary: "Update contact form settings",
			Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminContactPagePatch", ResponseKind: KindObject, ResponseType: "AdminContactPageSettings",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.pages.help.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/help", Summary: "Read project MCP help content",
			Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminHelpPageSettings",
		},
		{
			ID: "admin.pages.help.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/help", Summary: "Update project MCP help content",
			Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminHelpPagePatch", ResponseKind: KindObject, ResponseType: "AdminHelpPageSettings",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.pages.terms.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/terms", Summary: "Read Terms page content",
			Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminPageContent",
		},
		{
			ID: "admin.pages.terms.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/terms", Summary: "Update Terms page content",
			Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminPageContentPatch", ResponseKind: KindObject, ResponseType: "AdminPageContent",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.pages.reset", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/{page}", Summary: "Reset a public page to its default",
			Description: "Removes the override for about, privacy, terms, or help. Contact settings cannot be reset through this operation.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "page", In: ParamPath, Kind: KindString, Required: true, Description: "about, privacy, terms, or help."}},
			ResponseKind: KindObject, ResponseType: "AdminPageResetResult", ErrorStatuses: []int{http.StatusNotFound},
		},
		{
			ID: "admin.pages.preview", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/pages/{page}/preview", Summary: "Preview public page content",
			Description: "Renders submitted About, Privacy, Terms, or Help content with the page sanitizer without saving it.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "page", In: ParamPath, Kind: KindString, Required: true, Description: "about, privacy, terms, or help."}},
			RequestType: "AdminPagePreviewInput", ResponseKind: KindObject, ResponseType: "AdminPagePreview",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.backups.list", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/backup", Summary: "List backup archives",
			Description: "Returns recognized backup archives newest first, with metadata only.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBackupList",
		},
		{
			ID: "admin.backups.create", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/backup", Summary: "Create a backup archive",
			Description: "Creates and verifies a manual archive; any supplied encryption password is never returned.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBackupCreateInput", ResponseKind: KindObject, ResponseType: "AdminBackupCreateResult",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge},
		},
		{
			ID: "admin.backups.read", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/backup/{id}", Summary: "Read backup archive details",
			Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBackupFile", ErrorStatuses: []int{http.StatusNotFound},
		},
		{
			ID: "admin.backups.delete", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/backup/{id}", Summary: "Delete a backup archive",
			Description: "A full backup required by retained incrementals returns BACKUP_BASE_IN_USE with dependent incremental IDs; it is never cascade-deleted.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBackupDeleteResult",
			ErrorStatuses: []int{http.StatusConflict, http.StatusNotFound},
		},
		{
			ID: "admin.backups.download", Method: "GET", Scope: ScopeAPI,
			Class: "download",
			Path:  "/server/{admin_path}/backup/{id}/download", Summary: "Download a backup archive",
			Description: "Downloads the selected archive as an attachment; binary downloads are not MCP tools.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "id", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindString, ResponseContentType: "application/octet-stream", Binary: "application/octet-stream",
			ErrorStatuses: []int{http.StatusNotFound},
		},
		{
			ID: "admin.backups.restore", Method: "POST", Scope: ScopeAPI,
			Class: "job",
			Path:  "/server/{admin_path}/backup/restore", Summary: "Restore a backup archive",
			Description: "Requires confirm=RESTORE. Encrypted archives require both the archive password and a separate new scheduled-backup password; neither is returned or logged. Validates before changing live files and accepts an asynchronous restore with restart.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBackupRestoreInput", ResponseKind: KindObject, ResponseType: "AdminBackupRestoreResult", SuccessStatus: http.StatusAccepted,
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusConflict, http.StatusRequestEntityTooLarge},
		},
		{
			ID: "admin.backups.test", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/backup/test", Summary: "Verify backup archives",
			Description: "Tests one named archive and its base, or the default restore set when backup_file is omitted, using one password for the run.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBackupTestInput", ResponseKind: KindObject, ResponseType: "AdminBackupTestResult",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge},
		},
		{
			ID: "admin.backups.settings.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/backup/settings", Summary: "Read backup settings",
			Description: "Returns scheduled backup policy and archive import safety limits; encryption credentials are never returned.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBackupSettingsResponse",
		},
		{
			ID: "admin.backups.settings.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/backup/settings", Summary: "Update backup settings",
			Description: "Applies a partial update to scheduled backup policy and archive import limits. Encryption enabled is read-only; an unknown key is 400 and an invalid value is 422.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBackupSettingsPatch", ResponseKind: KindObject, ResponseType: "AdminBackupSettingsResponse",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
		},
		{
			ID: "admin.network.geoip.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/geoip", Summary: "Read server GeoIP settings",
			Description: "Returns the GeoIP policy and public-safe state for each loaded database.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminGeoIPSettings",
		},
		{
			ID: "admin.network.geoip.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/network/geoip", Summary: "Update server GeoIP policy",
			Description: "Replaces supplied GeoIP policy fields and returns the stored policy with public-safe database states.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType:  "AdminGeoIPPolicyInput",
			ResponseKind: KindObject, ResponseType: "AdminGeoIPSettings",
		},
		{
			ID: "admin.network.geoip.update", Method: "POST", Scope: ScopeAPI,
			Class: "job",
			Path:  "/server/{admin_path}/network/geoip/update", Summary: "Refresh GeoIP databases",
			Description: "Runs the geoip_update task once and returns 202 Accepted with no response body.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindJSON, SuccessStatus: http.StatusAccepted, ResponseBodyless: true,
		},
		{
			ID: "admin.announcements.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/announcements", Summary: "Read public announcements",
			Description: "Returns the current site-wide announcement settings.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminAnnouncementsResponse",
		},
		{
			ID: "admin.announcements.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/announcements", Summary: "Replace public announcements",
			Description: "Replaces the complete public announcements settings and returns the stored value.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType:  "AdminAnnouncementsInput",
			ResponseKind: KindObject, ResponseType: "AdminAnnouncementsResponse",
		},
		{
			ID: "admin.security.policy.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/policy", Summary: "Read disclosure policy",
			Description: "Returns the effective disclosure policy Markdown source and whether the built-in default is in use.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminSecurityPolicy",
		},
		{
			ID: "admin.security.policy.put", Method: "PUT", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/policy", Summary: "Replace disclosure policy",
			Description: "Replaces the disclosure policy Markdown source; raw HTML is returned as source and must be sanitized by clients that render it.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType:  "AdminSecurityPolicyInput",
			ResponseKind: KindObject, ResponseType: "AdminSecurityPolicy",
			ErrorStatuses: []int{http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.security.policy.delete", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/policy", Summary: "Reset disclosure policy",
			Description: "Clears the stored policy so the built-in disclosure policy is used.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminSecurityPolicy",
		},
		{
			ID: "admin.security.settings.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/settings", Summary: "Read server security settings",
			Description: "Returns the complete documented security settings, including all six canonical limit.* classes.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminSecuritySettingsResponse",
		},
		{
			ID: "admin.security.settings.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/settings", Summary: "Update server security settings",
			Description: "Applies supplied nested settings only; unknown fields return 400 and invalid values return 422.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminSecuritySettingsPatch", ResponseKind: KindObject, ResponseType: "AdminSecuritySettingsResponse",
			ErrorStatuses: []int{http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.security.report_settings.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/report-settings", Summary: "Read browser report settings",
			Description: "Returns the browser report rate limits, CSP reporting, NEL, and debug-only Server-Timing settings.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBrowserReportSettingsResponse",
		},
		{
			ID: "admin.security.report_settings.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/security/report-settings", Summary: "Update browser report settings",
			Description: "Applies a partial web report settings object; unknown fields return 400 and invalid values return 422.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBrowserReportSettingsPatch", ResponseKind: KindObject, ResponseType: "AdminBrowserReportSettingsResponse",
			ErrorStatuses: []int{http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.security.auth.ldap.test", Method: "POST", Scope: ScopeAPI,
			Path:    "/server/{admin_path}/security/auth/ldap/providers/{provider}/test",
			Summary: "Test an LDAP provider", Description: "Performs a live directory bind, user lookup, and group resolution. The supplied credentials are not persisted and no login session is created.",
			Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "provider", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminLDAPProviderTestInput", ResponseKind: KindObject, ResponseType: "AdminLDAPProviderTestResult",
			ErrorStatuses: []int{http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.branding.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/branding", Summary: "Read server branding settings",
			Description: "Returns public branding, SEO, and UI settings. Secret values are not included.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminBrandingResponse",
		},
		{
			ID: "admin.branding.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/branding", Summary: "Update server branding settings",
			Description: "Partially updates public branding, SEO, and UI settings. Secret values are not accepted.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminBrandingPatch", ResponseKind: KindObject, ResponseType: "AdminBrandingResponse",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity},
		},
		{
			ID: "admin.url.settings.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/url/settings", Summary: "Read URL settings",
			Description: "Returns the public origin and readonly detected domains and inferred wildcard.",
			Tag:         "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminURLSettings",
		},
		{
			ID: "admin.url.settings.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/url/settings", Summary: "Update URL settings",
			Description: "Updates server.public_origin. Detected domains and the inferred wildcard are readonly.",
			Tag:         "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType:  "AdminURLSettingsPatchInput",
			ResponseKind: KindObject, ResponseType: "AdminURLSettings",
			ErrorStatuses: []int{http.StatusBadRequest, http.StatusUnprocessableEntity},
		},
		{
			ID:           "server.healthz",
			Method:       "GET",
			Scope:        ScopeAPI,
			Path:         "/server/healthz",
			Summary:      "Health check",
			Description:  "Reports overall status, build identity, and per-component checks. Requires no authentication and exposes no internal detail.",
			Tag:          "server",
			Auth:         AuthNone,
			ResponseKind: KindObject,
			ResponseType: "HealthStatus",
		},
		{
			ID:           "server.autodiscover",
			Method:       "GET",
			Scope:        ScopeRoot,
			Path:         "/api/autodiscover",
			Summary:      "Client autodiscovery",
			Description:  "Returns the server identity and the paths a client or agent needs before it has chosen an API version. Deliberately unversioned.",
			Tag:          "server",
			Auth:         AuthNone,
			ResponseKind: KindObject,
			ResponseType: "AutodiscoverInfo",
		},
		{
			ID:                  "server.cliBinary",
			Method:              "GET",
			Scope:               ScopeAPI,
			Class:               "download",
			Path:                "/cli/binaries/{filename}",
			Summary:             "Download a verified CLI binary",
			Description:         "Streams the operator-provisioned CLI release binary after verifying its SHA-256 checksum. Public by default; requires a bearer token when cli.binary_download.require_auth is enabled.",
			Tag:                 "server",
			Auth:                AuthNone,
			Params:              []Param{{Name: "filename", In: ParamPath, Kind: KindString, Required: true, Description: "Supported project CLI binary filename for one operating system and architecture."}},
			ResponseKind:        KindString,
			ResponseContentType: "application/octet-stream",
			Binary:              "application/octet-stream",
		},
		{
			ID:                  "server.agentBinary",
			Method:              "GET",
			Scope:               ScopeAPI,
			Class:               "download",
			Path:                "/agent/binaries/{filename}",
			Summary:             "Download a verified agent binary",
			Description:         "Streams the operator-provisioned agent release binary after verifying its SHA-256 checksum. Requires an agent-scoped bearer token.",
			Tag:                 "server",
			Auth:                AuthBearer,
			Params:              []Param{{Name: "filename", In: ParamPath, Kind: KindString, Required: true, Description: "Supported project agent binary filename for one operating system and architecture."}},
			ResponseKind:        KindString,
			ResponseContentType: "application/octet-stream",
			Binary:              "application/octet-stream",
		},
		{
			ID:                  "server.metrics",
			Method:              "GET",
			Scope:               ScopeAPI,
			Path:                "/server/metrics",
			Summary:             "Prometheus metrics",
			Description:         "Prometheus exposition of every metric category. Requires a bearer token.",
			Tag:                 "server",
			Auth:                AuthBearer,
			Internal:            true,
			ResponseKind:        KindString,
			ResponseContentType: "text/plain",
		},
		{
			ID:          "server.metrics.service",
			Method:      "GET",
			Scope:       ScopeAPI,
			Path:        "/server/metrics/{service}",
			Summary:     "Prometheus metrics for one service",
			Description: "Prometheus exposition limited to a single service. Requires the bearer token configured for that service.",
			Tag:         "server",
			Auth:        AuthBearer,
			Internal:    true,
			Params: []Param{
				{Name: "service", In: ParamPath, Kind: KindString, Required: true, Description: "Service whose metrics are returned."},
			},
			ResponseKind:        KindString,
			ResponseContentType: "text/plain",
		},
		{
			ID: "admin.profile.security", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security", Summary: "Read admin MFA status",
			Description: "Returns TOTP status, recovery-key count and safe metadata for the signed-in admin's passkeys.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminMFAStatus",
		},
		{
			ID: "admin.profile.security.passkey.setup", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security/passkey/setup", Summary: "Start admin passkey enrollment",
			Description: "Verifies the current password and creates a five-minute WebAuthn challenge bound to the admin, trusted origin and RP ID.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminPasskeySetupInput", ResponseKind: KindObject, ResponseType: "AdminPasskeySetupResult",
		},
		{
			ID: "admin.profile.security.passkey.register", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security/passkey/register", Summary: "Complete admin passkey enrollment",
			Description: "Consumes and validates the one-use challenge, stores the credential pending acknowledgement, and returns recovery keys once.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminPasskeyRegisterInput", ResponseKind: KindObject, ResponseType: "AdminPasskeyEnrollment",
		},
		{
			ID: "admin.profile.security.passkey.rename", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security/passkey/{passkey_id}", Summary: "Rename an admin passkey",
			Description: "Renames one of the signed-in admin's own active passkeys. The ID is the UUID returned by the safe passkey list.", Tag: "admin", Auth: AuthBearer,
			Params: []Param{
				{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true},
				{Name: "passkey_id", In: ParamPath, Kind: KindString, Required: true, Description: "Opaque UUID passkeys.id, never the WebAuthn credential ID."},
			},
			RequestType: "AdminPasskeyRenameInput", ResponseKind: KindObject, ResponseType: "AdminPasskeyView",
		},
		{
			ID: "admin.profile.security.passkey.revoke", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security/passkey/{passkey_id}", Summary: "Revoke an admin passkey",
			Description: "Revokes one active passkey owned by the signed-in admin.", Tag: "admin", Auth: AuthBearer,
			Params: []Param{
				{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true},
				{Name: "passkey_id", In: ParamPath, Kind: KindString, Required: true, Description: "Opaque UUID passkeys.id, never the WebAuthn credential ID."},
			},
			SuccessStatus: 204, ResponseKind: KindJSON,
		},
		{
			ID: "admin.profile.security.recoveryKeys.ack", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security/recovery-keys/ack", Summary: "Acknowledge admin recovery keys",
			Description: "Consumes the one-use acknowledgement ID and activates only the matching pending credential.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminMFAAcknowledgmentInput", ResponseKind: KindJSON,
		},
		{
			ID: "admin.profile.security.totp.setup", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security/totp/setup", Summary: "Start admin TOTP enrollment",
			Description: "Verifies the current password and returns a TOTP secret and QR payload.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminTOTPSetupInput", ResponseKind: KindObject, ResponseType: "AdminTOTPSetupResult",
		},
		{
			ID: "admin.profile.security.totp.verify", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security/totp/verify", Summary: "Verify admin TOTP enrollment",
			Description: "Verifies the six-digit TOTP code and returns recovery keys once pending acknowledgement.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminTOTPVerifyInput", ResponseKind: KindObject, ResponseType: "AdminRecoveryKeysResult",
		},
		{
			ID: "admin.profile.security.totp.disable", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security/totp/disable", Summary: "Disable admin TOTP",
			Description: "Disables TOTP after current-password and current TOTP or recovery-key verification.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminTOTPDisableInput", ResponseKind: KindJSON,
		},
		{
			ID: "admin.profile.security.totp.recoveryKeys", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/{admin_username}/profile/security/totp/recovery-keys", Summary: "Regenerate admin recovery keys",
			Description: "Verifies the current TOTP code or unused recovery key and returns replacement recovery keys once.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "admin_username", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminRecoveryKeysInput", ResponseKind: KindObject, ResponseType: "AdminRecoveryKeysResult",
		},
		{
			ID: "cluster.identity.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/cluster/identity", Summary: "Get automated cluster identity",
			Description: "Returns this process and cluster routing identity to a valid cluster API key only.", Tag: "admin", Auth: AuthBearer,
			ResponseKind: KindObject, ResponseType: "ClusterIdentity",
		},
		{
			ID: "admin.nodes.settings.get", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/nodes/settings", Summary: "Get this node's identity settings",
			Description: "Returns the local node ID, display name, and public URL.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "ClusterNodeSettings",
		},
		{
			ID: "admin.agents.list", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents", Summary: "List managed agents",
			Description: "Lists registered admin-managed agents and their health metadata.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "AdminAgentList",
		},
		{
			ID: "admin.agents.signing_key.rotate", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/signing-key/rotate", Summary: "Rotate the server agent signing key",
			Description: "Requires an admin-owned token (not the operator token) and fresh password plus any configured second factor. Atomically stores the new shared key and queues one current-key-signed 30-day rollover per registered agent.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminAgentSigningKeyRotateInput", ResponseKind: KindObject, ResponseType: "AdminAgentSigningKeyRotated",
		},
		{
			ID: "admin.agents.signing_key.revoke", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/signing-key/revoke", Summary: "Revoke an old agent signing key",
			Description: "Requires an admin-owned token (not the operator token) and fresh password plus any configured second factor. Queues a current-key-signed revocation for every registered agent; the current key cannot be revoked.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminAgentSigningKeyRevokeInput", ResponseKind: KindObject, ResponseType: "AdminAgentSigningKeyRevoked",
		},
		{
			ID: "admin.agents.token.create", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents", Summary: "Create an agent credential",
			Description: "Creates an agent enrollment credential and returns it once.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminAgentTokenInput", ResponseKind: KindObject, ResponseType: "AdminAgentTokenCreated",
		},
		{
			ID: "admin.agents.read", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/{agent_id}", Summary: "Read a managed agent",
			Description: "Reads one managed agent by its registered display name.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "agent_id", In: ParamPath, Kind: KindString, Required: true, Description: "Registered agent display name."}},
			ResponseKind: KindObject, ResponseType: "AdminAgent",
		},
		{
			ID: "admin.agents.update", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/{agent_id}", Summary: "Update a managed agent",
			Description: "Updates an agent's display name or tags.", Tag: "admin", Auth: AuthBearer,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "agent_id", In: ParamPath, Kind: KindString, Required: true, Description: "Registered agent display name."}},
			RequestType: "AdminAgentPatch", ResponseKind: KindObject, ResponseType: "AdminAgent",
		},
		{
			ID: "admin.agents.delete", Method: "DELETE", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/{agent_id}", Summary: "Remove a managed agent",
			Description: "Removes an admin-managed agent and revokes its enrollment.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "agent_id", In: ParamPath, Kind: KindString, Required: true, Description: "Registered agent display name."}},
			ResponseKind: KindObject, ResponseType: "AdminAgentRemoved",
		},
		{
			ID: "admin.agents.token.rotate", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/{agent_id}/token", Summary: "Rotate an agent credential",
			Description: "Revokes the existing agent credential and returns its replacement once.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "agent_id", In: ParamPath, Kind: KindString, Required: true, Description: "Registered agent display name."}},
			ResponseKind: KindObject, ResponseType: "AdminAgentTokenRotated",
		},
		{
			ID: "admin.agents.metrics", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/{agent_id}/metrics", Summary: "Read managed agent metrics",
			Description: "Returns bounded, newest-first metric history for one managed agent.", Tag: "admin", Auth: AuthBearer,
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "agent_id", In: ParamPath, Kind: KindString, Required: true, Description: "Registered agent display name."}, {Name: "limit", In: ParamQuery, Kind: KindInt, Description: "Maximum samples from 1 to 1000; defaults to 100."}},
			ResponseKind: KindObject, ResponseType: "AdminAgentMetrics",
		},
		{
			ID: "admin.agents.register", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/register", Summary: "Register a managed agent",
			Description: "Consumes a pending agent credential and returns public server signing-key metadata.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "agent",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminAgentRegistrationInput", ResponseKind: KindObject, ResponseType: "AdminAgentRegistration",
		},
		{
			ID: "admin.agents.heartbeat", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/heartbeat", Summary: "Report managed agent liveness",
			Description: "Updates liveness and release state for the agent authenticated by its credential.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "agent",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminAgentHeartbeatInput", ResponseKind: KindObject, ResponseType: "AdminAgentHeartbeat",
		},
		{
			ID: "admin.agents.report", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/report", Summary: "Submit managed agent metrics",
			Description: "Stores host metrics for the agent authenticated by its credential.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "agent",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "AdminAgentReportInput", ResponseKind: KindObject, ResponseType: "AdminAgentReport",
		},
		{
			ID: "admin.agents.policy", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/agents/policy", Summary: "Poll managed agent instructions",
			Description: "Returns signed server instructions after the requested sequence to the authenticated agent.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "agent",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "after_seq", In: ParamQuery, Kind: KindInt, Description: "Return instructions after this sequence."}},
			ResponseKind: KindObject, ResponseType: "AdminAgentInstruction", ResponseList: true,
		},
		{
			ID: "admin.nodes.settings.patch", Method: "PATCH", Scope: ScopeAPI,
			Path: "/server/{admin_path}/nodes/settings", Summary: "Update this node's identity settings",
			Description: "Updates the local display name and validated public URL. The node ID is mutable only before joining a cluster.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "ClusterNodeSettingsPatch", ResponseKind: KindObject, ResponseType: "ClusterNodeSettings",
		},
		{
			ID: "admin.nodes.list", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/nodes", Summary: "List cluster nodes",
			Description: "Lists node identity and heartbeat status without exposing internal addresses.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "ClusterNodeList",
		},
		{
			ID: "admin.nodes.read", Method: "GET", Scope: ScopeAPI,
			Path: "/server/{admin_path}/nodes/{node}", Summary: "Read cluster node details",
			Description: "Returns the node's safe identity and telemetry from its latest heartbeat; stale fields are null and remote nodes are not probed.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global",
			Params:       []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "node", In: ParamPath, Kind: KindString, Required: true}},
			ResponseKind: KindObject, ResponseType: "ClusterNodeDetail",
		},
		{
			ID: "admin.nodes.tokens.create", Method: "POST", Scope: ScopeAPI,
			Path: "/server/{admin_path}/nodes/tokens", Summary: "Create cluster join token",
			Description: "Creates a one-use, 15-minute token bound to the joining node hostname. The plaintext token is returned once; only its SHA-256 hash is stored.",
			Tag:         "admin", Auth: AuthBearer, SuccessStatus: http.StatusCreated,
			Params:      []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}},
			RequestType: "ClusterJoinTokenInput", ResponseKind: KindObject, ResponseType: "ClusterJoinToken",
		},
	}
	if includeRegularUsers {
		ops = append(ops,
			Operation{ID: "users.agents.binary", Method: "GET", Scope: ScopeAPI, Path: "/users/agents/agent/binaries/{filename}", Summary: "Download a verified user agent binary", Description: "Streams the operator-provisioned agent release binary after verifying its SHA-256 checksum. Requires a user-owned agent-scoped bearer token.", Tag: "users", Auth: AuthBearer, Class: "download", Params: []Param{{Name: "filename", In: ParamPath, Kind: KindString, Required: true, Description: "Supported project agent binary filename for one operating system and architecture."}}, ResponseKind: KindString, ResponseContentType: "application/octet-stream", Binary: "application/octet-stream"},
			Operation{ID: "admin.users.list", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/users", Summary: "List regular users", Description: "Lists regular-user accounts without exposing unmasked email addresses.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "page", In: ParamQuery, Kind: KindInt, Description: "One-based page number; defaults to 1."}, {Name: "limit", In: ParamQuery, Kind: KindInt, Description: "Page size from 1 to 250; defaults to 250."}}, ResponseKind: KindObject, ResponseType: "AdminUserListItem", ResponseList: true, Paginated: true},
			Operation{ID: "admin.users.create", Method: "POST", Scope: ScopeAPI, Path: "/server/{admin_path}/users", Summary: "Create user account", Description: "Creates a passwordless account and sends or discloses a one-time activation link.", Tag: "admin", Auth: AuthBearer, SuccessStatus: http.StatusCreated, Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminCreateUserInput", ResponseKind: KindObject, ResponseType: "AdminCreatedUser"},
		)
	}
	if includeRegularUsers {
		ops = append(ops,
			Operation{ID: "admin.domains.list", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/domains", Summary: "List custom domains", Description: "Lists custom domains in a bounded page without exposing provider credentials or certificate keys.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "page", In: ParamQuery, Kind: KindInt, Description: "One-based page number; defaults to 1."}, {Name: "limit", In: ParamQuery, Kind: KindInt, Description: "Page size from 1 to 250; defaults to 250."}}, ResponseKind: KindObject, ResponseType: "AdminCustomDomain", ResponseList: true, Paginated: true},
			Operation{ID: "admin.domains.get", Method: "GET", Scope: ScopeAPI, Path: "/server/{admin_path}/domains/{domain}", Summary: "Read a custom domain", Description: "Returns safe domain metadata and the recent audit history.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "domain", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminCustomDomainDetail"},
			Operation{ID: "admin.domains.delete", Method: "DELETE", Scope: ScopeAPI, Path: "/server/{admin_path}/domains/{domain}", Summary: "Force-delete a custom domain", Description: "Immediately removes the domain after an exact typed-name confirmation while retaining its audit snapshot.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "domain", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminCustomDomainDeleteInput", ResponseKind: KindObject, ResponseType: "AdminCustomDomainActionResult"},
			Operation{ID: "admin.domains.suspend", Method: "POST", Scope: ScopeAPI, Path: "/server/{admin_path}/domains/{domain}/suspend", Summary: "Suspend a custom domain", Description: "Disables a domain while retaining its ownership and certificate records.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "domain", In: ParamPath, Kind: KindString, Required: true}}, RequestType: "AdminCustomDomainSuspendInput", ResponseKind: KindObject, ResponseType: "AdminCustomDomainActionResult"},
			Operation{ID: "admin.domains.unsuspend", Method: "POST", Scope: ScopeAPI, Path: "/server/{admin_path}/domains/{domain}/unsuspend", Summary: "Unsuspend a custom domain", Description: "Restores a verified domain to active service.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "domain", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminCustomDomainActionResult"},
			Operation{ID: "admin.domains.ssl.renew", Method: "POST", Scope: ScopeAPI, Path: "/server/{admin_path}/domains/{domain}/ssl/renew", Summary: "Force SSL renewal", Description: "Triggers certificate renewal for a verified domain with SSL enabled.", Tag: "admin", Auth: AuthBearer, RequiredTokenScope: "global", Params: []Param{{Name: "admin_path", In: ParamPath, Kind: KindString, Required: true}, {Name: "domain", In: ParamPath, Kind: KindString, Required: true}}, ResponseKind: KindObject, ResponseType: "AdminCustomDomainResult"},
		)
	}
	if includeOrganizations {
		ops = append(ops, Operation{
			ID: "org.agents.binary", Method: "GET", Scope: ScopeAPI,
			Class: "download",
			Path:  "/orgs/{slug}/agents/agent/binaries/{filename}", Summary: "Download a verified organization agent binary",
			Description: "Streams the operator-provisioned agent release binary after verifying its SHA-256 checksum. Requires an agent-scoped bearer token owned by the organization in the route.",
			Tag:         "orgs", Auth: AuthBearer, RequiredTokenScope: "agent",
			Params: []Param{
				{Name: "slug", In: ParamPath, Kind: KindString, Required: true},
				{Name: "filename", In: ParamPath, Kind: KindString, Required: true, Description: "Supported project agent binary filename for one operating system and architecture."},
			},
			ResponseKind: KindString, ResponseContentType: "application/octet-stream", Binary: "application/octet-stream",
		})
	}
	for _, op := range ops {
		if err := r.Register(op); err != nil {
			return err
		}
	}
	return nil
}
