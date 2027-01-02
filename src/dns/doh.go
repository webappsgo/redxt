package dns

import (
	"context"
	"encoding/base64"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	dnstapwire "github.com/dnstap/golang-dnstap"
	mdns "github.com/miekg/dns"
)

const (
	dohMediaType  = "application/dns-message"
	maxDNSMessage = 65535
)

type dohRemoteAddress string

func (a dohRemoteAddress) Network() string { return "tcp" }
func (a dohRemoteAddress) String() string  { return string(a) }

// DoHHandler exposes the shared DNS answer engine through RFC 8484 GET and
// POST requests on the existing HTTP(S) listener.
type DoHHandler struct {
	authoritative *Authoritative
	isHTTPS       func(*http.Request) bool
	authenticate  func(context.Context, string) (string, bool, error)
	clientIP      func(*http.Request) string
}

// SetClientIPResolver installs the trusted-proxy-aware client address lookup.
func (h *DoHHandler) SetClientIPResolver(resolve func(*http.Request) string) {
	if h != nil {
		h.clientIP = resolve
	}
}

// SetCredentialAuthenticator installs the optional Bearer credential lookup.
func (h *DoHHandler) SetCredentialAuthenticator(authenticate func(context.Context, string) (string, bool, error)) {
	if h != nil {
		h.authenticate = authenticate
	}
}

// NewDoHHandler creates a DoH handler backed by the authoritative DNS engine.
func NewDoHHandler(authoritative *Authoritative, isHTTPS ...func(*http.Request) bool) *DoHHandler {
	h := &DoHHandler{authoritative: authoritative, isHTTPS: func(r *http.Request) bool { return r != nil && r.TLS != nil }}
	if len(isHTTPS) != 0 {
		h.isHTTPS = isHTTPS[0]
	}
	return h
}

// ServeHTTP handles one wire-format DNS query per HTTP request.
func (h *DoHHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.authoritative == nil {
		http.Error(w, "DNS service unavailable", http.StatusServiceUnavailable)
		return
	}
	if h.isHTTPS != nil && !h.isHTTPS(r) {
		http.Error(w, "DoH requires HTTPS", http.StatusUpgradeRequired)
		return
	}
	ctx := r.Context()
	if authorization := r.Header.Get("Authorization"); authorization != "" {
		parts := strings.Fields(authorization)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || h.authenticate == nil {
			http.Error(w, "invalid DNS credential", http.StatusUnauthorized)
			return
		}
		credentialID, ok, err := h.authenticate(ctx, parts[1])
		if err != nil {
			http.Error(w, "DNS service unavailable", http.StatusServiceUnavailable)
			return
		}
		if !ok || credentialID == "" {
			http.Error(w, "invalid DNS credential", http.StatusUnauthorized)
			return
		}
		ctx = withRecursiveClientCredential(ctx, credentialID)
	}

	var wire []byte
	switch r.Method {
	case http.MethodGet:
		encoded := r.URL.Query().Get("dns")
		if encoded == "" || len(encoded) > base64.RawURLEncoding.EncodedLen(maxDNSMessage) || strings.Contains(encoded, "=") {
			http.Error(w, "invalid DNS query", http.StatusBadRequest)
			return
		}
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(decoded) > maxDNSMessage {
			http.Error(w, "invalid DNS query", http.StatusBadRequest)
			return
		}
		wire = decoded
	case http.MethodPost:
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !strings.EqualFold(mediaType, dohMediaType) {
			http.Error(w, "Content-Type must be application/dns-message", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxDNSMessage+1))
		if err != nil {
			http.Error(w, "invalid DNS query body", http.StatusBadRequest)
			return
		}
		if len(body) > maxDNSMessage {
			http.Error(w, "DNS query is too large", http.StatusRequestEntityTooLarge)
			return
		}
		wire = body
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	request := new(mdns.Msg)
	if err := request.Unpack(wire); err != nil {
		http.Error(w, "invalid DNS message", http.StatusBadRequest)
		return
	}
	started := time.Now()
	ctx = h.authoritative.QueryAuditContext(ctx)
	response := h.authoritative.Answer(ctx, request)
	if response == nil {
		http.Error(w, "DNS service unavailable", http.StatusServiceUnavailable)
		return
	}
	encoded, err := response.Pack()
	if err != nil {
		http.Error(w, "could not encode DNS response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", dohMediaType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
	clientIP := ""
	if h.clientIP != nil {
		clientIP = h.clientIP(r)
	}
	if clientIP == "" {
		clientIP = r.RemoteAddr
		if host, _, err := net.SplitHostPort(clientIP); err == nil {
			clientIP = host
		}
	}
	if event, ok := queryAuditEvent(request, response, clientIP, "doh", started); ok {
		h.authoritative.ReportQueryAudit(ctx, event)
	}
	if request.Opcode == mdns.OpcodeQuery && !isDNSZoneTransferMessage(request) {
		local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		h.authoritative.reportDnstap(request, response, dohRemoteAddress(r.RemoteAddr), local, dnstapwire.SocketProtocol_DOH, time.Since(started))
	}
}

var _ http.Handler = (*DoHHandler)(nil)
