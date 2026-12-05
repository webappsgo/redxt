package dns

import (
	"encoding/base64"
	"io"
	"mime"
	"net/http"
	"strings"

	mdns "github.com/miekg/dns"
)

const (
	dohMediaType  = "application/dns-message"
	maxDNSMessage = 65535
)

// DoHHandler exposes the shared DNS answer engine through RFC 8484 GET and
// POST requests on the existing HTTP(S) listener.
type DoHHandler struct {
	authoritative *Authoritative
	isHTTPS       func(*http.Request) bool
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
	response := h.authoritative.Answer(r.Context(), request)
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
}

var _ http.Handler = (*DoHHandler)(nil)
