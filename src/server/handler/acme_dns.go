package handler

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/urlvars"
)

const maxACMEDNSBody = 8 << 10

type acmeDNSRegistration struct {
	AllowFrom []string `json:"allowfrom"`
}

type acmeDNSUpdate struct {
	Subdomain string `json:"subdomain"`
	TXT       string `json:"txt"`
}

func (h *Handler) acmeDNSRegister(w http.ResponseWriter, r *http.Request) {
	databaseStore := h.acmeDNSStore()
	if databaseStore == nil {
		writeACMEDNSError(w, http.StatusServiceUnavailable)
		return
	}
	input, ok := decodeACMEDNSRegistration(w, r)
	if !ok {
		writeACMEDNSError(w, http.StatusBadRequest)
		return
	}
	allowFrom, valid := normalizeACMEDNSAllowFrom(input.AllowFrom)
	if !valid {
		writeACMEDNSError(w, http.StatusBadRequest)
		return
	}
	parents := h.config.Server.Features.DDNS.ParentZones
	if len(parents) == 0 {
		writeACMEDNSError(w, http.StatusServiceUnavailable)
		return
	}
	for _, parent := range parents {
		username, err := newACMEDNSUUID()
		if err != nil {
			writeACMEDNSError(w, http.StatusInternalServerError)
			return
		}
		subdomain, err := newACMEDNSUUID()
		if err != nil {
			writeACMEDNSError(w, http.StatusInternalServerError)
			return
		}
		password, err := security.GenerateSecret()
		if err != nil {
			writeACMEDNSError(w, http.StatusInternalServerError)
			return
		}
		storedAllowFrom, err := json.Marshal(allowFrom)
		if err != nil {
			writeACMEDNSError(w, http.StatusInternalServerError)
			return
		}
		parent = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parent)), ".") + "."
		account, err := databaseStore.CreateACMEDNSAccount(r.Context(), parent, username,
			security.HashToken(password), subdomain, string(storedAllowFrom))
		if errors.Is(err, store.ErrConflict) {
			continue
		}
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			writeACMEDNSError(w, http.StatusServiceUnavailable)
			return
		}
		response := map[string]any{
			"allowfrom":  allowFrom,
			"fulldomain": strings.TrimSuffix(account.Hostname, "."),
			"password":   password,
			"subdomain":  account.Subdomain,
			"username":   username,
		}
		writeACMEDNSJSON(w, http.StatusCreated, response)
		return
	}
	writeACMEDNSError(w, http.StatusServiceUnavailable)
}

func decodeACMEDNSRegistration(w http.ResponseWriter, r *http.Request) (acmeDNSRegistration, bool) {
	if r.Body == nil || r.ContentLength == 0 {
		return acmeDNSRegistration{}, true
	}
	if !isACMEDNSJSONContentType(r.Header.Get("Content-Type")) {
		return acmeDNSRegistration{}, false
	}
	var input acmeDNSRegistration
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxACMEDNSBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return acmeDNSRegistration{}, false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return acmeDNSRegistration{}, false
	}
	return input, true
}

func normalizeACMEDNSAllowFrom(values []string) ([]string, bool) {
	if len(values) > 32 {
		return nil, false
	}
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil {
			return nil, false
		}
		canonical := prefix.Masked().String()
		if _, exists := seen[canonical]; !exists {
			seen[canonical] = struct{}{}
			result = append(result, canonical)
		}
	}
	return result, true
}

func (h *Handler) acmeDNSUpdate(w http.ResponseWriter, r *http.Request, urls *urlvars.Resolver) {
	databaseStore := h.acmeDNSStore()
	if databaseStore == nil {
		writeACMEDNSError(w, http.StatusServiceUnavailable)
		return
	}
	if !isACMEDNSJSONContentType(r.Header.Get("Content-Type")) {
		writeACMEDNSError(w, http.StatusBadRequest)
		return
	}
	var input acmeDNSUpdate
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxACMEDNSBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeACMEDNSError(w, http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		writeACMEDNSError(w, http.StatusBadRequest)
		return
	}
	if len(input.TXT) != 43 || !isACMEDNSChallenge(input.TXT) {
		writeACMEDNSError(w, http.StatusBadRequest)
		return
	}
	username, password := r.Header.Get("X-Api-User"), r.Header.Get("X-Api-Key")
	account, err := databaseStore.ACMEDNSAccountByUsername(r.Context(), username)
	if errors.Is(err, store.ErrNotFound) {
		_ = security.VerifyTokenHash(password, strings.Repeat("0", 64))
		writeACMEDNSError(w, http.StatusUnauthorized)
		return
	}
	if err != nil {
		writeACMEDNSError(w, http.StatusServiceUnavailable)
		return
	}
	if !security.VerifyTokenHash(password, account.PasswordHash) {
		writeACMEDNSError(w, http.StatusUnauthorized)
		return
	}
	if input.Subdomain != account.Subdomain {
		writeACMEDNSError(w, http.StatusBadRequest)
		return
	}
	if !acmeDNSSourceAllowed(account.AllowFrom, urls.ClientIP(r)) {
		writeACMEDNSError(w, http.StatusForbidden)
		return
	}
	if err := databaseStore.UpdateACMEDNSTXT(r.Context(), username, input.TXT); err != nil {
		writeACMEDNSError(w, http.StatusServiceUnavailable)
		return
	}
	writeACMEDNSJSON(w, http.StatusOK, map[string]string{"txt": input.TXT})
}

func (h *Handler) acmeDNSStore() *store.Store {
	if h.publicStore != nil {
		return h.publicStore
	}
	if h.svc != nil {
		return h.svc.Store()
	}
	return nil
}

func isACMEDNSChallenge(value string) bool {
	for _, char := range value {
		if (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func acmeDNSSourceAllowed(allowFromJSON, clientIP string) bool {
	var values []string
	if json.Unmarshal([]byte(allowFromJSON), &values) != nil {
		return false
	}
	if len(values) == 0 {
		return true
	}
	address, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return false
	}
	address = address.Unmap()
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err == nil && prefix.Contains(address) {
			return true
		}
	}
	return false
}

func newACMEDNSUUID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	encoded := make([]byte, 32)
	hex.Encode(encoded, value[:])
	return string(encoded[0:8]) + "-" + string(encoded[8:12]) + "-" + string(encoded[12:16]) + "-" + string(encoded[16:20]) + "-" + string(encoded[20:32]), nil
}

func writeACMEDNSError(w http.ResponseWriter, status int) {
	writeACMEDNSJSON(w, status, map[string]string{"error": http.StatusText(status)})
}

func writeACMEDNSJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func isACMEDNSJSONContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && strings.EqualFold(mediaType, "application/json")
}
