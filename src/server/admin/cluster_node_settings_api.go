package admin

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/retry"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/urlvars"
)

type clusterNodeSettingsPatch struct {
	NodeID      *string `json:"node_id"`
	DisplayName *string `json:"display_name"`
	PublicURL   *string `json:"public_url"`
}

func (h *Handler) apiClusterNodeSettings(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		view, err := h.clusterNodeSettings(r.Context())
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, view)
	case http.MethodPatch:
		if !h.requireGlobalAdminAPI(w, auth) {
			return
		}
		h.apiPatchClusterNodeSettings(w, r, auth)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) clusterNodeSettings(ctx context.Context) (map[string]string, error) {
	id, err := h.currentClusterNodeID(ctx)
	if err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	displayName := strings.TrimSpace(h.config.Server.Cluster.DisplayName)
	if displayName == "" {
		displayName = hostname
	}
	publicURL := strings.TrimSpace(h.config.Server.Cluster.PublicURL)
	if publicURL == "" && h.fqdn != nil {
		if fqdn := strings.TrimSpace(h.fqdn()); fqdn != "" {
			publicURL = "https://" + fqdn
		}
	}
	return map[string]string{"id": id, "display_name": displayName, "public_url": publicURL}, nil
}

func (h *Handler) apiPatchClusterNodeSettings(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	var patch clusterNodeSettingsPatch
	if decoder.Decode(&patch) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || patch.NodeID == nil && patch.DisplayName == nil && patch.PublicURL == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	previous := h.config.Server.Cluster
	candidate := previous
	if patch.DisplayName != nil {
		candidate.DisplayName = strings.TrimSpace(*patch.DisplayName)
		if candidate.DisplayName == "" || utf8.RuneCountInString(candidate.DisplayName) > 80 {
			clusterIdentityValidationError(w, "display_name")
			return
		}
	}
	if patch.PublicURL != nil {
		candidate.PublicURL = strings.TrimSpace(*patch.PublicURL)
		if candidate.PublicURL != "" {
			if err := h.validateClusterPublicURL(r.Context(), candidate.PublicURL); err != nil {
				clusterIdentityValidationError(w, "public_url")
				return
			}
		}
	}
	currentID, err := h.currentClusterNodeID(r.Context())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	joined := candidate.Enabled
	if !joined && h.svc.serverDB != nil && h.svc.serverDB.Driver() == database.DriverPostgres {
		joined, err = database.ClusterNodeIDExists(r.Context(), h.svc.serverDB, currentID)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
	}
	if patch.NodeID != nil {
		if joined {
			_ = apierror.SendErrorCode(w, apierror.CodeClusterNotReady)
			return
		}
		candidate.NodeID = strings.TrimSpace(*patch.NodeID)
		if !validClusterNodeID(candidate.NodeID) {
			clusterIdentityValidationError(w, "node_id")
			return
		}
		if candidate.NodeID != currentID && h.svc.serverDB != nil && h.svc.serverDB.Driver() == database.DriverPostgres {
			exists, err := database.ClusterNodeIDExists(r.Context(), h.svc.serverDB, candidate.NodeID)
			if err != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			if exists {
				_ = apierror.SendErrorCode(w, apierror.CodeConflict)
				return
			}
		}
	}
	h.config.Server.Cluster = candidate
	if err := h.config.Save(); err != nil {
		h.config.Server.Cluster = previous
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if h.svc.serverDB != nil {
		if err := database.UpdateClusterNodeIdentity(r.Context(), h.svc.serverDB, currentID, effectiveNodeDisplayName(candidate.DisplayName), candidate.PublicURL); err != nil {
			h.config.Server.Cluster = previous
			if rollbackErr := h.config.Save(); rollbackErr != nil {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
	}
	fields := make([]string, 0, 3)
	if patch.NodeID != nil {
		fields = append(fields, "server.cluster.node_id")
	}
	if patch.DisplayName != nil {
		fields = append(fields, "server.cluster.display_name")
	}
	if patch.PublicURL != nil {
		fields = append(fields, "server.cluster.public_url")
	}
	h.auditAPI(r.Context(), "config.updated", auth.actor, map[string]any{"variables": fields}, true)
	view, err := h.clusterNodeSettings(r.Context())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, view)
}

func (h *Handler) currentClusterNodeID(ctx context.Context) (string, error) {
	if id := strings.TrimSpace(h.config.Server.Cluster.NodeID); id != "" {
		return id, nil
	}
	if h.svc.serverDB != nil && h.svc.serverDB.Driver() == database.DriverPostgres {
		legacyID, err := database.NodeID(ctx, h.svc.serverDB)
		if err != nil {
			return "", err
		}
		registered, err := database.ClusterNodeIDExists(ctx, h.svc.serverDB, legacyID)
		if err != nil {
			return "", err
		}
		if registered {
			return h.persistClusterNodeID(legacyID)
		}
	}
	hostname, _ := os.Hostname()
	id, err := config.DefaultClusterNodeID(hostname)
	if err != nil {
		return "", err
	}
	return h.persistClusterNodeID(id)
}

func (h *Handler) persistClusterNodeID(id string) (string, error) {
	previous := h.config.Server.Cluster.NodeID
	h.config.Server.Cluster.NodeID = id
	if err := h.config.Save(); err != nil {
		h.config.Server.Cluster.NodeID = previous
		return "", err
	}
	return id, nil
}

func validClusterNodeID(id string) bool {
	if len(id) == 0 || len(id) > 63 || !clusterNodeIDAlphaNumeric(id[0]) || !clusterNodeIDAlphaNumeric(id[len(id)-1]) {
		return false
	}
	for i := 0; i < len(id); i++ {
		if (id[i] < 'a' || id[i] > 'z') && (id[i] < '0' || id[i] > '9') && id[i] != '-' {
			return false
		}
	}
	return true
}

func clusterNodeIDAlphaNumeric(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= '0' && char <= '9'
}

func effectiveNodeDisplayName(name string) string {
	if strings.TrimSpace(name) != "" {
		return strings.TrimSpace(name)
	}
	hostname, _ := os.Hostname()
	return hostname
}

func clusterIdentityValidationError(w http.ResponseWriter, field string) {
	_ = apierror.SendError(w, &apierror.Error{
		Code: apierror.CodeValidationFailed, Message: "Invalid cluster node " + field,
		HTTPStatusCode: http.StatusBadRequest,
	})
}

func validateClusterPublicURL(ctx context.Context, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return errors.New("invalid public URL origin")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if net.ParseIP(host) != nil || strings.Contains(host, ":") || !strings.Contains(host, ".") || isInternalClusterHostname(host) {
		return errors.New("public URL must use a public DNS name")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	} else if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
		return errors.New("invalid public URL port")
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return errors.New("public URL host does not resolve")
	}
	for _, ip := range ips {
		if !globallyReachableClusterIP(ip) {
			return errors.New("public URL resolves to a non-public address")
		}
	}
	address := net.JoinHostPort(ips[0].String(), port)
	transport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, requested string) (net.Conn, error) {
			requestedHost, requestedPort, err := net.SplitHostPort(requested)
			if err != nil || !strings.EqualFold(requestedHost, host) || requestedPort != port {
				return nil, errors.New("unexpected public URL dial target")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	requestURL := *u
	requestURL.Path = "/server/healthz"
	requestURL.RawPath = ""
	requestURL.RawQuery = ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", version.UserAgent())
	ctx, cancel := context.WithTimeout(request.Context(), 5*time.Second)
	defer cancel()
	request = request.WithContext(ctx)
	response, err := doClusterPublicURLHealthRequest(ctx, client, request)
	if err != nil {
		return fmt.Errorf("public URL health check: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("public URL health check returned %d", response.StatusCode)
	}
	var health struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&health); err != nil || health.Status != "healthy" {
		return errors.New("public URL health check did not report healthy")
	}
	return nil
}

func doClusterPublicURLHealthRequest(ctx context.Context, client *http.Client, request *http.Request) (*http.Response, error) {
	return retry.DoHTTP(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		return request.Clone(ctx), nil
	})
}

// ValidateClusterPublicURL applies the same DNS, address, TLS, and health
// checks used when an administrator saves a node's advertised public URL.
func ValidateClusterPublicURL(ctx context.Context, raw string) error {
	return validateClusterPublicURL(ctx, raw)
}

func isInternalClusterHostname(host string) bool {
	for _, suffix := range []string{".localhost", ".local", ".internal", ".test", ".example", ".invalid", ".corp", ".lan", ".home", ".intranet", ".onion"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func globallyReachableClusterIP(ip net.IP) bool {
	return urlvars.IsPublicIP(ip)
}
