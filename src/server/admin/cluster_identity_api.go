package admin

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func newClusterInstanceID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("admin: generate process instance ID: %w", err)
	}
	return hex.EncodeToString(value[:]), nil
}

func (h *Handler) apiClusterIdentity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || h.svc.serverDB == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	hasStoredKey := false
	if h.svc.serverDB.Driver() == database.DriverPostgres {
		var err error
		hasStoredKey, err = database.HasClusterAPIKey(r.Context(), h.svc.serverDB)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
	}
	valid := false
	var err error
	if hasStoredKey {
		valid, err = database.VerifyClusterAPIKey(r.Context(), h.svc.serverDB, parts[1])
	} else if transient := h.config.ClusterAPIKey(); transient != "" {
		valid = security.VerifyTokenHash(parts[1], security.HashToken(transient))
	}
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if !valid {
		_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		return
	}
	view, err := h.clusterIdentityView(r)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, view)
}

func (h *Handler) clusterIdentityView(r *http.Request) (map[string]any, error) {
	view := map[string]any{
		"instance_id": h.clusterInstanceID, "node_id": "", "cluster_id": nil,
		"role": "standalone", "primary_url": "", "join_url": "",
	}
	if h.svc.serverDB.Driver() != database.DriverPostgres {
		return view, nil
	}
	nodeID, err := h.currentClusterNodeID(r.Context())
	if err != nil {
		return nil, err
	}
	identity, err := database.ReadClusterIdentity(r.Context(), h.svc.serverDB)
	if err != nil {
		return nil, err
	}
	view["node_id"] = nodeID
	view["cluster_id"] = identity.ID
	role := "member"
	var primary database.Node
	elected, ok, err := database.ElectClusterPrimary(r.Context(), h.svc.serverDB, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if ok {
		primary = elected
		if elected.ID == nodeID {
			role = "primary"
		}
	} else {
		nodes, err := database.ListNodes(r.Context(), h.svc.serverDB)
		if err != nil {
			return nil, err
		}
		if len(nodes) == 0 {
			role = "primary"
			primary = database.Node{ID: nodeID, DisplayName: h.config.Server.Cluster.DisplayName, PublicURL: h.config.Server.Cluster.PublicURL}
		}
	}
	view["role"] = role
	primaryURL := strings.TrimSpace(primary.PublicURL)
	if primaryURL != "" {
		view["primary_url"] = primaryURL
		if role == "primary" || role == "member" {
			view["join_url"] = strings.TrimRight(primaryURL, "/") + h.config.APIBasePath() + h.config.AdminBasePath() + "/nodes/join"
		}
	}
	return view, nil
}
