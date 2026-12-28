package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/overlay"
	"github.com/webappsgo/redxt/src/security"
)

type torSettingsUpdate struct {
	Enabled             *bool `json:"enabled"`
	UseNetwork          *bool `json:"use_network"`
	AllowUserPreference *bool `json:"allow_user_preference"`
}

type torSettingsView struct {
	Enabled             bool `json:"enabled"`
	UseNetwork          bool `json:"use_network"`
	AllowUserPreference bool `json:"allow_user_preference"`
}

type torAPIStatus struct {
	State          string `json:"state"`
	BinaryPath     string `json:"binary_path"`
	BinaryVersion  string `json:"binary_version"`
	OnionAddress   string `json:"onion_address"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	CircuitsActive int    `json:"circuits_active"`
}

func (h *Handler) apiTor(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		status := torAPIStatus{State: "not_installed"}
		if !h.config.Server.Tor.Enabled {
			status.State = "disabled"
		} else if manager := currentTorManager(h); manager != nil {
			state := manager.Status()
			status = torAPIStatus{
				State: state.State, BinaryPath: state.BinaryPath, BinaryVersion: state.BinaryVersion,
				OnionAddress: state.OnionAddress, UptimeSeconds: state.UptimeSeconds, CircuitsActive: state.CircuitsActive,
			}
		}
		_ = apierror.SendOK(w, map[string]any{
			"status": status,
			"config": torSettingsView{
				Enabled: h.config.Server.Tor.Enabled, UseNetwork: h.config.Server.Tor.UseNetwork,
				AllowUserPreference: h.config.Server.Tor.AllowUserPreference,
			},
		})
	case http.MethodPatch:
		if !auth.operator && auth.scope != string(security.ScopeGlobal) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		var update torSettingsUpdate
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&update); err != nil {
			var sizeErr *http.MaxBytesError
			if errors.As(err, &sizeErr) {
				_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
				return
			}
			var typeErr *json.UnmarshalTypeError
			if errors.As(err, &typeErr) {
				field := typeErr.Field
				if field == "" {
					field = "settings"
				}
				torValidationError(w, field, "Must be true or false")
			} else {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			}
			return
		}
		if err := decodeJSONEOF(decoder); err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		previous := *h.config
		if err := applyTorSettings(&h.config.Server.Tor, update); err != nil {
			torValidationError(w, "settings", err.Error())
			return
		}
		if err := h.config.Save(); err != nil {
			*h.config = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		var applyErr error
		if h.torConfigChanged != nil {
			applyErr = h.torConfigChanged(h.config.Server.Tor)
		} else if manager := currentTorManager(h); manager != nil {
			applyErr = manager.UpdateConfig(&h.config.Server.Tor)
		}
		if applyErr != nil {
			*h.config = previous
			_ = h.config.Save()
			if h.torConfigChanged != nil {
				_ = h.torConfigChanged(h.config.Server.Tor)
			} else if manager := currentTorManager(h); manager != nil {
				_ = manager.UpdateConfig(&h.config.Server.Tor)
			}
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		h.auditAPI(r.Context(), "tor.settings_updated", actor, map[string]any{"settings": torSettings(&h.config.Server.Tor)}, true)
		_ = apierror.SendOK(w, map[string]any{"success": true, "message": "Configuration saved. Tor restarting...", "status": torStatusValue(h)})
	case http.MethodPost:
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiTorValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if _, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token)); !ok {
		return
	}
	var update torSettingsUpdate
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&update); err != nil {
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
			return
		}
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		field := typeErr.Field
		if field == "" {
			field = "settings"
		}
		_ = apierror.SendOK(w, map[string]any{"valid": false, "errors": []map[string]string{{"field": field, "message": "Must be true or false"}}})
		return
	}
	if err := decodeJSONEOF(decoder); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	copy := h.config.Server.Tor
	if err := applyTorSettings(&copy, update); err != nil {
		_ = apierror.SendOK(w, map[string]any{"valid": false, "errors": []map[string]string{{"field": "settings", "message": err.Error()}}})
		return
	}
	_ = apierror.SendOK(w, map[string]any{"valid": true, "errors": []map[string]string{}})
}

func applyTorSettings(current *config.Tor, update torSettingsUpdate) error {
	if update.Enabled == nil && update.UseNetwork == nil && update.AllowUserPreference == nil {
		return errors.New("at least one Tor setting is required")
	}
	if update.Enabled != nil {
		current.Enabled = *update.Enabled
	}
	if update.UseNetwork != nil {
		current.UseNetwork = *update.UseNetwork
	}
	if update.AllowUserPreference != nil {
		current.AllowUserPreference = *update.AllowUserPreference
	}
	return nil
}

func torSettings(cfg *config.Tor) torSettingsView {
	return torSettingsView{Enabled: cfg.Enabled, UseNetwork: cfg.UseNetwork, AllowUserPreference: cfg.AllowUserPreference}
}

func torStatusValue(h *Handler) torAPIStatus {
	if !h.config.Server.Tor.Enabled {
		return torAPIStatus{State: "disabled"}
	}
	if manager := currentTorManager(h); manager != nil {
		state := manager.Status()
		return torAPIStatus{State: state.State, BinaryPath: state.BinaryPath, BinaryVersion: state.BinaryVersion, OnionAddress: state.OnionAddress, UptimeSeconds: state.UptimeSeconds, CircuitsActive: state.CircuitsActive}
	}
	return torAPIStatus{State: "not_installed"}
}

func currentTorManager(h *Handler) *overlay.TorManager {
	if h == nil || h.torManager == nil {
		return nil
	}
	return h.torManager()
}

func torValidationError(w http.ResponseWriter, field, message string) {
	validation := apierror.Newf(apierror.CodeValidationFailed, "%s: %s", field, message)
	validation.HTTPStatusCode = http.StatusUnprocessableEntity
	validation.Details = map[string]any{"field": field}
	_ = apierror.SendError(w, validation)
}

func decodeJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}
