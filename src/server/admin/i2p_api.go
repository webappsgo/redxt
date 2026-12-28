package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/overlay"
	"github.com/webappsgo/redxt/src/security"
)

type i2pSettingsUpdate struct {
	Enabled    *bool   `json:"enabled"`
	Binary     *string `json:"binary"`
	SAMAddress *string `json:"sam_address"`
}

type i2pSettingsView struct {
	Enabled    bool   `json:"enabled"`
	Binary     string `json:"binary"`
	SAMAddress string `json:"sam_address"`
}

type i2pAPIStatus struct {
	State         string `json:"state"`
	Provider      string `json:"provider"`
	BinaryPath    string `json:"binary_path"`
	SAMAddress    string `json:"sam_address"`
	Address       string `json:"eepsite_address"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

type i2pSettingError struct {
	field   string
	message string
}

func (e *i2pSettingError) Error() string { return e.message }

func (h *Handler) apiI2P(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = apierror.SendOK(w, map[string]any{
			"status": i2pStatusValue(h),
			"config": i2pSettingsView{
				Enabled: h.config.Server.I2P.Enabled, Binary: h.config.Server.I2P.Binary,
				SAMAddress: h.config.Server.I2P.SAMAddress,
			},
		})
	case http.MethodPatch:
		if !torAPICanWrite(w, auth) {
			return
		}
		var update i2pSettingsUpdate
		if err := decodeI2PJSON(w, r, &update); err != nil {
			return
		}
		previous := h.config.Server.I2P
		if err := applyI2PSettings(&h.config.Server.I2P, update); err != nil {
			field := "settings"
			var settingErr *i2pSettingError
			if errors.As(err, &settingErr) {
				field = settingErr.field
			}
			torValidationError(w, field, err.Error())
			return
		}
		if err := h.config.Save(); err != nil {
			h.config.Server.I2P = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		if err := h.applyI2PConfig(h.config.Server.I2P); err != nil {
			h.config.Server.I2P = previous
			_ = h.config.Save()
			_ = h.applyI2PConfig(previous)
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		h.auditAPI(r.Context(), "i2p.settings_updated", torAPIActor(auth), map[string]any{"settings": i2pSettings(&h.config.Server.I2P)}, true)
		_ = apierror.SendOK(w, map[string]any{"success": true, "status": i2pStatusValue(h)})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiI2PValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if _, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token)); !ok {
		return
	}
	var update i2pSettingsUpdate
	if err := decodeI2PJSON(w, r, &update); err != nil {
		return
	}
	copy := h.config.Server.I2P
	if err := applyI2PSettings(&copy, update); err != nil {
		field := "settings"
		var settingErr *i2pSettingError
		if errors.As(err, &settingErr) {
			field = settingErr.field
		}
		_ = apierror.SendOK(w, map[string]any{"valid": false, "errors": []map[string]string{{"field": field, "message": err.Error()}}})
		return
	}
	_ = apierror.SendOK(w, map[string]any{"valid": true, "errors": []map[string]string{}})
}

func (h *Handler) apiI2PRegenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !torAPICanWrite(w, auth) {
		return
	}
	manager := currentI2PManager(h)
	var err error
	if h.i2pRegenerate != nil {
		err = h.i2pRegenerate()
	} else if manager == nil {
		err = errors.New("I2P manager is unavailable")
	} else {
		_, err = manager.RegenerateAddress()
	}
	if err != nil {
		h.auditAPI(r.Context(), "i2p.address_regenerated", torAPIActor(auth), nil, false)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "i2p.address_regenerated", torAPIActor(auth), nil, true)
	_ = apierror.SendOK(w, map[string]any{"success": true, "status": i2pStatusValue(h)})
}

func (h *Handler) apiI2PRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !torAPICanWrite(w, auth) {
		return
	}
	if !h.config.Server.I2P.Enabled {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	if err := h.applyI2PConfig(h.config.Server.I2P); err != nil {
		h.auditAPI(r.Context(), "i2p.restarted", torAPIActor(auth), nil, false)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "i2p.restarted", torAPIActor(auth), nil, true)
	_ = apierror.SendOK(w, map[string]any{"success": true, "status": i2pStatusValue(h)})
}

func applyI2PSettings(current *config.I2P, update i2pSettingsUpdate) error {
	if update.Enabled == nil && update.Binary == nil && update.SAMAddress == nil {
		return &i2pSettingError{field: "settings", message: "at least one I2P setting is required"}
	}
	if update.Binary != nil && strings.ContainsRune(*update.Binary, '\x00') {
		return &i2pSettingError{field: "binary", message: "binary path must not contain a NUL byte"}
	}
	if update.SAMAddress != nil && *update.SAMAddress != "" {
		host, portText, err := net.SplitHostPort(*update.SAMAddress)
		port, portErr := strconv.Atoi(portText)
		if err != nil || strings.TrimSpace(host) == "" || portErr != nil || port < 1 || port > 65535 {
			return &i2pSettingError{field: "sam_address", message: "SAM address must be a host:port pair or empty"}
		}
	}
	if update.Enabled != nil {
		current.Enabled = *update.Enabled
	}
	if update.Binary != nil {
		current.Binary = *update.Binary
	}
	if update.SAMAddress != nil {
		current.SAMAddress = *update.SAMAddress
	}
	return nil
}

func decodeI2PJSON(w http.ResponseWriter, r *http.Request, value any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
			return err
		}
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			field := typeErr.Field
			if field == "" {
				field = "settings"
			}
			torValidationError(w, field, "has an invalid type")
			return err
		}
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func i2pSettings(cfg *config.I2P) i2pSettingsView {
	return i2pSettingsView{Enabled: cfg.Enabled, Binary: cfg.Binary, SAMAddress: cfg.SAMAddress}
}

func i2pStatusValue(h *Handler) i2pAPIStatus {
	status := i2pAPIStatus{State: "no_provider"}
	if !h.config.Server.I2P.Enabled {
		status.State = "disabled"
		return status
	}
	if manager := currentI2PManager(h); manager != nil {
		value := manager.Status()
		return i2pAPIStatus{
			State: value.State, Provider: value.Provider, BinaryPath: value.BinaryPath,
			SAMAddress: value.SAMAddress, Address: value.Address, UptimeSeconds: value.UptimeSeconds,
		}
	}
	return status
}

func currentI2PManager(h *Handler) *overlay.I2PManager {
	if h == nil || h.i2pManager == nil {
		return nil
	}
	return h.i2pManager()
}

func (h *Handler) applyI2PConfig(cfg config.I2P) error {
	if h.i2pConfigChanged != nil {
		return h.i2pConfigChanged(cfg)
	}
	manager := currentI2PManager(h)
	if manager == nil {
		if cfg.Enabled {
			return errors.New("I2P manager is unavailable")
		}
		return nil
	}
	return manager.UpdateConfig(&cfg)
}
