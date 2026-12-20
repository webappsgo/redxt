package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/security"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
)

type tftpAccessUpdate struct {
	Mode  json.RawMessage `json:"mode"`
	CIDRs json.RawMessage `json:"cidrs"`
}

var errTFTPAccessSave = errors.New("TFTP access policy save failed")

func (h *Handler) tftpAccessPageRoutes(base string) []adminPageRoute {
	return []adminPageRoute{
		{method: http.MethodGet, path: base + "/tftp/access", handler: h.tftpAccessPage},
		{method: http.MethodPost, path: base + "/tftp/access", handler: h.saveTFTPAccessPage},
	}
}

func (h *Handler) apiTFTPAccess(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if !h.requireGlobalAdminAPI(w, auth) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		mode, cidrs, err := tftpservice.NormalizeSourcePolicy(h.config.TFTP.AccessCIDRs)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, map[string]any{"mode": mode, "cidrs": cidrs})
	case http.MethodPatch:
		var update tftpAccessUpdate
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&update); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
			} else {
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			}
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			return
		}
		var entries []string
		switch {
		case len(update.Mode) > 0 && len(update.CIDRs) == 0 && strings.TrimSpace(string(update.Mode)) != "null":
			var mode string
			if err := json.Unmarshal(update.Mode, &mode); err != nil {
				_ = sendTFTPAccessValidationError(w)
				return
			}
			switch mode {
			case "all", "private":
				entries = []string{mode}
			default:
				_ = sendTFTPAccessValidationError(w)
				return
			}
		case len(update.Mode) == 0 && len(update.CIDRs) > 0:
			if err := json.Unmarshal(update.CIDRs, &entries); err != nil || len(entries) == 0 {
				_ = sendTFTPAccessValidationError(w)
				return
			}
		default:
			_ = sendTFTPAccessValidationError(w)
			return
		}
		mode, cidrs, _, err := h.saveTFTPAccess(entries)
		if err != nil {
			if errors.Is(err, errTFTPAccessSave) {
				_ = apierror.SendErrorCode(w, apierror.CodeServerError)
				return
			}
			_ = sendTFTPAccessValidationError(w)
			return
		}
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		h.auditAPI(r.Context(), "tftp.access_policy_updated", actor, map[string]any{"mode": mode, "cidrs": cidrs}, true)
		w.Header().Set("Cache-Control", "no-store")
		_ = apierror.SendOK(w, map[string]any{"mode": mode, "cidrs": cidrs})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) saveTFTPAccess(entries []string) (string, []string, tftpservice.SourcePolicy, error) {
	mode, cidrs, err := tftpservice.NormalizeSourcePolicy(entries)
	if err != nil {
		return "", nil, tftpservice.SourcePolicy{}, err
	}
	canonical := cidrs
	if mode != "custom" {
		canonical = []string{mode}
	}
	policy, err := tftpservice.ParseSourcePolicy(canonical)
	if err != nil {
		return "", nil, tftpservice.SourcePolicy{}, err
	}
	previous := append([]string(nil), h.config.TFTP.AccessCIDRs...)
	h.config.TFTP.AccessCIDRs = canonical
	if err := h.config.Save(); err != nil {
		h.config.TFTP.AccessCIDRs = previous
		return "", nil, tftpservice.SourcePolicy{}, fmt.Errorf("%w: %v", errTFTPAccessSave, err)
	}
	if h.tftpPolicyChanged != nil {
		h.tftpPolicyChanged(policy)
	}
	return mode, cidrs, policy, nil
}

type tftpAccessPageData struct {
	Mode  string
	CIDRs string
	Error string
}

func (h *Handler) tftpAccessPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	mode, cidrs, err := tftpservice.NormalizeSourcePolicy(h.config.TFTP.AccessCIDRs)
	if err != nil {
		h.renderTFTPAccess(w, r, http.StatusInternalServerError, tftpAccessPageData{Error: h.translate(w, r, "admin_tftp.save_error")}, "")
		return
	}
	data := tftpAccessPageData{Mode: mode, CIDRs: strings.Join(cidrs, "\n")}
	notice := ""
	if r.URL.Query().Get("result") == "saved" {
		notice = h.translate(w, r, "admin_tftp.saved")
	}
	h.renderTFTPAccess(w, r, http.StatusOK, data, notice)
}

func (h *Handler) saveTFTPAccessPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		data := tftpAccessPageData{}
		data.Error = h.translate(w, r, "admin_tftp.invalid")
		h.renderTFTPAccess(w, r, http.StatusBadRequest, data, "")
		return
	}
	data := tftpAccessPageData{Mode: formValue(r, "mode"), CIDRs: formValue(r, "cidrs")}
	var entries []string
	switch data.Mode {
	case "all", "private":
		entries = []string{data.Mode}
	case "custom":
		entries = append(entries, strings.Fields(strings.NewReplacer(",", " ", "\r", " ").Replace(data.CIDRs))...)
		if len(entries) == 0 {
			data.Error = h.translate(w, r, "admin_tftp.invalid")
			h.renderTFTPAccess(w, r, http.StatusUnprocessableEntity, data, "")
			return
		}
	default:
		data.Error = h.translate(w, r, "admin_tftp.invalid")
		h.renderTFTPAccess(w, r, http.StatusUnprocessableEntity, data, "")
		return
	}
	mode, cidrs, _, err := h.saveTFTPAccess(entries)
	if err != nil {
		if errors.Is(err, errTFTPAccessSave) {
			data.Error = h.translate(w, r, "admin_tftp.save_error")
			h.renderTFTPAccess(w, r, http.StatusInternalServerError, data, "")
			return
		}
		data.Error = h.translate(w, r, "admin_tftp.invalid")
		h.renderTFTPAccess(w, r, http.StatusUnprocessableEntity, data, "")
		return
	}
	if h.audit != nil {
		h.audit("tftp.access_policy_updated", admin.Username, map[string]any{"mode": mode, "cidrs": cidrs}, true)
	}
	redirect(w, r, h.config.AdminBasePath()+"/tftp/access?result=saved")
}

func (h *Handler) renderTFTPAccess(w http.ResponseWriter, r *http.Request, status int, data tftpAccessPageData, notice string) {
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	page := h.page(w, r, h.translate(w, r, "admin_tftp.title"), data)
	page.Notice = notice
	if err := h.templates.Render(w, status, "admintftpaccess", page); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func sendTFTPAccessValidationError(w http.ResponseWriter) error {
	validation := apierror.New(apierror.CodeValidationFailed)
	validation.HTTPStatusCode = http.StatusUnprocessableEntity
	return apierror.SendError(w, validation)
}
