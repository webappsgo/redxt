package admin

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/overlay"
	"github.com/webappsgo/redxt/src/security"
)

type torVanityRequest struct {
	Prefix  string `json:"prefix"`
	Workers int    `json:"workers"`
}

type torVanityApplyRequest struct {
	Address string `json:"address"`
}

func (h *Handler) apiTorVanity(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	manager := currentTorManager(h)
	switch r.Method {
	case http.MethodGet:
		if manager == nil {
			_ = apierror.SendOK(w, map[string]any{"state": "idle", "candidates": []string{}})
			return
		}
		_ = apierror.SendOK(w, manager.VanityStatus())
	case http.MethodPost:
		if !torAPICanWrite(w, auth) {
			return
		}
		var request torVanityRequest
		if err := decodeTorJSON(w, r, &request); err != nil {
			return
		}
		if manager == nil {
			_ = apierror.SendErrorCode(w, apierror.CodeConflict)
			return
		}
		if err := manager.StartVanity(request.Prefix, request.Workers); err != nil {
			status := manager.VanityStatus()
			if status.State == "running" {
				conflict := apierror.Newf(apierror.CodeConflict, "vanity search for prefix %q is already running", status.Prefix)
				_ = apierror.SendError(w, conflict)
				return
			}
			field := "prefix"
			if strings.Contains(err.Error(), "workers") {
				field = "workers"
			}
			torValidationError(w, field, err.Error())
			return
		}
		h.auditAPI(r.Context(), "tor.vanity_started", torAPIActor(auth), map[string]any{"prefix": request.Prefix, "workers": request.Workers}, true)
		_ = apierror.SendOK(w, manager.VanityStatus())
	case http.MethodDelete:
		if !torAPICanWrite(w, auth) {
			return
		}
		canceled := manager != nil && manager.CancelVanity()
		h.auditAPI(r.Context(), "tor.vanity_canceled", torAPIActor(auth), map[string]any{"canceled": canceled}, true)
		_ = apierror.SendOK(w, map[string]any{"canceled": canceled})
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) apiTorVanityApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !torAPICanWrite(w, auth) {
		return
	}
	var request torVanityApplyRequest
	if err := decodeTorJSON(w, r, &request); err != nil {
		return
	}
	manager := currentTorManager(h)
	if manager == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	address, err := manager.ApplyVanity(request.Address)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	h.auditAPI(r.Context(), "tor.address_applied", torAPIActor(auth), map[string]any{"address": address, "source": "vanity"}, true)
	_ = apierror.SendOK(w, map[string]any{"success": true, "address": address, "status": torStatusValue(h)})
}

func (h *Handler) apiTorRegenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !torAPICanWrite(w, auth) {
		return
	}
	manager := currentTorManager(h)
	if manager == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	address, err := manager.RegenerateAddress()
	if err != nil {
		h.auditAPI(r.Context(), "tor.address_regenerated", torAPIActor(auth), nil, false)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "tor.address_regenerated", torAPIActor(auth), map[string]any{"address": address}, true)
	_ = apierror.SendOK(w, map[string]any{"success": true, "address": address, "status": torStatusValue(h)})
}

func (h *Handler) apiTorRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !torAPICanWrite(w, auth) {
		return
	}
	manager := currentTorManager(h)
	if manager == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	if err := manager.Restart(); err != nil {
		h.auditAPI(r.Context(), "tor.restarted", torAPIActor(auth), nil, false)
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	h.auditAPI(r.Context(), "tor.restarted", torAPIActor(auth), nil, true)
	_ = apierror.SendOK(w, map[string]any{"success": true, "status": torStatusValue(h)})
}

func (h *Handler) apiTorImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok || !torAPICanWrite(w, auth) {
		return
	}
	manager := currentTorManager(h)
	if manager == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])) != "multipart/form-data" || params["boundary"] == "" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	reader := multipart.NewReader(r.Body, params["boundary"])
	secret, public, hostname, err := readTorImportFiles(reader)
	if err != nil {
		validation := apierror.Newf(apierror.CodeValidationFailed, "key import: %s", err)
		validation.HTTPStatusCode = http.StatusUnprocessableEntity
		_ = apierror.SendError(w, validation)
		return
	}
	if _, err := overlay.ValidateTorKeyFiles(secret, public, hostname); err != nil {
		validation := apierror.Newf(apierror.CodeValidationFailed, "key import: %s", err)
		validation.HTTPStatusCode = http.StatusUnprocessableEntity
		_ = apierror.SendError(w, validation)
		return
	}
	address, err := manager.ApplyKeys(secret)
	if err != nil {
		h.auditAPI(r.Context(), "tor.keys_imported", torAPIActor(auth), nil, false)
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	h.auditAPI(r.Context(), "tor.keys_imported", torAPIActor(auth), map[string]any{"address": address}, true)
	_ = apierror.SendOK(w, map[string]any{"success": true, "address": address, "status": torStatusValue(h)})
}

func readTorImportFiles(reader *multipart.Reader) ([]byte, []byte, []byte, error) {
	files := make(map[string][]byte)
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, nil, err
		}
		name := filepath.Base(part.FileName())
		contents, err := io.ReadAll(io.LimitReader(part, 1<<16+1))
		_ = part.Close()
		if err != nil || len(contents) > 1<<16 {
			return nil, nil, nil, fmt.Errorf("key file is too large or unreadable")
		}
		if strings.EqualFold(filepath.Ext(name), ".zip") {
			archive, zipErr := zip.NewReader(bytes.NewReader(contents), int64(len(contents)))
			if zipErr != nil {
				return nil, nil, nil, fmt.Errorf("invalid key archive")
			}
			for _, file := range archive.File {
				if file.FileInfo().IsDir() || filepath.Base(file.Name) != file.Name {
					return nil, nil, nil, fmt.Errorf("key archive contains an unsafe path")
				}
				if !torKeyImportName(file.Name) {
					return nil, nil, nil, fmt.Errorf("key archive contains an unexpected file")
				}
				if _, exists := files[file.Name]; exists {
					return nil, nil, nil, fmt.Errorf("duplicate key file")
				}
				input, openErr := file.Open()
				if openErr != nil {
					return nil, nil, nil, openErr
				}
				data, readErr := io.ReadAll(io.LimitReader(input, 1<<16+1))
				_ = input.Close()
				if readErr != nil || len(data) > 1<<16 {
					return nil, nil, nil, fmt.Errorf("key archive file is too large or unreadable")
				}
				files[file.Name] = data
			}
			continue
		}
		if !torKeyImportName(name) {
			return nil, nil, nil, fmt.Errorf("unexpected key file")
		}
		if _, exists := files[name]; exists {
			return nil, nil, nil, fmt.Errorf("duplicate key file")
		}
		files[name] = contents
	}
	secret, ok := files["hs_ed25519_secret_key"]
	if !ok {
		return nil, nil, nil, fmt.Errorf("hs_ed25519_secret_key is required")
	}
	return secret, files["hs_ed25519_public_key"], files["hostname"], nil
}

func torKeyImportName(name string) bool {
	return name == "hs_ed25519_secret_key" || name == "hs_ed25519_public_key" || name == "hostname"
}

func decodeTorJSON(w http.ResponseWriter, r *http.Request, value any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
		} else {
			_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		}
		return err
	}
	if err := decodeJSONEOF(decoder); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return err
	}
	return nil
}

func torAPICanWrite(w http.ResponseWriter, auth apiTokenAuth) bool {
	if auth.operator || auth.scope == string(security.ScopeGlobal) {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
	_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
	return false
}

func torAPIActor(auth apiTokenAuth) string {
	if auth.actor == "" {
		return "operator"
	}
	return auth.actor
}
