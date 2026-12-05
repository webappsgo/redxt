package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/avatar"
	"github.com/webappsgo/redxt/src/service"
)

func (h *Handler) apiUserAvatar(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		settings, err := h.svc.UserAvatarSettings(r.Context(), c.UserID)
		if err != nil {
			sendErr(w, err)
			return
		}
		if h.trackingOverlayRequest(r) {
			settings = localAvatarSettings(settings)
		}
		sendOK(w, settings)
	case http.MethodPost:
		settings, err := h.uploadAvatar(r, func(data []byte) (any, error) { return h.svc.UploadUserAvatar(r.Context(), c.UserID, data) })
		if err != nil {
			sendErr(w, err)
			return
		}
		sendOK(w, settings)
	case http.MethodPatch:
		var body struct {
			Type string `json:"type"`
		}
		if _, err := bind(r, &body); err != nil {
			badRequest(w)
			return
		}
		settings, err := h.svc.SetUserAvatar(r.Context(), c.UserID, body.Type)
		if err != nil {
			sendErr(w, err)
			return
		}
		sendOK(w, settings)
	case http.MethodDelete:
		settings, err := h.svc.SetUserAvatar(r.Context(), c.UserID, "gravatar")
		if err != nil {
			sendErr(w, err)
			return
		}
		sendOK(w, settings)
	}
}

func (h *Handler) apiOrgAvatar(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	viewer, _ := currentUser(r)
	if r.Method == http.MethodGet {
		settings, err := h.svc.OrgAvatarSettings(r.Context(), slug, viewer.UserID)
		if err != nil {
			sendErr(w, err)
			return
		}
		if h.trackingOverlayRequest(r) {
			settings = localAvatarSettings(settings)
		}
		sendOK(w, settings)
		return
	}
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodPost:
		settings, err := h.uploadAvatar(r, func(data []byte) (any, error) { return h.svc.UploadOrgAvatar(r.Context(), slug, c.UserID, data) })
		if err != nil {
			sendErr(w, err)
			return
		}
		sendOK(w, settings)
	case http.MethodPatch:
		var body struct {
			Type string `json:"type"`
		}
		if _, err := bind(r, &body); err != nil {
			badRequest(w)
			return
		}
		settings, err := h.svc.SetOrgAvatar(r.Context(), slug, c.UserID, body.Type)
		if err != nil {
			sendErr(w, err)
			return
		}
		sendOK(w, settings)
	case http.MethodDelete:
		settings, err := h.svc.SetOrgAvatar(r.Context(), slug, c.UserID, "gravatar")
		if err != nil {
			sendErr(w, err)
			return
		}
		sendOK(w, settings)
	}
}

func (h *Handler) uploadAvatar(r *http.Request, save func([]byte) (any, error)) (any, error) {
	r.Body = http.MaxBytesReader(nil, r.Body, avatar.MaxUploadBytes+64*1024)
	if err := r.ParseMultipartForm(avatar.MaxUploadBytes + 64*1024); err != nil {
		return nil, err
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, avatar.MaxUploadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > avatar.MaxUploadBytes {
		return nil, avatar.ErrTooLarge
	}
	return save(data)
}

func (h *Handler) serveAvatar(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/uploads/avatars/"), "_")
	if len(parts) != 3 {
		http.NotFound(w, r)
		return
	}
	kind := parts[0]
	idText := strings.TrimSuffix(parts[2], ".png")
	if !strings.HasSuffix(parts[2], ".png") {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	size := idText
	if size != "original" && size != "256" && size != "128" && size != "64" && size != "32" {
		http.NotFound(w, r)
		return
	}
	viewer, _ := currentUser(r)
	var asset avatar.Asset
	switch kind {
	case "user":
		asset, err = h.svc.UserAvatarAssetForViewer(r.Context(), id, viewer.UserID)
	case "org":
		asset, err = h.svc.OrgAvatarAssetByIDForViewer(r.Context(), id, viewer.UserID)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data := asset.Original
	if size != "original" {
		n, _ := strconv.Atoi(size)
		data = asset.Variants[n]
	}
	if len(data) == 0 {
		http.NotFound(w, r)
		return
	}
	hash := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(hash[:]) + `"`
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("ETag", etag)
	if viewer.UserID == 0 {
		w.Header().Set("Cache-Control", "public, max-age=300")
	} else {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func localAvatarSettings(settings service.AvatarSettings) service.AvatarSettings {
	if settings.Type != "gravatar" {
		return settings
	}
	const fallback = "/static/icons/icon-128.png"
	return service.AvatarSettings{Type: "gravatar", URLs: map[string]string{
		"original": fallback, "256": fallback, "128": fallback, "64": fallback, "32": fallback,
		"size256": fallback, "size128": fallback, "size64": fallback, "size32": fallback,
	}}
}
