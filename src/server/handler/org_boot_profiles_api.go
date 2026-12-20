package handler

import (
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

type orgBootProfileView struct {
	store.OrgBootProfile
	Asset      orgBootAssetView  `json:"asset"`
	WindowsISO *orgBootAssetView `json:"windows_iso_asset,omitempty"`
}

type orgBootAssetView struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	OriginalFilename   string `json:"original_filename"`
	SizeBytes          int64  `json:"size_bytes"`
	SHA256             string `json:"sha256"`
	SourceKind         string `json:"source_kind"`
	SourceHost         string `json:"source_host,omitempty"`
	State              string `json:"state"`
	VerificationStatus string `json:"verification_status"`
}

func (h *Handler) apiListOrgBootProfiles(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, perPage, ok := domainListPage(r)
	if !ok || page > int(^uint(0)>>1)/perPage {
		badRequest(w)
		return
	}
	profiles, total, err := h.svc.ListOrgBootProfiles(r.Context(), access.Org.ID, c.UserID, perPage, (page-1)*perPage)
	if err != nil {
		sendErr(w, err)
		return
	}
	items := make([]orgBootProfileView, 0, len(profiles))
	for _, profile := range profiles {
		view, err := h.orgBootProfileView(r, profile)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		items = append(items, view)
	}
	_ = apierror.SendOKWithPagination(w, items, listPagination{Page: page, PerPage: perPage, Total: total, TotalPages: (total + perPage - 1) / perPage})
}

func (h *Handler) apiCreateOrgBootProfile(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if !access.Role.Can(user.PermOrgSettings) {
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	if isForm(r) {
		badRequest(w)
		return
	}
	var input service.OrgBootProfileInput
	if _, err := bind(r, &input); err != nil {
		badRequest(w)
		return
	}
	if _, err := h.publishedBootAsset(r, input.AssetID); err != nil {
		notFound(w)
		return
	}
	if err := h.validatePXEWindowsISO(r, input.BootSelection); err != nil {
		sendErr(w, err)
		return
	}
	profile, err := h.svc.CreateOrgBootProfile(r.Context(), access.Org.ID, c.UserID, input)
	if err != nil {
		sendErr(w, err)
		return
	}
	view, err := h.orgBootProfileView(r, profile)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, view)
}

func (h *Handler) apiOrgBootProfile(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	profileID, err := strconv.ParseInt(r.PathValue("profile_id"), 10, 64)
	if err != nil || profileID < 1 {
		notFound(w)
		return
	}
	switch r.Method {
	case http.MethodGet:
		profile, err := h.svc.OrgBootProfile(r.Context(), access.Org.ID, c.UserID, profileID)
		if err != nil {
			sendErr(w, err)
			return
		}
		view, err := h.orgBootProfileView(r, profile)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, view)
	case http.MethodPatch:
		if !access.Role.Can(user.PermOrgSettings) {
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		if isForm(r) {
			badRequest(w)
			return
		}
		var patch service.OrgBootProfilePatch
		if _, err := bind(r, &patch); err != nil {
			badRequest(w)
			return
		}
		current, err := h.svc.OrgBootProfile(r.Context(), access.Org.ID, c.UserID, profileID)
		if err != nil {
			sendErr(w, err)
			return
		}
		assetID := current.AssetID
		if patch.AssetID != nil {
			assetID = *patch.AssetID
		}
		if _, err := h.publishedBootAsset(r, assetID); err != nil {
			notFound(w)
			return
		}
		selection := current.BootSelection
		if len(patch.BootSelection) > 0 {
			selection = patch.BootSelection
		}
		if err := h.validatePXEWindowsISO(r, selection); err != nil {
			sendErr(w, err)
			return
		}
		profile, err := h.svc.UpdateOrgBootProfile(r.Context(), access.Org.ID, c.UserID, profileID, patch)
		if err != nil {
			sendErr(w, err)
			return
		}
		view, err := h.orgBootProfileView(r, profile)
		if err != nil {
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		_ = apierror.SendOK(w, view)
	case http.MethodDelete:
		if err := h.svc.DeleteOrgBootProfile(r.Context(), access.Org.ID, c.UserID, profileID); err != nil {
			sendErr(w, err)
			return
		}
		_ = apierror.SendOK(w, map[string]any{"deleted": true})
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) publishedBootAsset(r *http.Request, assetID int64) (admin.BootAsset, error) {
	if h.admin == nil {
		return admin.BootAsset{}, admin.ErrNotFound
	}
	return h.admin.PublishedBootAsset(r.Context(), assetID)
}

func (h *Handler) orgBootProfileView(r *http.Request, profile store.OrgBootProfile) (orgBootProfileView, error) {
	asset, err := h.publishedBootAsset(r, profile.AssetID)
	if err != nil {
		return orgBootProfileView{}, err
	}
	view := orgBootProfileView{OrgBootProfile: profile, Asset: bootAssetPublicView(asset)}
	if windowsISOID, configured := service.OrgPXEWindowsISOAssetID(profile.BootSelection); configured {
		windowsISO, err := h.publishedBootAsset(r, windowsISOID)
		if err != nil || !strings.EqualFold(filepath.Ext(windowsISO.OriginalFilename), ".iso") {
			return orgBootProfileView{}, service.ErrNotFound
		}
		publicView := bootAssetPublicView(windowsISO)
		view.WindowsISO = &publicView
	}
	return view, nil
}

func bootAssetPublicView(asset admin.BootAsset) orgBootAssetView {
	return orgBootAssetView{
		ID: asset.ID, Name: asset.Name, OriginalFilename: asset.OriginalFilename, SizeBytes: asset.SizeBytes,
		SHA256: asset.SHA256, SourceKind: asset.SourceKind, SourceHost: asset.SourceHost,
		State: asset.State, VerificationStatus: asset.VerificationStatus,
	}
}
