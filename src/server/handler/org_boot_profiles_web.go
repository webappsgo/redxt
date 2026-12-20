package handler

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

type orgBootProfilesPageData struct {
	Slug         string
	Profiles     []orgBootProfileView
	Assets       []orgBootAssetOption
	WindowsISOs  []orgBootAssetOption
	WindowsISOID int64
	Profile      store.OrgBootProfile
	Asset        orgBootProfileView
	Editable     bool
}

type orgBootAssetOption struct {
	ID       int64
	Name     string
	Filename string
	Size     string
	SHA256   string
}

func (h *Handler) webOrgBootProfiles(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	profiles, _, err := h.svc.ListOrgBootProfiles(r.Context(), access.Org.ID, c.UserID, 200, 0)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	data := orgBootProfilesPageData{Slug: access.Org.Slug, Editable: access.Role.Can(user.PermOrgSettings)}
	for _, profile := range profiles {
		view, viewErr := h.orgBootProfileView(r, profile)
		if viewErr != nil {
			h.orgError(w, r, access, viewErr)
			return
		}
		data.Profiles = append(data.Profiles, view)
	}
	h.render(w, r, http.StatusOK, "orgbootprofiles", access.Org.Name+" boot profiles", data)
}

func (h *Handler) webOrgBootProfileAddPage(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Role.Can(user.PermOrgSettings) {
		h.orgError(w, r, access, service.ErrForbidden)
		return
	}
	assets, err := h.orgBootAssetOptions(r)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	h.render(w, r, http.StatusOK, "orgbootprofileform", "Add boot profile", orgBootProfilesPageData{
		Slug: access.Org.Slug, Assets: assets, WindowsISOs: windowsBootISOOptions(assets), Editable: true,
		Profile: store.OrgBootProfile{Architecture: "amd64", Firmware: "uefi", BootSelection: json.RawMessage(`{}`), AccessPolicy: json.RawMessage(`{}`)},
	})
}

func (h *Handler) webOrgBootProfileCreate(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Role.Can(user.PermOrgSettings) {
		h.orgError(w, r, access, service.ErrForbidden)
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	input, err := orgBootProfileForm(r)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if _, err := h.publishedBootAsset(r, input.AssetID); err != nil {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if err := h.validatePXEWindowsISO(r, input.BootSelection); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	profile, err := h.svc.CreateOrgBootProfile(r.Context(), access.Org.ID, c.UserID, input)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/boot-profiles/"+strconv.FormatInt(profile.ID, 10))
}

func (h *Handler) webOrgBootProfilePage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	profileID, valid := pathID(r, "profile_id")
	if !valid {
		notFound(w)
		return
	}
	profile, err := h.svc.OrgBootProfile(r.Context(), access.Org.ID, c.UserID, profileID)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	view, err := h.orgBootProfileView(r, profile)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	data := orgBootProfilesPageData{Slug: access.Org.Slug, Profile: profile, Asset: view, Editable: access.Role.Can(user.PermOrgSettings)}
	data.WindowsISOID, _ = service.OrgPXEWindowsISOAssetID(profile.BootSelection)
	if data.Editable {
		data.Assets, err = h.orgBootAssetOptions(r)
		if err != nil {
			h.orgError(w, r, access, err)
			return
		}
		data.WindowsISOs = windowsBootISOOptions(data.Assets)
	}
	h.render(w, r, http.StatusOK, "orgbootprofileform", profile.Name, data)
}

func (h *Handler) webOrgBootProfileSave(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Role.Can(user.PermOrgSettings) {
		h.orgError(w, r, access, service.ErrForbidden)
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	profileID, valid := pathID(r, "profile_id")
	if !valid {
		notFound(w)
		return
	}
	input, err := orgBootProfileForm(r)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if _, err := h.publishedBootAsset(r, input.AssetID); err != nil {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if err := h.validatePXEWindowsISO(r, input.BootSelection); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	_, err = h.svc.UpdateOrgBootProfile(r.Context(), access.Org.ID, c.UserID, profileID, service.OrgBootProfilePatch{
		Name: &input.Name, AssetID: &input.AssetID, Architecture: &input.Architecture,
		Firmware: &input.Firmware, BootSelection: input.BootSelection, AccessPolicy: input.AccessPolicy,
	})
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/boot-profiles/"+strconv.FormatInt(profileID, 10))
}

func (h *Handler) orgBootAssetOptions(r *http.Request) ([]orgBootAssetOption, error) {
	if h.admin == nil {
		return nil, service.ErrNotFound
	}
	assets, err := h.admin.ListPublishedBootAssets(r.Context(), 200, 0)
	if err != nil {
		return nil, err
	}
	options := make([]orgBootAssetOption, 0, len(assets))
	for _, asset := range assets {
		options = append(options, orgBootAssetOption{ID: asset.ID, Name: asset.Name, Filename: asset.OriginalFilename, Size: config.ByteSize(asset.SizeBytes).String(), SHA256: asset.SHA256})
	}
	return options, nil
}

func windowsBootISOOptions(assets []orgBootAssetOption) []orgBootAssetOption {
	options := make([]orgBootAssetOption, 0)
	for _, asset := range assets {
		if strings.EqualFold(filepath.Ext(asset.Filename), ".iso") {
			options = append(options, asset)
		}
	}
	return options
}

func (h *Handler) validatePXEWindowsISO(r *http.Request, selection json.RawMessage) error {
	assetID, configured := service.OrgPXEWindowsISOAssetID(selection)
	if !configured {
		return nil
	}
	asset, err := h.publishedBootAsset(r, assetID)
	if err != nil {
		return service.ErrNotFound
	}
	if !strings.EqualFold(filepath.Ext(asset.OriginalFilename), ".iso") {
		return service.ErrValidation
	}
	return nil
}

func orgBootProfileForm(r *http.Request) (service.OrgBootProfileInput, error) {
	assetID, err := strconv.ParseInt(strings.TrimSpace(formValue(r, "asset_id")), 10, 64)
	if err != nil || assetID < 1 {
		return service.OrgBootProfileInput{}, service.ErrValidation
	}
	selection := strings.TrimSpace(formValue(r, "boot_selection"))
	policy := strings.TrimSpace(formValue(r, "access_policy"))
	if selection == "" {
		selection = "{}"
	}
	if policy == "" {
		policy = "{}"
	}
	windowsISOID := int64(0)
	if value := strings.TrimSpace(formValue(r, "windows_iso_asset_id")); value != "" {
		windowsISOID, err = strconv.ParseInt(value, 10, 64)
		if err != nil || windowsISOID < 1 {
			return service.OrgBootProfileInput{}, service.ErrValidation
		}
	}
	bootSelection, err := service.OrgPXESelectionWithWindowsISO(json.RawMessage(selection), windowsISOID)
	if err != nil {
		return service.OrgBootProfileInput{}, service.ErrValidation
	}
	return service.OrgBootProfileInput{
		Name: strings.TrimSpace(formValue(r, "name")), AssetID: assetID,
		Architecture: strings.TrimSpace(formValue(r, "architecture")), Firmware: strings.TrimSpace(formValue(r, "firmware")),
		BootSelection: bootSelection, AccessPolicy: json.RawMessage(policy),
	}, nil
}
