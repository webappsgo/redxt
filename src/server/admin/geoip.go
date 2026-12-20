package admin

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	commonformat "github.com/webappsgo/redxt/src/common/format"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
)

var geoIPPresetName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// GeoIPDatabaseState is the read-only metadata shown by the network page
// and its API counterpart.
type GeoIPDatabaseState struct {
	ID             string `json:"id"`
	File           string `json:"file"`
	DatabaseType   string `json:"database_type"`
	BuildEpoch     uint   `json:"build_epoch"`
	Size           int64  `json:"size"`
	LastUpdated    string `json:"-"`
	BuildDisplay   string `json:"-"`
	BuildRFC3339   string `json:"-"`
	SizeDisplay    string `json:"-"`
	UpdatedDisplay string `json:"-"`
	UpdatedRFC3339 string `json:"-"`
}

type geoIPPageData struct {
	DenyCountries       string
	AllowCountries      string
	UnknownBehavior     string
	TorBehavior         string
	ContentRestrictions string
	Presets             string
	Databases           []GeoIPDatabaseState
	PresetOptions       []geoIPPresetOption
	PresetSelection     string
	PresetSource        string
	Error               string
}

type geoIPPresetOption struct {
	Name   string
	Source string
}

func (h *Handler) geoIPPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	data := h.geoIPPageData()
	lang, zone, dateFormat, timeFormat := h.adminDisplaySettings(w, r, admin.ID)
	for i := range data.Databases {
		state := &data.Databases[i]
		state.SizeDisplay = commonformat.SizeInLanguage(state.Size, lang)
		if state.BuildEpoch > 0 {
			build := formatAdminAgentTime(time.Unix(int64(state.BuildEpoch), 0).UTC(), lang, zone, dateFormat, timeFormat)
			state.BuildDisplay, state.BuildRFC3339 = build.Display, build.RFC3339
		}
		if updatedAt, err := time.Parse(time.RFC3339, state.LastUpdated); err == nil {
			updated := formatAdminAgentTime(updatedAt, lang, zone, dateFormat, timeFormat)
			state.UpdatedDisplay, state.UpdatedRFC3339 = updated.Display, updated.RFC3339
		}
	}
	if h.templates == nil {
		http.Error(w, h.translate(w, r, "admin_panel.not_found"), http.StatusNotFound)
		return
	}
	if selected := r.URL.Query().Get("preset"); selected != "" {
		source, name, ok := strings.Cut(selected, ":")
		if ok && (source == "deny" || source == "allow") {
			if codes, exists := h.config.Server.GeoIP.Presets[name]; exists {
				data.PresetSelection = selected
				data.PresetSource = source
				if source == "deny" {
					data.DenyCountries = strings.Join(codes, ", ")
				} else {
					data.AllowCountries = strings.Join(codes, ", ")
				}
			}
		}
	}
	p := h.page(w, r, "GeoIP", data)
	if r.URL.Query().Get("result") == "saved" {
		p.Notice = h.translate(w, r, "admin_geoip.saved")
	}
	if err := h.templates.Render(w, http.StatusOK, "admingeoip", p); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusInternalServerError)
	}
}

func (h *Handler) geoIPPageData() geoIPPageData {
	policy := h.config.Server.GeoIP
	restrictions, _ := json.MarshalIndent(policy.ContentRestrictions, "", "  ")
	data := geoIPPageData{
		DenyCountries:   strings.Join(policy.DenyCountries, ", "),
		AllowCountries:  strings.Join(policy.AllowCountries, ", "),
		UnknownBehavior: policy.UnknownBehavior, TorBehavior: policy.TorBehavior,
		ContentRestrictions: string(restrictions), Presets: geoIPPresetsText(policy.Presets),
	}
	if h.geoIPDatabases != nil {
		data.Databases = h.geoIPDatabases()
	}
	for name := range policy.Presets {
		data.PresetOptions = append(data.PresetOptions,
			geoIPPresetOption{Name: name, Source: "deny"},
			geoIPPresetOption{Name: name, Source: "allow"})
	}
	sort.Slice(data.PresetOptions, func(i, j int) bool {
		if data.PresetOptions[i].Name == data.PresetOptions[j].Name {
			return data.PresetOptions[i].Source < data.PresetOptions[j].Source
		}
		return data.PresetOptions[i].Name < data.PresetOptions[j].Name
	})
	return data
}

func (h *Handler) saveGeoIPPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderGeoIPError(w, r, http.StatusBadRequest)
		return
	}
	policy, err := geoIPPolicyFromForm(r, h.config.Server.GeoIP)
	if err != nil {
		h.renderGeoIPError(w, r, http.StatusUnprocessableEntity)
		return
	}
	if name := strings.TrimSpace(r.FormValue("preset_name")); name != "" {
		source := r.FormValue("preset_source")
		if !geoIPPresetName.MatchString(name) || (source != "deny" && source != "allow") {
			h.renderGeoIPError(w, r, http.StatusUnprocessableEntity)
			return
		}
		codes := policy.DenyCountries
		if source == "allow" {
			codes = policy.AllowCountries
		}
		if policy.Presets == nil {
			policy.Presets = map[string][]string{}
		}
		policy.Presets[name] = append([]string(nil), codes...)
	}
	if err := h.saveGeoIPPolicy(policy); err != nil {
		h.renderGeoIPError(w, r, http.StatusInternalServerError)
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/geoip?result=saved")
}

func (h *Handler) updateGeoIPPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	manager := h.schedulerManager()
	if manager == nil {
		h.renderGeoIPError(w, r, http.StatusServiceUnavailable)
		return
	}
	if err := manager.RunNow("geoip_update"); err != nil {
		h.renderGeoIPError(w, r, http.StatusServiceUnavailable)
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/network/geoip?result=saved")
}

func (h *Handler) renderGeoIPError(w http.ResponseWriter, r *http.Request, status int) {
	data := h.geoIPPageData()
	data.Error = h.translate(w, r, "admin_geoip.save_error")
	h.renderErr(w, r, status, "admingeoip", "GeoIP", data, data.Error)
}

func geoIPPolicyFromForm(r *http.Request, current config.GeoIP) (config.GeoIP, error) {
	policy := current
	var err error
	if policy.DenyCountries, err = parseGeoIPCountryText(r.FormValue("deny_countries")); err != nil {
		return policy, err
	}
	if policy.AllowCountries, err = parseGeoIPCountryText(r.FormValue("allow_countries")); err != nil {
		return policy, err
	}
	policy.UnknownBehavior = r.FormValue("unknown_behavior")
	policy.TorBehavior = r.FormValue("tor_behavior")
	if policy.UnknownBehavior != "allow" && policy.UnknownBehavior != "block" || policy.TorBehavior != "allow" && policy.TorBehavior != "block" {
		return policy, errors.New("invalid behavior")
	}
	if err := json.Unmarshal([]byte(r.FormValue("content_restrictions")), &policy.ContentRestrictions); err != nil {
		return policy, err
	}
	policy.ContentRestrictions, err = normalizeGeoIPRestrictions(policy.ContentRestrictions)
	if err != nil {
		return policy, err
	}
	policy.Presets, err = parseGeoIPPresets(r.FormValue("presets"))
	return policy, err
}

func parseGeoIPCountryText(value string) ([]string, error) {
	fields := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' })
	result := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, field := range fields {
		code := strings.ToUpper(strings.TrimSpace(field))
		if len(code) != 2 || !asciiLetters(code) {
			return nil, errors.New("invalid country")
		}
		if !seen[code] {
			seen[code] = true
			result = append(result, code)
		}
	}
	return result, nil
}

func normalizeGeoIPRestrictions(input map[string][]string) (map[string][]string, error) {
	result := make(map[string][]string, len(input))
	for rawCountry, rawIDs := range input {
		country := strings.ToUpper(strings.TrimSpace(rawCountry))
		if country != "UNKNOWN" && country != "TOR" && (len(country) != 2 || !asciiLetters(country)) {
			return nil, errors.New("invalid restriction country")
		}
		ids := make([]string, 0, len(rawIDs))
		seen := map[string]bool{}
		for _, raw := range rawIDs {
			id := strings.TrimSpace(raw)
			resource, canonical, ok := strings.Cut(id, ":")
			if !ok || !validGeoIPResourceID(resource, canonical) || seen[id] {
				if seen[id] && ok {
					continue
				}
				return nil, errors.New("invalid content ID")
			}
			seen[id] = true
			ids = append(ids, id)
		}
		result[country] = ids
	}
	return result, nil
}

func validGeoIPResourceID(resource, canonical string) bool {
	if len(resource) == 0 || resource[0] < 'a' || resource[0] > 'z' || canonical == "" {
		return false
	}
	if !config.GeoIPContentResourceTypeRegistered(resource) {
		return false
	}
	for _, r := range resource[1:] {
		allowed := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_'
		if !allowed {
			return false
		}
	}
	for i, r := range canonical {
		allowed := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.'
		reservedPrefix := i == 0 && (r == '_' || r == '-' || r == '.')
		if !allowed || reservedPrefix {
			return false
		}
	}
	return true
}

func parseGeoIPPresets(value string) (map[string][]string, error) {
	result := map[string][]string{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, codesText, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || !geoIPPresetName.MatchString(name) || len(result) >= 250 {
			return nil, errors.New("invalid preset")
		}
		if _, exists := result[name]; exists {
			return nil, errors.New("duplicate preset")
		}
		codes, err := parseGeoIPCountryText(codesText)
		if err != nil || len(codes) > 250 {
			return nil, errors.New("invalid preset countries")
		}
		result[name] = codes
	}
	return result, nil
}

func asciiLetters(value string) bool {
	for _, r := range value {
		allowed := r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z'
		if !allowed {
			return false
		}
	}
	return value != ""
}

func (h *Handler) saveGeoIPPolicy(policy config.GeoIP) error {
	old := h.config.Server.GeoIP
	h.config.Server.GeoIP = policy
	if err := h.config.Save(); err != nil {
		h.config.Server.GeoIP = old
		return err
	}
	if h.geoIPPolicyChanged != nil {
		h.geoIPPolicyChanged(policy)
	}
	return nil
}

type geoIPAPIView struct {
	DenyCountries       []string             `json:"deny_countries"`
	AllowCountries      []string             `json:"allow_countries"`
	UnknownBehavior     string               `json:"unknown_behavior"`
	TorBehavior         string               `json:"tor_behavior"`
	ContentRestrictions map[string][]string  `json:"content_restrictions"`
	Presets             map[string][]string  `json:"presets"`
	Databases           []GeoIPDatabaseState `json:"databases"`
}

func (h *Handler) geoIPAPIView() geoIPAPIView {
	policy := h.config.Server.GeoIP
	view := geoIPAPIView{
		DenyCountries: policy.DenyCountries, AllowCountries: policy.AllowCountries,
		UnknownBehavior: policy.UnknownBehavior, TorBehavior: policy.TorBehavior,
		ContentRestrictions: policy.ContentRestrictions, Presets: policy.Presets,
	}
	if h.geoIPDatabases != nil {
		view.Databases = h.geoIPDatabases()
	}
	return view
}

type geoIPAPIUpdate struct {
	DenyCountries       *[]string            `json:"deny_countries"`
	AllowCountries      *[]string            `json:"allow_countries"`
	UnknownBehavior     *string              `json:"unknown_behavior"`
	TorBehavior         *string              `json:"tor_behavior"`
	ContentRestrictions *map[string][]string `json:"content_restrictions"`
	Presets             *map[string][]string `json:"presets"`
}

func (h *Handler) apiGeoIP(w http.ResponseWriter, r *http.Request, auth apiTokenAuth) {
	if r.Method == http.MethodGet {
		_ = apierror.SendOK(w, h.geoIPAPIView())
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	if !auth.operator && auth.scope != string(security.ScopeGlobal) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	var input geoIPAPIUpdate
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminAPIBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF {
		_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
		return
	}
	policy := h.config.Server.GeoIP
	if input.DenyCountries != nil {
		policy.DenyCountries = *input.DenyCountries
	}
	if input.AllowCountries != nil {
		policy.AllowCountries = *input.AllowCountries
	}
	if input.UnknownBehavior != nil {
		policy.UnknownBehavior = *input.UnknownBehavior
	}
	if input.TorBehavior != nil {
		policy.TorBehavior = *input.TorBehavior
	}
	if input.ContentRestrictions != nil {
		policy.ContentRestrictions = *input.ContentRestrictions
	}
	if input.Presets != nil {
		policy.Presets = *input.Presets
	}
	if !validGeoIPPolicy(policy) {
		_ = apierror.SendError(w, &apierror.Error{
			Code: apierror.CodeValidationFailed, Message: apierror.DefaultMessage(apierror.CodeValidationFailed),
			HTTPStatusCode: http.StatusUnprocessableEntity,
		})
		return
	}
	if err := h.saveGeoIPPolicy(policy); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	_ = apierror.SendOK(w, h.geoIPAPIView())
}

func validGeoIPPolicy(policy config.GeoIP) bool {
	if policy.UnknownBehavior != "allow" && policy.UnknownBehavior != "block" || policy.TorBehavior != "allow" && policy.TorBehavior != "block" {
		return false
	}
	for _, list := range [][]string{policy.DenyCountries, policy.AllowCountries} {
		if len(list) > 250 {
			return false
		}
		for _, code := range list {
			if len(code) != 2 || code != strings.ToUpper(code) || !asciiLetters(code) {
				return false
			}
		}
	}
	if _, err := normalizeGeoIPRestrictions(policy.ContentRestrictions); err != nil || len(policy.Presets) > 250 {
		return false
	}
	for name, codes := range policy.Presets {
		if !geoIPPresetName.MatchString(name) || len(codes) > 250 {
			return false
		}
		for _, code := range codes {
			if len(code) != 2 || code != strings.ToUpper(code) || !asciiLetters(code) {
				return false
			}
		}
	}
	return true
}

func (h *Handler) apiGeoIPUpdate(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	if !auth.operator && auth.scope != string(security.ScopeGlobal) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
		return
	}
	manager := h.schedulerManager()
	if manager == nil {
		_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		return
	}
	if err := manager.RunNow("geoip_update"); err != nil {
		if errors.Is(err, scheduler.ErrTaskRunning) {
			_ = apierror.SendErrorCode(w, apierror.CodeConflict)
		} else {
			_ = apierror.SendErrorCode(w, apierror.CodeMaintenance)
		}
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func geoIPPresetsText(presets map[string][]string) string {
	names := make([]string, 0, len(presets))
	for name := range presets {
		names = append(names, name)
	}
	sort.Strings(names)
	var lines []string
	for _, name := range names {
		lines = append(lines, name+": "+strings.Join(presets[name], ","))
	}
	return strings.Join(lines, "\n")
}
