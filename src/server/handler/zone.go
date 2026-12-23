package handler

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/apierror"
	rextdns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
	"golang.org/x/net/idna"
)

const maxZoneImportSize = 10 << 20

type zoneImportInput struct {
	Name         string                 `json:"name"`
	Kind         string                 `json:"kind"`
	Primaries    []string               `json:"primaries"`
	AlsoNotify   []string               `json:"also_notify"`
	MasterFile   string                 `json:"master_file"`
	IncludeFiles []bindIncludeFileInput `json:"include_files"`
}

type bindIncludeFileInput struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type bindMigrationInput struct {
	Configuration string `json:"configuration"`
}

type bindAXFRMigrationInput struct {
	Name          string `json:"name"`
	Endpoint      string `json:"endpoint"`
	TSIGKeyName   string `json:"tsig_key_name"`
	TSIGAlgorithm string `json:"tsig_algorithm"`
	TSIGSecret    string `json:"tsig_secret"`
}

type bindAXFRMigrationReport struct {
	Name          string         `json:"name"`
	Serial        uint32         `json:"serial"`
	RecordCount   int            `json:"record_count"`
	RecordsByType map[string]int `json:"records_by_type"`
	MasterFile    string         `json:"master_file"`
}

type bindLiveMigrationInput struct {
	Configuration string `json:"configuration"`
	Endpoint      string `json:"endpoint"`
	TSIGKeyName   string `json:"tsig_key_name"`
	TSIGAlgorithm string `json:"tsig_algorithm"`
	TSIGSecret    string `json:"tsig_secret"`
}

type bindLiveMigrationZone struct {
	Name            string                   `json:"name"`
	Kind            string                   `json:"kind,omitempty"`
	Primaries       []string                 `json:"primaries,omitempty"`
	PrimaryKeyNames []string                 `json:"primary_key_names,omitempty"`
	AlsoNotify      []string                 `json:"also_notify,omitempty"`
	Transfer        *bindAXFRMigrationReport `json:"transfer,omitempty"`
	TransferError   string                   `json:"transfer_error,omitempty"`
}

type bindLiveMigrationReport struct {
	Configuration rextdns.BINDConfigReport `json:"configuration"`
	Zones         []bindLiveMigrationZone  `json:"zones"`
}

type bindMigrationCredential struct {
	algorithm string
	secret    string
}

type zoneInput struct {
	Name         string            `json:"name"`
	TemplateID   int64             `json:"template_id"`
	Variables    map[string]string `json:"variables"`
	Kind         string            `json:"kind"`
	Primaries    []string          `json:"primaries"`
	AlsoNotify   []string          `json:"also_notify"`
	View         string            `json:"view"`
	SerialPolicy string            `json:"serial_policy"`
	MName        string            `json:"soa_mname"`
	RName        string            `json:"soa_rname"`
	Refresh      uint32            `json:"refresh"`
	Retry        uint32            `json:"retry"`
	Expire       uint32            `json:"expire"`
	MinimumTTL   uint32            `json:"minimum_ttl"`
	SOATTL       uint32            `json:"soa_ttl"`
	DefaultTTL   uint32            `json:"default_ttl"`
}

func (h *Handler) webCreateZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	input := service.ZoneInput{
		Name: formValue(r, "name"), Kind: formValue(r, "kind"),
		Primaries: formZonePrimaries(r), AlsoNotify: formZoneEndpointList(r, "also_notify"),
		SerialPolicy: formValue(r, "serial_policy"),
	}
	templateValue := strings.TrimSpace(formValue(r, "template_id"))
	variablesJSON := strings.TrimSpace(formValue(r, "variables_json"))
	var zone model.Zone
	var err error
	if templateValue != "" {
		templateID, parseErr := strconv.ParseInt(templateValue, 10, 64)
		if parseErr != nil || templateID < 1 {
			h.orgError(w, r, access, service.ErrValidation)
			return
		}
		variables := make(map[string]string)
		if variablesJSON != "" {
			if len(variablesJSON) > 16<<10 || json.Unmarshal([]byte(variablesJSON), &variables) != nil || variables == nil {
				h.orgError(w, r, access, service.ErrValidation)
				return
			}
		}
		zone, err = h.svc.CreateZoneFromTemplate(r.Context(), access.Org.ID, c.UserID, templateID, input, variables)
	} else if variablesJSON != "" {
		h.orgError(w, r, access, service.ErrValidation)
		return
	} else {
		zone, err = h.svc.CreateZone(r.Context(), access.Org.ID, c.UserID, input)
	}
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/zones/"+strconv.FormatInt(zone.ID, 10))
}

func (h *Handler) webZonePage(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	zone, err := h.svc.Zone(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if wantsFrontendJSON(r) {
		h.render(w, r, http.StatusOK, "zone", zone.Name, zone)
		return
	}
	records, err := h.svc.ListZoneRecords(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	canEdit, err := h.svc.CanEditZone(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	data := zonePageData{
		Slug: access.Org.Slug, Zone: zone, Primaries: strings.Join(zone.Primaries, "\n"),
		AlsoNotify: strings.Join(zone.AlsoNotify, "\n"), Records: records,
		CanEdit: canEdit, CanAdmin: access.Can(user.PermZonesManage),
	}
	if zone.DNSSECEnabled {
		keys, keyErr := h.svc.DNSSECKeys(r.Context(), access.Org.ID, c.UserID, id)
		if keyErr != nil {
			h.orgError(w, r, access, keyErr)
			return
		}
		data.DSRecords = zoneDSRecords(zone, keys)
	}
	if zone.Status == model.VerificationPending && data.CanAdmin {
		data.Verification, err = h.svc.ZoneVerificationInstructions(r.Context(), access.Org.ID, c.UserID, id)
		if err != nil && err != service.ErrNotFound {
			h.orgError(w, r, access, err)
			return
		}
	}
	h.render(w, r, http.StatusOK, "zone", zone.Name, data)
}

func (h *Handler) webExportZoneDS(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	zone, err := h.svc.Zone(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if !zone.DNSSECEnabled {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	keys, err := h.svc.DNSSECKeys(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	dsRecords := zoneDSRecords(zone, keys)
	if len(dsRecords) == 0 {
		redirect(w, r, "/orgs/"+access.Org.Slug+"/zones/"+strconv.FormatInt(id, 10))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="dnssec-ds.txt"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	for _, record := range dsRecords {
		if _, err := fmt.Fprintln(w, record); err != nil {
			return
		}
	}
}

func zoneDSRecords(zone model.Zone, keys []model.DNSSECKey) []string {
	records := make([]string, 0, len(keys))
	for _, key := range keys {
		if !strings.EqualFold(key.Role, "ksk") && !strings.EqualFold(key.Role, "csk") {
			continue
		}
		dnskey := &mdns.DNSKEY{
			Hdr:   mdns.RR_Header{Name: zone.Name, Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET, Ttl: zone.DefaultTTL},
			Flags: key.Flags, Protocol: 3, Algorithm: key.Algorithm, PublicKey: key.PublicKey,
		}
		if ds := dnskey.ToDS(mdns.SHA256); ds != nil {
			records = append(records, ds.String())
		}
	}
	return records
}

func zoneFormInput(r *http.Request) (service.ZoneInput, error) {
	uintField := func(name string) (uint32, error) {
		value := formValue(r, name)
		if value == "" {
			return 0, nil
		}
		parsed, err := strconv.ParseUint(value, 10, 32)
		return uint32(parsed), err
	}
	refresh, err := uintField("refresh")
	if err != nil {
		return service.ZoneInput{}, service.ErrValidation
	}
	retry, err := uintField("retry")
	if err != nil {
		return service.ZoneInput{}, service.ErrValidation
	}
	expire, err := uintField("expire")
	if err != nil {
		return service.ZoneInput{}, service.ErrValidation
	}
	minimumTTL, err := uintField("minimum_ttl")
	if err != nil {
		return service.ZoneInput{}, service.ErrValidation
	}
	soaTTL, err := uintField("soa_ttl")
	if err != nil {
		return service.ZoneInput{}, service.ErrValidation
	}
	defaultTTL, err := uintField("default_ttl")
	if err != nil {
		return service.ZoneInput{}, service.ErrValidation
	}
	return service.ZoneInput{
		Kind: formValue(r, "kind"), View: formValue(r, "view"),
		Primaries:    formZonePrimaries(r),
		AlsoNotify:   formZoneEndpointList(r, "also_notify"),
		SerialPolicy: formValue(r, "serial_policy"), MName: formValue(r, "soa_mname"),
		RName: formValue(r, "soa_rname"), Refresh: refresh, Retry: retry,
		Expire: expire, MinimumTTL: minimumTTL, SOATTL: soaTTL, DefaultTTL: defaultTTL,
	}, nil
}

func formZonePrimaries(r *http.Request) []string {
	return formZoneEndpointList(r, "primaries")
}

func formZoneEndpointList(r *http.Request, field string) []string {
	if _, present := r.Form[field]; !present {
		return nil
	}
	values := strings.FieldsFunc(formValue(r, field), func(r rune) bool {
		return r == '\n' || r == ','
	})
	if values == nil {
		return []string{}
	}
	return values
}

func (h *Handler) webUpdateZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	in, err := zoneFormInput(r)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if _, err = h.svc.UpdateZone(r.Context(), access.Org.ID, c.UserID, id, in); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/zones/"+strconv.FormatInt(id, 10))
}

func (h *Handler) webDeleteZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	if formValue(r, "confirm") != "delete" {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if err := h.svc.DeleteZone(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug)
}

func (h *Handler) webVerifyZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if _, err := h.svc.VerifyZone(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/zones/"+strconv.FormatInt(id, 10))
}

func (h *Handler) webCreateZoneRecord(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	ttl, err := strconv.ParseUint(formValue(r, "ttl"), 10, 32)
	if err != nil && formValue(r, "ttl") != "" {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	_, err = h.svc.CreateZoneRecord(r.Context(), access.Org.ID, c.UserID, id, service.RecordInput{
		Name: formValue(r, "name"), Type: formValue(r, "type"),
		TTL: uint32(ttl), RData: formValue(r, "rdata"),
	})
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/zones/"+strconv.FormatInt(id, 10))
}

func (h *Handler) webUpdateZoneRecord(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	zoneID, zoneOK := pathID(r, "zone_id")
	recordID, recordOK := pathID(r, "record_id")
	if !zoneOK || !recordOK {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	ttl, err := strconv.ParseUint(formValue(r, "ttl"), 10, 32)
	if err != nil {
		h.orgError(w, r, access, service.ErrValidation)
		return
	}
	_, err = h.svc.UpdateZoneRecord(r.Context(), access.Org.ID, c.UserID, zoneID, recordID, service.RecordInput{
		Name: formValue(r, "name"), Type: formValue(r, "type"), TTL: uint32(ttl),
		RData: formValue(r, "rdata"),
	})
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/zones/"+strconv.FormatInt(zoneID, 10))
}

func (h *Handler) webDeleteZoneRecord(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	zoneID, zoneOK := pathID(r, "zone_id")
	recordID, recordOK := pathID(r, "record_id")
	if !zoneOK || !recordOK {
		h.orgError(w, r, access, service.ErrNotFound)
		return
	}
	if err := h.svc.DeleteZoneRecord(r.Context(), access.Org.ID, c.UserID, zoneID, recordID); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/zones/"+strconv.FormatInt(zoneID, 10))
}

type recordInput struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Class    string `json:"class"`
	TTL      uint32 `json:"ttl"`
	RData    string `json:"rdata"`
	Priority int    `json:"priority"`
	Weight   int    `json:"weight"`
	GeoScope string `json:"geo_scope"`
	Healthy  *bool  `json:"healthy"`
	Disabled *bool  `json:"disabled"`
	Comment  string `json:"comment"`
}

func (in zoneInput) serviceInput() service.ZoneInput {
	return service.ZoneInput{
		Name: in.Name, Kind: in.Kind, Primaries: in.Primaries, AlsoNotify: in.AlsoNotify,
		View: in.View, SerialPolicy: in.SerialPolicy,
		MName: in.MName, RName: in.RName, Refresh: in.Refresh, Retry: in.Retry,
		Expire: in.Expire, MinimumTTL: in.MinimumTTL, SOATTL: in.SOATTL, DefaultTTL: in.DefaultTTL,
	}
}

func (in recordInput) serviceInput() service.RecordInput {
	return service.RecordInput{
		Name: in.Name, Type: in.Type, Class: in.Class, TTL: in.TTL, RData: in.RData,
		Priority: in.Priority, Weight: in.Weight, GeoScope: in.GeoScope,
		Healthy: in.Healthy, Disabled: in.Disabled, Comment: in.Comment,
	}
}

func (h *Handler) apiListZones(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	zones, total, err := h.svc.ListZonesPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, zones, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiCreateZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var body zoneInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	if body.TemplateID < 0 {
		badRequest(w)
		return
	}
	var zone model.Zone
	var err error
	if body.TemplateID > 0 {
		zone, err = h.svc.CreateZoneFromTemplate(r.Context(), access.Org.ID, c.UserID, body.TemplateID, body.serviceInput(), body.Variables)
	} else if len(body.Variables) != 0 {
		badRequest(w)
		return
	} else {
		zone, err = h.svc.CreateZone(r.Context(), access.Org.ID, c.UserID, body.serviceInput())
	}
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{
		"zone": zone,
		"verification": map[string]string{
			"name":  "_verify." + zone.Name,
			"type":  "TXT",
			"value": zone.VerificationToken,
		},
	})
}

func (h *Handler) apiReadZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	zone, err := h.svc.Zone(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, zone)
}

func (h *Handler) apiExportZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	zone, err := h.svc.Zone(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	records, err := h.svc.ListZoneRecords(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "bind"
	}
	filename := strings.TrimSuffix(zone.Name, ".")
	switch format {
	case "json":
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`.json"`)
		sendOK(w, struct {
			Zone    model.Zone     `json:"zone"`
			Records []model.Record `json:"records"`
		}{Zone: zone, Records: records})
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`.csv"`)
		w.WriteHeader(http.StatusOK)
		writer := csv.NewWriter(w)
		if err := writer.Write([]string{"name", "type", "class", "ttl", "rdata", "priority", "weight", "geo_scope", "healthy", "disabled", "comment"}); err != nil {
			return
		}
		for _, record := range records {
			row := []string{record.Name, record.Type, record.Class, strconv.FormatUint(uint64(record.TTL), 10), record.RData,
				strconv.Itoa(record.Priority), strconv.Itoa(record.Weight), record.GeoScope,
				strconv.FormatBool(record.Healthy), strconv.FormatBool(record.Disabled), record.Comment}
			if err := writer.Write(row); err != nil {
				return
			}
		}
		writer.Flush()
	case "bind":
		w.Header().Set("Content-Type", "text/dns; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`.zone"`)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "$ORIGIN %s\n$TTL %d\n", zone.Name, zone.DefaultTTL)
		mname := zone.MName
		if strings.TrimSpace(mname) == "" {
			mname = "ns." + zone.Name
		}
		rname := zone.RName
		if strings.TrimSpace(rname) == "" {
			rname = "hostmaster." + zone.Name
		}
		soaTTL := zone.SOATTL
		if soaTTL == 0 {
			soaTTL = 3600
		}
		minimumTTL := zone.MinimumTTL
		if minimumTTL == 0 {
			minimumTTL = 3600
		}
		refresh, retry, expire := zone.Refresh, zone.Retry, zone.Expire
		if refresh == 0 {
			refresh = 86400
		}
		if retry == 0 {
			retry = 7200
		}
		if expire == 0 {
			expire = 3600000
		}
		_, _ = fmt.Fprintf(w, "%s %d IN SOA %s %s %d %d %d %d %d",
			zone.Name, soaTTL, mname, rname, zone.Serial, refresh, retry, expire, minimumTTL)
		if comment := normalizeBINDComment(zone.SOAComment); comment != "" {
			_, _ = fmt.Fprintf(w, " ; %s", comment)
		}
		_, _ = fmt.Fprintln(w)
		for _, record := range records {
			if strings.EqualFold(record.Type, "SOA") {
				continue
			}
			_, _ = fmt.Fprintf(w, "%s %d %s %s %s", record.Name, record.TTL, record.Class, record.Type, record.RData)
			if comment := normalizeBINDComment(record.Comment); comment != "" {
				_, _ = fmt.Fprintf(w, " ; %s", comment)
			}
			_, _ = fmt.Fprintln(w)
		}
	default:
		sendErr(w, service.ErrValidation)
	}
}

func (h *Handler) apiImportZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		sendErr(w, service.ErrValidation)
		return
	}
	var body zoneImportInput
	r.Body = http.MaxBytesReader(w, r.Body, maxZoneImportSize)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&body); err != nil || len(body.MasterFile) > maxZoneImportSize || len(body.IncludeFiles) > 128 {
		sendErr(w, service.ErrValidation)
		return
	}
	if err = decoder.Decode(new(any)); err != io.EOF {
		sendErr(w, service.ErrValidation)
		return
	}
	includeFS := make(bindIncludeFS, len(body.IncludeFiles))
	includeBytes := len(body.MasterFile)
	for _, include := range body.IncludeFiles {
		if !fs.ValidPath(include.Path) || include.Path == "." || strings.ContainsAny(include.Path, `\:`) {
			sendErr(w, service.ErrValidation)
			return
		}
		if _, exists := includeFS[include.Path]; exists {
			sendErr(w, service.ErrValidation)
			return
		}
		includeBytes += len(include.Content)
		if includeBytes > maxZoneImportSize {
			sendErr(w, service.ErrValidation)
			return
		}
		includeFS[include.Path] = []byte(include.Content)
	}
	var zoneInput service.ZoneInput
	var records []service.RecordInput
	switch strings.ToLower(strings.TrimSpace(body.Kind)) {
	case "", "primary":
		if len(body.MasterFile) == 0 || len(body.Primaries) > 0 {
			sendErr(w, service.ErrValidation)
			return
		}
		zoneInput, records, err = parseBindZone(body.Name, []byte(body.MasterFile), includeFS)
		if err != nil {
			sendErr(w, service.ErrValidation)
			return
		}
		zoneInput.AlsoNotify = body.AlsoNotify
	case "secondary":
		if body.MasterFile != "" || len(body.IncludeFiles) > 0 {
			sendErr(w, service.ErrValidation)
			return
		}
		zoneInput = service.ZoneInput{
			Name: body.Name, Kind: "secondary", Primaries: body.Primaries,
			AlsoNotify: body.AlsoNotify,
		}
	default:
		sendErr(w, service.ErrValidation)
		return
	}
	zone, err := h.svc.ImportZone(r.Context(), access.Org.ID, c.UserID, zoneInput, records)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{
		"zone": zone,
		"verification": map[string]string{
			"name":  "_verify." + zone.Name,
			"type":  "TXT",
			"value": zone.VerificationToken,
		},
		"record_count": len(records),
	})
}

func (h *Handler) apiPreviewBINDMigration(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermZonesManage) {
		sendErr(w, service.ErrForbidden)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		sendErr(w, service.ErrValidation)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxZoneImportSize)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var body bindMigrationInput
	if decoder.Decode(&body) != nil || len(body.Configuration) == 0 || len(body.Configuration) > maxZoneImportSize {
		sendErr(w, service.ErrValidation)
		return
	}
	if decoder.Decode(new(any)) != io.EOF {
		sendErr(w, service.ErrValidation)
		return
	}
	report, err := rextdns.AnalyzeBINDConfig([]byte(body.Configuration))
	if err != nil {
		sendErr(w, service.ErrValidation)
		return
	}
	sendOK(w, report)
}

func (h *Handler) apiPreviewBINDAXFRMigration(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermZonesManage) {
		sendErr(w, service.ErrForbidden)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		sendErr(w, service.ErrValidation)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var body bindAXFRMigrationInput
	if decoder.Decode(&body) != nil || len(body.Name) == 0 || len(body.Name) > 253 || len(body.Endpoint) == 0 || len(body.Endpoint) > 512 ||
		len(body.TSIGKeyName) > 255 || len(body.TSIGAlgorithm) > 64 || len(body.TSIGSecret) > 4096 {
		sendErr(w, service.ErrValidation)
		return
	}
	if decoder.Decode(new(any)) != io.EOF {
		sendErr(w, service.ErrValidation)
		return
	}
	ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.TrimSpace(body.Name), "."))
	if err != nil || ascii == "" {
		sendErr(w, service.ErrValidation)
		return
	}
	name := strings.ToLower(mdns.Fqdn(ascii))
	records, err := rextdns.FetchBINDAXFRWithOptions(r.Context(), body.Endpoint, name, body.TSIGKeyName, body.TSIGAlgorithm, body.TSIGSecret,
		rextdns.BINDAXFROptions{AllowPrivateTargets: h.config.DNS.Migration.AllowPrivateTargets})
	if err != nil {
		sendErr(w, service.ErrValidation)
		return
	}
	var master strings.Builder
	master.WriteString("$ORIGIN ")
	master.WriteString(name)
	master.WriteByte('\n')
	recordTypes := make(map[string]int)
	for i, record := range records {
		if i == len(records)-1 {
			continue
		}
		text := record.String() + "\n"
		if master.Len()+len(text) > maxZoneImportSize {
			sendErr(w, service.ErrValidation)
			return
		}
		master.WriteString(text)
		if record.Header().Rrtype != mdns.TypeSOA {
			recordType := mdns.TypeToString[record.Header().Rrtype]
			if recordType == "" {
				recordType = fmt.Sprintf("TYPE%d", record.Header().Rrtype)
			}
			recordTypes[recordType]++
		}
	}
	zone, importedRecords, err := parseBindZone(name, []byte(master.String()), nil)
	if err != nil {
		sendErr(w, service.ErrValidation)
		return
	}
	sendOK(w, bindAXFRMigrationReport{
		Name: zone.Name, Serial: zone.Serial, RecordCount: len(importedRecords),
		RecordsByType: recordTypes, MasterFile: master.String(),
	})
}

func (h *Handler) apiPreviewBINDLiveMigration(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermZonesManage) {
		sendErr(w, service.ErrForbidden)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		sendErr(w, service.ErrValidation)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxZoneImportSize+(16<<10))
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var body bindLiveMigrationInput
	if decoder.Decode(&body) != nil || len(body.Configuration) == 0 || len(body.Configuration) > maxZoneImportSize ||
		len(body.Endpoint) > 512 || len(body.TSIGKeyName) > 255 || len(body.TSIGAlgorithm) > 64 || len(body.TSIGSecret) > 4096 {
		sendErr(w, service.ErrValidation)
		return
	}
	if decoder.Decode(new(any)) != io.EOF {
		sendErr(w, service.ErrValidation)
		return
	}
	report, err := buildBINDLiveMigrationReport(r.Context(), body, h.config.DNS.Migration.AllowPrivateTargets,
		rextdns.FetchBINDAXFRWithOptions)
	if err != nil {
		sendErr(w, service.ErrValidation)
		return
	}
	sendOK(w, report)
}

func (h *Handler) apiApplyBINDLiveMigration(w http.ResponseWriter, r *http.Request) {
	caller, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermZonesManage) {
		sendErr(w, service.ErrForbidden)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		sendErr(w, service.ErrValidation)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxZoneImportSize+(16<<10))
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input bindLiveMigrationInput
	if decoder.Decode(&input) != nil || len(input.Configuration) == 0 || len(input.Configuration) > maxZoneImportSize ||
		len(input.Endpoint) > 512 || len(input.TSIGKeyName) > 255 || len(input.TSIGAlgorithm) > 64 || len(input.TSIGSecret) > 4096 {
		sendErr(w, service.ErrValidation)
		return
	}
	if decoder.Decode(new(any)) != io.EOF {
		sendErr(w, service.ErrValidation)
		return
	}
	preview, err := buildBINDLiveMigrationReport(r.Context(), input, h.config.DNS.Migration.AllowPrivateTargets,
		rextdns.FetchBINDAXFRWithOptions)
	if err != nil {
		sendErr(w, err)
		return
	}
	result, err := h.applyBINDLiveMigration(r.Context(), access.Org.ID, caller.UserID, access, input, preview)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, result)
}

func buildBINDLiveMigrationReport(
	ctx context.Context,
	input bindLiveMigrationInput,
	allowPrivateTargets bool,
	fetch func(context.Context, string, string, string, string, string, rextdns.BINDAXFROptions) ([]mdns.RR, error),
) (bindLiveMigrationReport, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	credentials := make(map[string]bindMigrationCredential)
	ambiguousCredentials := make(map[string]bool)
	configuration, err := rextdns.AnalyzeBINDConfigWithCredentials([]byte(input.Configuration), func(name, algorithm, secret string) {
		canonicalName := mdns.CanonicalName(strings.TrimSpace(name))
		if _, exists := credentials[canonicalName]; exists {
			delete(credentials, canonicalName)
			ambiguousCredentials[canonicalName] = true
			return
		}
		if !ambiguousCredentials[canonicalName] {
			credentials[canonicalName] = bindMigrationCredential{algorithm: algorithm, secret: secret}
		}
	})
	if err != nil || len(configuration.Zones) == 0 || len(configuration.Zones) > 128 {
		return bindLiveMigrationReport{}, service.ErrValidation
	}
	if fetch == nil {
		return bindLiveMigrationReport{}, service.ErrValidation
	}
	result := bindLiveMigrationReport{
		Configuration: configuration,
		Zones:         make([]bindLiveMigrationZone, 0, len(configuration.Zones)),
	}
	totalMasterBytes := 0
	options := rextdns.BINDAXFROptions{AllowPrivateTargets: allowPrivateTargets}
	for _, configured := range configuration.Zones {
		zone := bindLiveMigrationZone{
			Name: configured.Name, Kind: configured.Kind,
			Primaries:       append([]string(nil), configured.Primaries...),
			PrimaryKeyNames: append([]string(nil), configured.PrimaryKeyNames...),
			AlsoNotify:      append([]string(nil), configured.AlsoNotify...),
		}
		endpoints := []string{input.Endpoint}
		if configured.Kind == "secondary" {
			if len(configured.Primaries) == 0 {
				zone.TransferError = "AXFR source is unavailable or invalid"
				result.Zones = append(result.Zones, zone)
				continue
			}
			endpoints = configured.Primaries
		}
		if configured.Kind != "primary" && configured.Kind != "secondary" {
			zone.TransferError = "zone role is unsupported"
			result.Zones = append(result.Zones, zone)
			continue
		}
		var records []mdns.RR
		transferred := false
		for masterIndex, endpoint := range endpoints {
			tsigKeyName, tsigAlgorithm, tsigSecret := input.TSIGKeyName, input.TSIGAlgorithm, input.TSIGSecret
			if configured.Kind == "secondary" && masterIndex < len(configured.PrimaryKeyNames) {
				configuredKey := mdns.CanonicalName(strings.TrimSpace(configured.PrimaryKeyNames[masterIndex]))
				if configuredKey != "." {
					if credential, exists := credentials[configuredKey]; exists && !ambiguousCredentials[configuredKey] {
						tsigKeyName = configuredKey
						tsigAlgorithm = credential.algorithm
						tsigSecret = credential.secret
					} else if ambiguousCredentials[configuredKey] || mdns.CanonicalName(strings.TrimSpace(input.TSIGKeyName)) != configuredKey || input.TSIGSecret == "" {
						continue
					}
				}
			}
			var fetchErr error
			records, fetchErr = fetch(ctx, endpoint, configured.Name, tsigKeyName, tsigAlgorithm, tsigSecret, options)
			if fetchErr == nil {
				transferred = true
				break
			}
		}
		if !transferred {
			zone.TransferError = "AXFR failed, credentials were unavailable, or the response was invalid"
			result.Zones = append(result.Zones, zone)
			continue
		}
		transfer, masterBytes, formatErr := formatBINDAXFRMigrationReport(configured.Name, records)
		if formatErr != nil || totalMasterBytes+masterBytes > 64<<20 {
			zone.TransferError = "AXFR output is invalid or exceeds the migration preview limit"
			result.Zones = append(result.Zones, zone)
			continue
		}
		totalMasterBytes += masterBytes
		zone.Transfer = &transfer
		result.Zones = append(result.Zones, zone)
	}
	return result, nil
}

func formatBINDAXFRMigrationReport(name string, records []mdns.RR) (bindAXFRMigrationReport, int, error) {
	var master strings.Builder
	master.WriteString("$ORIGIN ")
	master.WriteString(mdns.CanonicalName(name))
	master.WriteByte('\n')
	recordTypes := make(map[string]int)
	for i, record := range records {
		if record == nil {
			return bindAXFRMigrationReport{}, 0, service.ErrValidation
		}
		if i == len(records)-1 {
			continue
		}
		text := record.String() + "\n"
		if master.Len()+len(text) > maxZoneImportSize {
			return bindAXFRMigrationReport{}, 0, service.ErrValidation
		}
		master.WriteString(text)
		if record.Header().Rrtype != mdns.TypeSOA {
			recordType := mdns.TypeToString[record.Header().Rrtype]
			if recordType == "" {
				recordType = fmt.Sprintf("TYPE%d", record.Header().Rrtype)
			}
			recordTypes[recordType]++
		}
	}
	zone, importedRecords, err := parseBindZone(name, []byte(master.String()), nil)
	if err != nil {
		return bindAXFRMigrationReport{}, 0, err
	}
	return bindAXFRMigrationReport{
		Name: zone.Name, Serial: zone.Serial, RecordCount: len(importedRecords),
		RecordsByType: recordTypes, MasterFile: master.String(),
	}, master.Len(), nil
}

func parseBindZone(name string, body []byte, includeFS fs.FS) (service.ZoneInput, []service.RecordInput, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return service.ZoneInput{}, nil, service.ErrValidation
	}
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil {
		return service.ZoneInput{}, nil, service.ErrValidation
	}
	origin := strings.ToLower(mdns.Fqdn(ascii))
	if _, valid := mdns.IsDomainName(origin); !valid {
		return service.ZoneInput{}, nil, service.ErrValidation
	}
	if includeFS == nil {
		includeFS = bindIncludeFS{}
	}
	parser := mdns.NewZoneParser(strings.NewReader(string(body)), origin, "")
	parser.SetIncludeFS(includeFS)
	parser.SetIncludeAllowed(true)
	zone := service.ZoneInput{Name: origin, Kind: "primary"}
	if ttl, ok := bindDefaultTTL(body); ok {
		zone.DefaultTTL = ttl
	}
	var records []service.RecordInput
	soaFound := false
	for rr, ok := parser.Next(); ok; rr, ok = parser.Next() {
		header := rr.Header()
		if header.Class != mdns.ClassINET || !mdns.IsSubDomain(origin, strings.ToLower(header.Name)) {
			return service.ZoneInput{}, nil, service.ErrValidation
		}
		if soa, isSOA := rr.(*mdns.SOA); isSOA {
			if soaFound || !strings.EqualFold(header.Name, origin) {
				return service.ZoneInput{}, nil, service.ErrValidation
			}
			soaFound = true
			zone.Serial = soa.Serial
			zone.MName, zone.RName = soa.Ns, soa.Mbox
			zone.Refresh, zone.Retry, zone.Expire = soa.Refresh, soa.Retry, soa.Expire
			zone.MinimumTTL = soa.Minttl
			zone.SOATTL = soa.Hdr.Ttl
			zone.SOAComment = normalizeBINDComment(parser.Comment())
			continue
		}
		fields := strings.Fields(rr.String())
		if len(fields) < 5 {
			return service.ZoneInput{}, nil, service.ErrValidation
		}
		typeName, ok := mdns.TypeToString[header.Rrtype]
		if !ok {
			typeName = fmt.Sprintf("TYPE%d", header.Rrtype)
		}
		records = append(records, service.RecordInput{
			Name: header.Name, Type: typeName,
			Class: mdns.ClassToString[header.Class], TTL: header.Ttl,
			RData:   strings.Join(fields[4:], " "),
			Comment: normalizeBINDComment(parser.Comment()),
		})
	}
	if parser.Err() != nil || !soaFound {
		return service.ZoneInput{}, nil, service.ErrValidation
	}
	return zone, records, nil
}

func normalizeBINDComment(comment string) string {
	return service.NormalizeBINDComment(comment)
}

func bindDefaultTTL(body []byte) (uint32, bool) {
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
		fields := strings.Fields(line)
		if len(fields) != 2 || !strings.EqualFold(fields[0], "$TTL") {
			continue
		}
		rr, err := mdns.NewRR("ttl.example. " + fields[1] + " IN A 192.0.2.1")
		if err != nil {
			return 0, false
		}
		return rr.Header().Ttl, true
	}
	return 0, false
}

func (h *Handler) apiUpdateZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	var body zoneInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	zone, err := h.svc.UpdateZone(r.Context(), access.Org.ID, c.UserID, id, body.serviceInput())
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, zone)
}

func (h *Handler) apiDeleteZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.DeleteZone(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"deleted": true})
}

func (h *Handler) apiVerifyZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	zone, err := h.svc.VerifyZone(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, zone)
}

func (h *Handler) apiListZoneRecords(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	records, total, err := h.svc.ListZoneRecordsPage(r.Context(), access.Org.ID, c.UserID, id, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, records, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

func (h *Handler) apiCreateZoneRecord(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	var body recordInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	record, err := h.svc.CreateZoneRecord(r.Context(), access.Org.ID, c.UserID, id, body.serviceInput())
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, record)
}

func (h *Handler) apiReadZoneRecord(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	recordID, ok := pathID(r, "record_id")
	if !ok {
		notFound(w)
		return
	}
	record, err := h.svc.ZoneRecord(r.Context(), access.Org.ID, c.UserID, zoneID, recordID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, record)
}

func (h *Handler) apiUpdateZoneRecord(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	recordID, ok := pathID(r, "record_id")
	if !ok {
		notFound(w)
		return
	}
	var body recordInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	record, err := h.svc.UpdateZoneRecord(r.Context(), access.Org.ID, c.UserID, zoneID, recordID, body.serviceInput())
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, record)
}

func (h *Handler) apiDeleteZoneRecord(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	recordID, ok := pathID(r, "record_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.DeleteZoneRecord(r.Context(), access.Org.ID, c.UserID, zoneID, recordID); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"deleted": true})
}
