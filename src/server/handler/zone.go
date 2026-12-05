package handler

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
	"golang.org/x/net/idna"
)

const maxZoneImportSize = 10 << 20

type zoneImportInput struct {
	Name       string `json:"name"`
	MasterFile string `json:"master_file"`
}

type zoneInput struct {
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	View         string `json:"view"`
	SerialPolicy string `json:"serial_policy"`
	MName        string `json:"soa_mname"`
	RName        string `json:"soa_rname"`
	Refresh      uint32 `json:"refresh"`
	Retry        uint32 `json:"retry"`
	Expire       uint32 `json:"expire"`
	MinimumTTL   uint32 `json:"minimum_ttl"`
	DefaultTTL   uint32 `json:"default_ttl"`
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
	zone, err := h.svc.CreateZone(r.Context(), access.Org.ID, c.UserID, service.ZoneInput{
		Name: formValue(r, "name"), Kind: formValue(r, "kind"),
		SerialPolicy: formValue(r, "serial_policy"),
	})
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
		Slug: access.Org.Slug, Zone: zone, Records: records,
		CanEdit: canEdit, CanAdmin: access.Can(user.PermZonesManage),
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
	defaultTTL, err := uintField("default_ttl")
	if err != nil {
		return service.ZoneInput{}, service.ErrValidation
	}
	return service.ZoneInput{
		Kind: formValue(r, "kind"), View: formValue(r, "view"),
		SerialPolicy: formValue(r, "serial_policy"), MName: formValue(r, "soa_mname"),
		RName: formValue(r, "soa_rname"), Refresh: refresh, Retry: retry,
		Expire: expire, MinimumTTL: minimumTTL, DefaultTTL: defaultTTL,
	}, nil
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
		Name: in.Name, Kind: in.Kind, View: in.View, SerialPolicy: in.SerialPolicy,
		MName: in.MName, RName: in.RName, Refresh: in.Refresh, Retry: in.Retry,
		Expire: in.Expire, MinimumTTL: in.MinimumTTL, DefaultTTL: in.DefaultTTL,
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
	zones, err := h.svc.ListZones(r.Context(), access.Org.ID, c.UserID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, zones)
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
	zone, err := h.svc.CreateZone(r.Context(), access.Org.ID, c.UserID, body.serviceInput())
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
		soaTTL := zone.MinimumTTL
		if soaTTL == 0 {
			soaTTL = 3600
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
		_, _ = fmt.Fprintf(w, "%s %d IN SOA %s %s %d %d %d %d %d\n",
			zone.Name, soaTTL, mname, rname, zone.Serial, refresh, retry, expire, soaTTL)
		for _, record := range records {
			if strings.EqualFold(record.Type, "SOA") {
				continue
			}
			_, _ = fmt.Fprintf(w, "%s %d %s %s %s\n", record.Name, record.TTL, record.Class, record.Type, record.RData)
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
	if err = decoder.Decode(&body); err != nil || len(body.MasterFile) == 0 || len(body.MasterFile) > maxZoneImportSize {
		sendErr(w, service.ErrValidation)
		return
	}
	if err = decoder.Decode(new(any)); err != io.EOF {
		sendErr(w, service.ErrValidation)
		return
	}
	zoneInput, records, err := parseBindZone(body.Name, []byte(body.MasterFile))
	if err != nil {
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

func parseBindZone(name string, body []byte) (service.ZoneInput, []service.RecordInput, error) {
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
	parser := mdns.NewZoneParser(strings.NewReader(string(body)), origin, "")
	parser.SetIncludeAllowed(false)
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
			RData: strings.Join(fields[4:], " "),
		})
	}
	if parser.Err() != nil || !soaFound {
		return service.ZoneInput{}, nil, service.ErrValidation
	}
	return zone, records, nil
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
	records, err := h.svc.ListZoneRecords(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, records)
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
