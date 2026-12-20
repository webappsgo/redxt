package handler

import (
	"net/http"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/model"
)

type dnssecKeyInput struct {
	Role      string `json:"role"`
	Algorithm uint8  `json:"algorithm"`
}

type dnssecRolloverInput struct {
	KeyID int64 `json:"key_id"`
}

type dnssecStatus struct {
	Zone      model.Zone        `json:"zone"`
	Keys      []model.DNSSECKey `json:"keys"`
	DSRecords []string          `json:"ds_records"`
}

func (h *Handler) apiDNSSECStatus(w http.ResponseWriter, r *http.Request) {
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
	keys, err := h.svc.DNSSECKeys(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	dsRecords := make([]string, 0, len(keys))
	for _, key := range keys {
		if !strings.EqualFold(key.Role, "ksk") && !strings.EqualFold(key.Role, "csk") {
			continue
		}
		dnskey := &mdns.DNSKEY{
			Hdr:   mdns.RR_Header{Name: zone.Name, Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET, Ttl: zone.DefaultTTL},
			Flags: key.Flags, Protocol: 3, Algorithm: key.Algorithm, PublicKey: key.PublicKey,
		}
		if ds := dnskey.ToDS(mdns.SHA256); ds != nil {
			dsRecords = append(dsRecords, ds.String())
		}
	}
	sendOK(w, dnssecStatus{Zone: zone, Keys: keys, DSRecords: dsRecords})
}

func (h *Handler) apiListDNSSECKeys(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	keys, err := h.svc.DNSSECKeys(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, keys)
}

func (h *Handler) apiGenerateDNSSECKey(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	var body dnssecKeyInput
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	if body.Algorithm == 0 {
		body.Algorithm = 15
	}
	key, err := h.svc.GenerateDNSSECKey(r.Context(), access.Org.ID, c.UserID, id, body.Role, body.Algorithm)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, key)
}

func (h *Handler) apiRotateDNSSECKey(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, zoneOK := pathID(r, "zone_id")
	keyID, keyOK := pathID(r, "key_id")
	if !zoneOK || !keyOK {
		notFound(w)
		return
	}
	rotation, err := h.svc.RotateDNSSECKey(r.Context(), access.Org.ID, c.UserID, zoneID, keyID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, rotation)
}

func (h *Handler) apiScheduleDNSSECRollover(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	var body dnssecRolloverInput
	if _, err := bind(r, &body); err != nil || body.KeyID < 1 {
		badRequest(w)
		return
	}
	rotation, err := h.svc.RotateDNSSECKey(r.Context(), access.Org.ID, c.UserID, zoneID, body.KeyID)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, rotation)
}
