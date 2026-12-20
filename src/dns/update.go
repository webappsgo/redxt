package dns

import (
	"errors"
	"fmt"

	mdns "github.com/miekg/dns"
)

// UpdatePrerequisiteKind identifies one RFC 2136 prerequisite condition.
type UpdatePrerequisiteKind uint8

const (
	UpdateNameInUse UpdatePrerequisiteKind = iota + 1
	UpdateNameNotInUse
	UpdateRRsetExists
	UpdateRRsetNotExists
	UpdateRRsetEquals
)

// UpdatePrerequisite describes a name or RRset condition evaluated against
// the zone state before any requested changes are applied.
type UpdatePrerequisite struct {
	Kind    UpdatePrerequisiteKind
	Name    string
	Type    uint16
	Records []mdns.RR
}

// UpdateOperationKind identifies one RFC 2136 zone change.
type UpdateOperationKind uint8

const (
	UpdateAddRecord UpdateOperationKind = iota + 1
	UpdateDeleteRecord
	UpdateDeleteRRset
	UpdateDeleteName
)

// UpdateOperation describes one addition or deletion from the update section.
type UpdateOperation struct {
	Kind   UpdateOperationKind
	Name   string
	Type   uint16
	Record mdns.RR
}

// UpdateRequest is a validated, transport-independent RFC 2136 transaction.
type UpdateRequest struct {
	ID             uint16
	ZoneName       string
	ZoneClass      uint16
	Prerequisites  []UpdatePrerequisite
	Operations     []UpdateOperation
	AdditionalData []mdns.RR
}

// ParseUpdateRequest validates RFC 2136 section syntax and normalizes owner
// names. It does not authorize a key, evaluate prerequisites, or mutate a zone.
func ParseUpdateRequest(message *mdns.Msg) (UpdateRequest, int, error) {
	if message == nil {
		return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: nil UPDATE message")
	}
	if message.Opcode != mdns.OpcodeUpdate {
		return UpdateRequest{}, mdns.RcodeNotImplemented, errors.New("dns: message is not an UPDATE")
	}
	if message.Response || len(message.Question) != 1 {
		return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE requires one zone question")
	}
	question := message.Question[0]
	if question.Qtype != mdns.TypeSOA || question.Qclass == mdns.ClassANY || question.Qclass == mdns.ClassNONE {
		return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE zone question must name a zone class and SOA type")
	}
	zoneName, rcode, err := canonicalUpdateName(question.Name, question.Name)
	if err != nil {
		return UpdateRequest{}, rcode, fmt.Errorf("dns: invalid UPDATE zone name: %w", err)
	}
	update := UpdateRequest{ID: message.Id, ZoneName: zoneName, ZoneClass: question.Qclass}
	prerequisiteGroups := make(map[string]int)
	for _, record := range message.Answer {
		if record == nil {
			return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE prerequisite contains a nil record")
		}
		name, rcode, err := canonicalUpdateName(record.Header().Name, zoneName)
		if err != nil {
			return UpdateRequest{}, rcode, fmt.Errorf("dns: invalid UPDATE prerequisite owner: %w", err)
		}
		header := record.Header()
		switch header.Class {
		case mdns.ClassANY, mdns.ClassNONE:
			if header.Ttl != 0 || header.Rdlength != 0 || header.Rrtype != mdns.TypeANY && isUpdateNonDataType(header.Rrtype) {
				return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE existence prerequisite requires zero TTL, empty RDATA, and a data type")
			}
			kind := UpdateRRsetExists
			if header.Class == mdns.ClassNONE {
				kind = UpdateRRsetNotExists
			}
			if header.Rrtype == mdns.TypeANY {
				if header.Class == mdns.ClassANY {
					kind = UpdateNameInUse
				} else {
					kind = UpdateNameNotInUse
				}
			}
			update.Prerequisites = append(update.Prerequisites, UpdatePrerequisite{Kind: kind, Name: name, Type: header.Rrtype})
		case question.Qclass:
			if header.Ttl != 0 || isUpdateNonDataType(header.Rrtype) {
				return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: value-dependent prerequisite requires zero TTL and a concrete type")
			}
			key := name + "\x00" + fmt.Sprint(header.Rrtype)
			index, exists := prerequisiteGroups[key]
			if !exists {
				index = len(update.Prerequisites)
				prerequisiteGroups[key] = index
				update.Prerequisites = append(update.Prerequisites, UpdatePrerequisite{
					Kind: UpdateRRsetEquals, Name: name, Type: header.Rrtype,
				})
			}
			update.Prerequisites[index].Records = append(update.Prerequisites[index].Records, copyUpdateRecord(record, name))
		default:
			return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE prerequisite class must be ANY, NONE, or the zone class")
		}
	}
	for _, record := range message.Ns {
		if record == nil {
			return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE section contains a nil record")
		}
		name, rcode, err := canonicalUpdateName(record.Header().Name, zoneName)
		if err != nil {
			return UpdateRequest{}, rcode, fmt.Errorf("dns: invalid UPDATE owner: %w", err)
		}
		header := record.Header()
		switch header.Class {
		case question.Qclass:
			if isUpdateInvalidDataType(header.Rrtype) {
				return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE addition cannot use a query meta-type")
			}
			update.Operations = append(update.Operations, UpdateOperation{
				Kind: UpdateAddRecord, Name: name, Type: header.Rrtype, Record: copyUpdateRecord(record, name),
			})
		case mdns.ClassANY:
			if header.Ttl != 0 || header.Rdlength != 0 || header.Rrtype != mdns.TypeANY && isUpdateInvalidDataType(header.Rrtype) {
				return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE delete requires zero TTL and empty RDATA")
			}
			kind := UpdateDeleteRRset
			if header.Rrtype == mdns.TypeANY {
				kind = UpdateDeleteName
			}
			update.Operations = append(update.Operations, UpdateOperation{Kind: kind, Name: name, Type: header.Rrtype})
		case mdns.ClassNONE:
			if header.Ttl != 0 || isUpdateInvalidDataType(header.Rrtype) {
				return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE single-record delete requires zero TTL and a concrete type")
			}
			update.Operations = append(update.Operations, UpdateOperation{
				Kind: UpdateDeleteRecord, Name: name, Type: header.Rrtype, Record: copyUpdateRecord(record, name),
			})
		default:
			return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE record class must be the zone class, ANY, or NONE")
		}
	}
	update.AdditionalData = make([]mdns.RR, len(message.Extra))
	for index, record := range message.Extra {
		if record == nil {
			return UpdateRequest{}, mdns.RcodeFormatError, errors.New("dns: UPDATE additional section contains a nil record")
		}
		update.AdditionalData[index] = mdns.Copy(record)
	}
	return update, mdns.RcodeSuccess, nil
}

func isUpdateNonDataType(recordType uint16) bool {
	switch recordType {
	case mdns.TypeANY, mdns.TypeAXFR, mdns.TypeIXFR, mdns.TypeMAILA, mdns.TypeMAILB,
		mdns.TypeOPT, mdns.TypeTKEY, mdns.TypeTSIG:
		return true
	default:
		return false
	}
}

func isUpdateInvalidDataType(recordType uint16) bool {
	if isUpdateNonDataType(recordType) {
		return true
	}
	_, recognized := mdns.TypeToString[recordType]
	return !recognized
}

func canonicalUpdateName(name, zone string) (string, int, error) {
	if _, ok := mdns.IsDomainName(name); !ok {
		return "", mdns.RcodeFormatError, errors.New("invalid domain name")
	}
	canonical := mdns.CanonicalName(name)
	canonicalZone := mdns.CanonicalName(zone)
	if !mdns.IsSubDomain(canonicalZone, canonical) {
		return "", mdns.RcodeNotZone, errors.New("name is outside the UPDATE zone")
	}
	return canonical, mdns.RcodeSuccess, nil
}

func copyUpdateRecord(record mdns.RR, owner string) mdns.RR {
	copy := mdns.Copy(record)
	copy.Header().Name = owner
	return copy
}
