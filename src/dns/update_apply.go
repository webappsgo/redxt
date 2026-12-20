package dns

import (
	"bytes"
	"encoding/hex"

	mdns "github.com/miekg/dns"
)

const updateTypeWKS uint16 = 11

// ApplyUpdateRequest evaluates RFC 2136 prerequisites and applies the update
// section to a copy of the zone records. Callers persist the returned slice
// atomically with their zone serial and version changes.
func ApplyUpdateRequest(update UpdateRequest, current []mdns.RR) ([]mdns.RR, int, bool) {
	records := cloneUpdateRecords(current)
	for _, prerequisite := range update.Prerequisites {
		if code := evaluateUpdatePrerequisite(update.ZoneClass, prerequisite, records); code != mdns.RcodeSuccess {
			return nil, code, false
		}
	}
	changed := false
	for _, operation := range update.Operations {
		switch operation.Kind {
		case UpdateAddRecord:
			if operation.Record == nil {
				return nil, mdns.RcodeFormatError, false
			}
			candidate := mdns.Copy(operation.Record)
			candidate.Header().Name = mdns.CanonicalName(operation.Name)
			candidate.Header().Class = update.ZoneClass
			name := mdns.CanonicalName(operation.Name)
			if candidate.Header().Rrtype == mdns.TypeNXT {
				return nil, mdns.RcodeRefused, false
			}
			if candidate.Header().Rrtype == mdns.TypeSOA {
				index := findUpdateRRSet(records, name, mdns.TypeSOA)
				if index < 0 {
					continue
				}
				oldSOA, oldOK := records[index].(*mdns.SOA)
				newSOA, newOK := candidate.(*mdns.SOA)
				if !oldOK || !newOK || !serialNumberGreater(newSOA.Serial, oldSOA.Serial) {
					continue
				}
				records[index] = candidate
				changed = true
				continue
			}
			if candidate.Header().Rrtype == mdns.TypeCNAME {
				if updateNameHasOtherType(records, name, mdns.TypeCNAME) {
					continue
				}
				replaced := false
				for index, record := range records {
					if sameUpdateNameType(record, name, mdns.TypeCNAME) {
						replaced = true
						if sameUpdateRecord(record, candidate, update.ZoneClass) && record.Header().Ttl == candidate.Header().Ttl {
							continue
						}
						records[index] = candidate
						changed = true
					}
				}
				if !replaced {
					records = append(records, candidate)
					changed = true
				}
				continue
			}
			if countUpdateRRSet(records, name, mdns.TypeCNAME) > 0 {
				continue
			}
			duplicate := false
			for index, record := range records {
				if !sameUpdateAddRecord(record, candidate, update.ZoneClass) {
					continue
				}
				duplicate = true
				if record.Header().Ttl != candidate.Header().Ttl {
					records[index] = candidate
					changed = true
				}
				break
			}
			if !duplicate {
				records = append(records, candidate)
				changed = true
			}
		case UpdateDeleteRecord:
			if operation.Type == mdns.TypeNXT {
				continue
			}
			filtered := records[:0]
			for _, record := range records {
				if protectedUpdateRecord(update, record, operation.Name, operation.Type, records, operation.Kind) {
					filtered = append(filtered, record)
					continue
				}
				if sameUpdateRecord(record, operation.Record, update.ZoneClass) {
					changed = true
					continue
				}
				filtered = append(filtered, record)
			}
			records = filtered
		case UpdateDeleteRRset, UpdateDeleteName:
			if operation.Kind == UpdateDeleteRRset && operation.Type == mdns.TypeNXT {
				continue
			}
			filtered := records[:0]
			for _, record := range records {
				header := record.Header()
				matches := mdns.CanonicalName(header.Name) == mdns.CanonicalName(operation.Name)
				if operation.Kind == UpdateDeleteRRset {
					matches = matches && header.Rrtype == operation.Type
				}
				if header.Rrtype == mdns.TypeNXT || protectedUpdateRecord(update, record, operation.Name, operation.Type, records, operation.Kind) {
					matches = false
				}
				if matches {
					changed = true
					continue
				}
				filtered = append(filtered, record)
			}
			records = filtered
		default:
			return nil, mdns.RcodeFormatError, false
		}
	}
	return records, mdns.RcodeSuccess, changed
}

func findUpdateRRSet(records []mdns.RR, name string, recordType uint16) int {
	for index, record := range records {
		if sameUpdateNameType(record, name, recordType) {
			return index
		}
	}
	return -1
}

func sameUpdateNameType(record mdns.RR, name string, recordType uint16) bool {
	return record != nil && mdns.CanonicalName(record.Header().Name) == mdns.CanonicalName(name) && record.Header().Rrtype == recordType
}

func updateNameHasOtherType(records []mdns.RR, name string, allowedType uint16) bool {
	for _, record := range records {
		if record != nil && mdns.CanonicalName(record.Header().Name) == mdns.CanonicalName(name) && record.Header().Rrtype != allowedType {
			return true
		}
	}
	return false
}

func serialNumberGreater(next, current uint32) bool {
	difference := next - current
	return difference != 0 && difference < 1<<31
}

func protectedUpdateRecord(update UpdateRequest, record mdns.RR, name string, recordType uint16, records []mdns.RR, operationKind UpdateOperationKind) bool {
	if record == nil || mdns.CanonicalName(name) != mdns.CanonicalName(update.ZoneName) ||
		mdns.CanonicalName(record.Header().Name) != mdns.CanonicalName(update.ZoneName) {
		return false
	}
	if record.Header().Rrtype == mdns.TypeSOA {
		return true
	}
	if record.Header().Rrtype != mdns.TypeNS || recordType != mdns.TypeANY && recordType != mdns.TypeNS {
		return false
	}
	if operationKind == UpdateDeleteName || operationKind == UpdateDeleteRRset {
		return true
	}
	return countUpdateRRSet(records, update.ZoneName, mdns.TypeNS) <= 1
}

func countUpdateRRSet(records []mdns.RR, name string, recordType uint16) int {
	count := 0
	for _, record := range records {
		if sameUpdateNameType(record, name, recordType) {
			count++
		}
	}
	return count
}

func evaluateUpdatePrerequisite(zoneClass uint16, prerequisite UpdatePrerequisite, records []mdns.RR) int {
	nameExists := false
	rrset := make([]mdns.RR, 0)
	for _, record := range records {
		header := record.Header()
		if mdns.CanonicalName(header.Name) != mdns.CanonicalName(prerequisite.Name) {
			continue
		}
		nameExists = true
		if header.Rrtype == prerequisite.Type {
			rrset = append(rrset, record)
		}
	}
	switch prerequisite.Kind {
	case UpdateNameInUse:
		if nameExists {
			return mdns.RcodeSuccess
		}
		return mdns.RcodeNameError
	case UpdateNameNotInUse:
		if !nameExists {
			return mdns.RcodeSuccess
		}
		return mdns.RcodeYXDomain
	case UpdateRRsetExists:
		if prerequisite.Type == mdns.TypeANY && nameExists || len(rrset) > 0 {
			return mdns.RcodeSuccess
		}
		return mdns.RcodeNXRrset
	case UpdateRRsetNotExists:
		if prerequisite.Type == mdns.TypeANY && !nameExists || len(rrset) == 0 {
			return mdns.RcodeSuccess
		}
		return mdns.RcodeYXRrset
	case UpdateRRsetEquals:
		if sameUpdateRRSet(rrset, prerequisite.Records, zoneClass) {
			return mdns.RcodeSuccess
		}
		return mdns.RcodeNXRrset
	default:
		return mdns.RcodeFormatError
	}
}

func sameUpdateRRSet(left, right []mdns.RR, zoneClass uint16) bool {
	left = uniqueUpdateRRs(left, zoneClass)
	right = uniqueUpdateRRs(right, zoneClass)
	if len(left) != len(right) {
		return false
	}
	for _, record := range left {
		if !containsUpdateRecord(right, record, zoneClass) {
			return false
		}
	}
	return true
}

func uniqueUpdateRRs(records []mdns.RR, zoneClass uint16) []mdns.RR {
	unique := make([]mdns.RR, 0, len(records))
	for _, record := range records {
		if !containsUpdateRecord(unique, record, zoneClass) {
			unique = append(unique, record)
		}
	}
	return unique
}

func containsUpdateRecord(records []mdns.RR, candidate mdns.RR, zoneClass uint16) bool {
	for _, record := range records {
		if sameUpdateRecord(record, candidate, zoneClass) {
			return true
		}
	}
	return false
}

func sameUpdateRecord(left, right mdns.RR, zoneClass uint16) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	left = mdns.Copy(left)
	right = mdns.Copy(right)
	leftHeader, rightHeader := left.Header(), right.Header()
	if leftHeader.Rrtype != rightHeader.Rrtype || mdns.CanonicalName(leftHeader.Name) != mdns.CanonicalName(rightHeader.Name) {
		return false
	}
	leftHeader.Name, rightHeader.Name = mdns.CanonicalName(leftHeader.Name), mdns.CanonicalName(rightHeader.Name)
	leftHeader.Class, rightHeader.Class = zoneClass, zoneClass
	leftHeader.Ttl, rightHeader.Ttl = 0, 0
	leftHeader.Rdlength, rightHeader.Rdlength = 0, 0
	leftGeneric, leftOK := left.(*mdns.RFC3597)
	rightGeneric, rightOK := right.(*mdns.RFC3597)
	if leftOK || rightOK {
		if !leftOK || !rightOK {
			return false
		}
		leftData, leftErr := hex.DecodeString(leftGeneric.Rdata)
		rightData, rightErr := hex.DecodeString(rightGeneric.Rdata)
		return leftErr == nil && rightErr == nil && bytes.Equal(leftData, rightData)
	}
	return mdns.IsDuplicate(left, right)
}

func sameUpdateAddRecord(left, right mdns.RR, zoneClass uint16) bool {
	if sameUpdateRecord(left, right, zoneClass) {
		return true
	}
	if left == nil || right == nil || left.Header().Rrtype != updateTypeWKS || right.Header().Rrtype != updateTypeWKS ||
		mdns.CanonicalName(left.Header().Name) != mdns.CanonicalName(right.Header().Name) {
		return false
	}
	leftWKS, leftOK := left.(*mdns.RFC3597)
	rightWKS, rightOK := right.(*mdns.RFC3597)
	if !leftOK || !rightOK {
		return false
	}
	leftData, leftErr := hex.DecodeString(leftWKS.Rdata)
	rightData, rightErr := hex.DecodeString(rightWKS.Rdata)
	return leftErr == nil && rightErr == nil && len(leftData) >= 5 && len(rightData) >= 5 &&
		bytes.Equal(leftData[:5], rightData[:5])
}

func cloneUpdateRecords(records []mdns.RR) []mdns.RR {
	cloned := make([]mdns.RR, len(records))
	for index, record := range records {
		if record != nil {
			cloned[index] = mdns.Copy(record)
		}
	}
	return cloned
}
