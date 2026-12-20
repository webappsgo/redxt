package dns

import (
	"context"
	"strings"

	mdns "github.com/miekg/dns"
)

func (r *IterativeResolver) validateRecursiveRRSIGAnswer(ctx context.Context, question mdns.Question,
	response *mdns.Msg, state *recursiveResolutionState, lookupDepth int) error {
	if response == nil || state == nil || lookupDepth >= maxNameserverLookupDepth {
		return ErrDNSSECBogus
	}
	signatureCount := 0
	for _, record := range response.Answer {
		signature, ok := record.(*mdns.RRSIG)
		if !ok {
			continue
		}
		signatureCount++
		if signature.Hdr.Class != question.Qclass ||
			!strings.EqualFold(mdns.CanonicalName(signature.Hdr.Name), mdns.CanonicalName(question.Name)) ||
			!mdns.IsSubDomain(mdns.CanonicalName(signature.SignerName), mdns.CanonicalName(question.Name)) ||
			signature.TypeCovered == 0 || signature.TypeCovered == mdns.TypeRRSIG {
			return ErrDNSSECBogus
		}
		coveredQuestion := mdns.Question{Name: question.Name, Qtype: signature.TypeCovered, Qclass: question.Qclass}
		coveredResponse, secure, err := r.resolveMinimized(ctx, coveredQuestion, state, lookupDepth+1)
		if err != nil {
			return err
		}
		if !secure || coveredResponse == nil || !containsDNSSECSignature(coveredResponse.Answer, signature) {
			return ErrDNSSECBogus
		}
		rrset := make([]mdns.RR, 0)
		for _, covered := range coveredResponse.Answer {
			if covered != nil && covered.Header() != nil && covered.Header().Rrtype == signature.TypeCovered &&
				covered.Header().Class == signature.Hdr.Class &&
				strings.EqualFold(mdns.CanonicalName(covered.Header().Name), mdns.CanonicalName(signature.Hdr.Name)) {
				rrset = append(rrset, covered)
			}
		}
		if err := ValidateRRSet(rrset, []*mdns.RRSIG{signature},
			state.trustedKeys[mdns.CanonicalName(signature.SignerName)], state.now); err != nil {
			return err
		}
	}
	if signatureCount == 0 {
		return ErrDNSSECBogus
	}
	return nil
}

func hasDNSSECSignatures(records []mdns.RR) bool {
	for _, record := range records {
		if _, ok := record.(*mdns.RRSIG); ok {
			return true
		}
	}
	return false
}

func hasNonSignatureAnswers(records []mdns.RR) bool {
	for _, record := range records {
		if record != nil && record.Header() != nil && record.Header().Rrtype != mdns.TypeRRSIG {
			return true
		}
	}
	return false
}

func containsDNSSECSignature(records []mdns.RR, expected *mdns.RRSIG) bool {
	for _, record := range records {
		actual, ok := record.(*mdns.RRSIG)
		if !ok || actual.Hdr.Class != expected.Hdr.Class ||
			!strings.EqualFold(mdns.CanonicalName(actual.Hdr.Name), mdns.CanonicalName(expected.Hdr.Name)) ||
			actual.TypeCovered != expected.TypeCovered || actual.Algorithm != expected.Algorithm ||
			actual.Labels != expected.Labels || actual.OrigTtl != expected.OrigTtl ||
			actual.Expiration != expected.Expiration || actual.Inception != expected.Inception ||
			actual.KeyTag != expected.KeyTag ||
			!strings.EqualFold(mdns.CanonicalName(actual.SignerName), mdns.CanonicalName(expected.SignerName)) ||
			actual.Signature != expected.Signature {
			continue
		}
		return true
	}
	return false
}
