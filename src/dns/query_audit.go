package dns

import (
	"context"
	"fmt"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// QueryAuditContext attaches per-request zone attribution for transports that
// call Answer directly instead of using ServeDNS.
func (a *Authoritative) QueryAuditContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, queryAuditStateKey{}, &queryAuditState{})
}

// ReportQueryAudit emits one completed query for a direct-answer transport.
// ClientIP is truncated before the callback receives the event.
func (a *Authoritative) ReportQueryAudit(ctx context.Context, event QueryAuditEvent) {
	if a == nil || a.queryAudit == nil || event.ClientIP == "" || event.QName == "" || event.QType == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	event.ClientIP = anonymizeQueryClientIP(event.ClientIP)
	if event.ClientIP == "" {
		return
	}
	if state, ok := ctx.Value(queryAuditStateKey{}).(*queryAuditState); ok {
		event.OrgID, event.ZoneID = state.orgID, state.zoneID
	}
	if event.QClass == "" {
		event.QClass = mdns.ClassToString[mdns.ClassINET]
	}
	if event.RCode == "" {
		event.RCode = fmt.Sprintf("RCODE%d", mdns.RcodeServerFailure)
	}
	if event.LatencyUS < 0 {
		event.LatencyUS = 0
	}
	a.queryAudit(ctx, event)
}

func queryAuditEvent(request, response *mdns.Msg, clientIP, transport string, started time.Time) (QueryAuditEvent, bool) {
	if request == nil || response == nil || request.Opcode != mdns.OpcodeQuery || len(request.Question) != 1 {
		return QueryAuditEvent{}, false
	}
	question := request.Question[0]
	qtype := mdns.TypeToString[question.Qtype]
	if qtype == "" {
		qtype = fmt.Sprintf("TYPE%d", question.Qtype)
	}
	qclass := mdns.ClassToString[question.Qclass]
	if qclass == "" {
		qclass = fmt.Sprintf("CLASS%d", question.Qclass)
	}
	rcode := mdns.RcodeToString[response.Rcode]
	if rcode == "" {
		rcode = fmt.Sprintf("RCODE%d", response.Rcode)
	}
	return QueryAuditEvent{
		ClientIP: clientIP, Transport: transport, QName: mdns.CanonicalName(question.Name),
		QType: qtype, QClass: qclass, RCode: rcode, AnswerCount: len(response.Answer),
		Answer:    queryAuditAnswers(response.Answer),
		LatencyUS: time.Since(started).Microseconds(),
	}, true
}

func queryAuditAnswers(records []mdns.RR) []string {
	answers := make([]string, 0, len(records))
	for _, record := range records {
		if record == nil {
			continue
		}
		answers = append(answers, strings.TrimSpace(record.String()))
	}
	return answers
}
