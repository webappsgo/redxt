package store

import (
	"context"
	"testing"

	"github.com/webappsgo/redxt/src/server/model"
)

func TestListOrgZoneTransferAuditScopesOrganizationAndZone(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	owner := makeUser(t, s, "transfer-owner", "transfer-owner@example.test")
	other := makeUser(t, s, "transfer-other", "transfer-other@example.test")
	org := makeOrg(t, s, "transfer-org", owner.ID)
	otherOrg := makeOrg(t, s, "transfer-other-org", other.ID)

	for _, entry := range []model.AuditEntry{
		{SubjectID: org.ID, Event: EventZoneTransferNotify, ActorType: model.ActorUser, ActorID: owner.ID, TargetID: 11, Details: `{"target":"ns1.example.test.","status":"sent"}`},
		{SubjectID: org.ID, Event: EventZoneTransferNotify, ActorType: model.ActorUser, ActorID: owner.ID, TargetID: 12, Details: `{"target":"ns2.example.test.","status":"failed"}`},
		{SubjectID: otherOrg.ID, Event: EventZoneTransferNotify, ActorType: model.ActorUser, ActorID: other.ID, TargetID: 11, Details: `{"target":"ns3.example.test.","status":"sent"}`},
	} {
		if err := s.RecordOrgAudit(ctx, entry); err != nil {
			t.Fatalf("RecordOrgAudit: %v", err)
		}
	}

	entries, err := s.ListOrgZoneTransferAudit(ctx, org.ID, 11, 10)
	if err != nil {
		t.Fatalf("ListOrgZoneTransferAudit: %v", err)
	}
	if len(entries) != 1 || entries[0].SubjectID != org.ID || entries[0].TargetID != 11 {
		t.Fatalf("entries = %#v, want only org %d zone 11", entries, org.ID)
	}
}
