package store

import (
	"context"
	"testing"
)

func registerTestPrivacyOwner(t *testing.T, table, column string, export bool) {
	t.Helper()
	entry := privacyOwnerEntry{table: table, column: column, parentTable: "users", parentKey: "id", export: export}
	privacyOwnershipRegistry = append(privacyOwnershipRegistry, entry)
	t.Cleanup(func() {
		for index := len(privacyOwnershipRegistry) - 1; index >= 0; index-- {
			if privacyOwnershipRegistry[index] == entry {
				privacyOwnershipRegistry = append(privacyOwnershipRegistry[:index], privacyOwnershipRegistry[index+1:]...)
				return
			}
		}
	})
}

func TestPrivacyOwnershipRegistryRejectsUnregisteredOwnerColumn(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.DB().Exec(`CREATE TABLE privacy_unregistered_owner (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	err := validatePrivacyOwnershipRegistry(context.Background(), s)
	if err == nil || err.Error() != "store: privacy ownership registry is missing privacy_unregistered_owner.user_id -> users.id" {
		t.Fatalf("validatePrivacyOwnershipRegistry error = %v", err)
	}
}

func TestPrivacyOwnershipRegistryRejectsUnregisteredUserForeignKey(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.DB().Exec(`CREATE TABLE privacy_unregistered_fk (id INTEGER PRIMARY KEY, account_id INTEGER REFERENCES users(id))`); err != nil {
		t.Fatal(err)
	}
	err := validatePrivacyOwnershipRegistry(context.Background(), s)
	if err == nil || err.Error() != "store: privacy ownership registry is missing privacy_unregistered_fk.account_id -> users.id" {
		t.Fatalf("validatePrivacyOwnershipRegistry error = %v", err)
	}
}
