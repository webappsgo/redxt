package store

import (
	"context"
	"fmt"
)

type privacyOwnerEntry struct {
	table       string
	column      string
	parentTable string
	parentKey   string
	export      bool
	filter      string
	filterValue string
	database    string
	cleanup     string
}

// privacyOwnershipRegistry declares the direct ownership edges that start
// subject export and deletion traversal. Descendant rows inherit ownership
// only through foreign keys from a registered subject-owned row.
var privacyOwnershipRegistry = []privacyOwnerEntry{
	{table: "user_notifications", column: "user_id", parentTable: "users", parentKey: "id", export: true},
	{table: "user_avatars", column: "user_id", parentTable: "users", parentKey: "id", export: true},
	{table: "password_history", column: "account_id", parentTable: "users", parentKey: "id", filter: "account_kind", filterValue: "user"},
	{table: "user_activations", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "user_preferences", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "user_consents", column: "user_id", parentTable: "users", parentKey: "id", export: true},
	{table: "user_sessions", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "password_resets", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "email_verifications", column: "user_id", parentTable: "users", parentKey: "id", filter: "user_type", filterValue: "user"},
	{table: "email_verifications_legacy_v1", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "totp_secrets", column: "user_id", parentTable: "users", parentKey: "id", filter: "user_type", filterValue: "user"},
	{table: "passkeys", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "passkey_challenges", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "passkey_login_challenges", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "webauthn_challenges", column: "user_id", parentTable: "users", parentKey: "id", filter: "user_type", filterValue: "user"},
	{table: "reauth_proofs", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "recovery_keys", column: "user_id", parentTable: "users", parentKey: "id", filter: "user_type", filterValue: "user"},
	{table: "recovery_acknowledgements", column: "user_id", parentTable: "users", parentKey: "id", filter: "user_type", filterValue: "user"},
	{table: "privacy_subjects", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "privacy_requests", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "trusted_devices", column: "user_id", parentTable: "users", parentKey: "id"},
	{table: "organizations", column: "owner_id", parentTable: "users", parentKey: "id", export: true},
	{table: "organization_members", column: "user_id", parentTable: "users", parentKey: "id", export: true},
	{table: "zone_grants", column: "user_id", parentTable: "users", parentKey: "id", export: true},
	{table: "ddns_hostnames", column: "user_id", parentTable: "users", parentKey: "id", export: true},
	{table: "tokens", column: "owner_id", parentTable: "users", parentKey: "id", filter: "owner_type", filterValue: "user"},
	{table: "api_tokens", column: "owner_id", parentTable: "users", parentKey: "id", filter: "owner_type", filterValue: "user"},
	{table: "agents", column: "owner_id", parentTable: "users", parentKey: "id", filter: "scope", filterValue: "user", database: "server.db", cleanup: "delete_user_agents"},
}

var privacyOwnershipExemptions = map[string]string{
	"invitations.invited_by":       "organization-owned invitations retain actor attribution when an invited account is deleted",
	"scheduled_changes.created_by": "organization-owned scheduled changes retain actor attribution when an account is deleted",
}

func registeredPrivacyOwner(table, column, parentTable, parentKey string) (privacyOwnerEntry, bool) {
	for _, entry := range privacyOwnershipRegistry {
		if entry.table == table && entry.column == column && entry.parentTable == parentTable && entry.parentKey == parentKey {
			return entry, true
		}
	}
	return privacyOwnerEntry{}, false
}

func validatePrivacyOwnershipRegistry(ctx context.Context, s *Store) error {
	tables, err := s.privacyTableNames(ctx)
	if err != nil {
		return err
	}
	for _, table := range tables {
		columns, err := s.privacyColumns(ctx, table)
		if err != nil {
			return err
		}
		fks, err := s.privacyForeignKeys(ctx, table)
		if err != nil {
			return err
		}
		for _, column := range columns {
			parent, ownerColumn := "", ""
			if column == "user_id" {
				parent, ownerColumn = "users", "id"
			} else if table == "password_history" && column == "account_id" {
				parent, ownerColumn = "users", "id"
			} else {
				for _, fk := range fks {
					if fk.from == column && fk.table == "users" {
						parent, ownerColumn = fk.table, fk.to
						break
					}
				}
			}
			if parent == "" || table == "users" {
				continue
			}
			if _, ok := registeredPrivacyOwner(table, column, parent, ownerColumn); !ok {
				if reason := privacyOwnershipExemptions[table+"."+column]; reason != "" {
					continue
				}
				return fmt.Errorf("store: privacy ownership registry is missing %s.%s -> %s.%s", table, column, parent, ownerColumn)
			}
		}
	}
	return nil
}
