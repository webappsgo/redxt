package service

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
	"golang.org/x/crypto/bcrypt"
)

// testPassword satisfies the default password policy, so a test that
// means to exercise something else is not turned back at validation.
const testPassword = "Correct-Horse9-Battery"

// stubResolver answers ownership lookups from a fixed table, which is
// what lets the verification flow be exercised without a network.
type stubResolver struct {
	records map[string][]string
	err     error
}

// LookupTXT returns the published values for a name.
func (s stubResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if s.err != nil {
		return nil, s.err
	}
	values, ok := s.records[name]
	if !ok {
		return nil, errors.New("no such host")
	}
	return values, nil
}

// newTestService builds a service over a real database with multi-user,
// organizations, and custom domains all switched on.
func newTestService(t *testing.T) *Service {
	t.Helper()

	db, err := database.OpenUsers(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err = database.EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	serverDB, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	if err = database.EnsureServerSchema(context.Background(), serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}

	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("GenerateEncryptionKey: %v", err)
	}
	cipher, err := security.NewCipher(key, 1)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Server.Users.Enabled = true
	cfg.Server.Users.Registration.Mode = "open"
	cfg.Server.Users.Registration.RequireEmailVerification = false
	cfg.Server.Orgs.Enabled = true
	cfg.Server.Orgs.Creation.Mode = "open"

	svc, err := New(Options{Store: store.New(db), ServerDB: serverDB, Config: cfg, Cipher: cipher})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

// newUser registers one account.
func newUser(t *testing.T, svc *Service, username string) model.User {
	t.Helper()

	account, err := svc.Register(context.Background(), RegisterInput{
		Username: username,
		Email:    username + "@example.test",
		Password: testPassword,
	})
	if err != nil {
		t.Fatalf("Register %s: %v", username, err)
	}
	return account
}

// newOrg creates a shared organization owned by the given user.
func newOrg(t *testing.T, svc *Service, ownerID int64, slug string) model.Org {
	t.Helper()

	org, err := svc.CreateOrg(context.Background(), ownerID, CreateOrgInput{
		Slug: slug,
		Name: strings.ToUpper(slug),
	})
	if err != nil {
		t.Fatalf("CreateOrg %s: %v", slug, err)
	}
	return org
}

// addMember puts a second user into an organization at a given role.
func addMember(t *testing.T, svc *Service, org model.Org, ownerID int64, member model.User, role user.Role) {
	t.Helper()

	ctx := context.Background()
	invite, err := svc.InviteMember(ctx, org.ID, ownerID, InviteInput{
		Email: member.Email,
		Role:  string(role),
	})
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}
	if _, err = svc.AcceptInvite(ctx, member.ID, invite.Code); err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
}

// TestRegistrationModesDecideWhoMaySignUp covers the PART 34 mode table,
// including the case where open mode accepts an invite it does not
// require.
func TestRegistrationModesDecideWhoMaySignUp(t *testing.T) {
	tests := []struct {
		name    string
		mode    string
		invited bool
		wantErr error
	}{
		{name: "open accepts an unaided signup", mode: "open"},
		{name: "open still accepts an invited signup", mode: "open", invited: true},
		{name: "invite refuses an unaided signup", mode: "invite", wantErr: ErrForbidden},
		{name: "admin_only refuses an unaided signup", mode: "admin_only", wantErr: ErrForbidden},
		{name: "disabled refuses an unaided signup", mode: "disabled", wantErr: ErrForbidden},
		{name: "disabled refuses an issued invite", mode: "disabled", invited: true, wantErr: ErrDisabled},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t)
			ctx := context.Background()

			// The invite is issued while the mode still permits it, so
			// the case under test is the redemption and not the issuing.
			var code string
			if tt.invited {
				host := newUser(t, svc, "ada")
				org := newOrg(t, svc, host.ID, "acme")
				invite, err := svc.InviteMember(ctx, org.ID, host.ID, InviteInput{
					Email: "grace@example.test",
					Role:  string(user.RoleViewer),
				})
				if err != nil {
					t.Fatalf("InviteMember: %v", err)
				}
				code = invite.Code
			}

			svc.config.Server.Users.Registration.Mode = tt.mode

			created, err := svc.Register(ctx, RegisterInput{
				Username:   "grace",
				Email:      "grace@example.test",
				Password:   testPassword,
				InviteCode: code,
			})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err == nil && tt.invited && created.MustChangePassword {
				t.Fatal("invitee who chose a password was incorrectly forced to change it")
			}
		})
	}
}

func TestOrganizationSlugUsesSharedReservedRulesOnly(t *testing.T) {
	svc := newTestService(t)
	owner := newUser(t, svc, "alice")

	org, err := svc.CreateOrg(context.Background(), owner.ID, CreateOrgInput{Slug: "superadmin"})
	if err != nil || org.Slug != "superadmin" {
		t.Fatalf("CreateOrg(superadmin) = %#v, %v; want username-only word accepted as a slug", org, err)
	}

	_, err = svc.CreateOrg(context.Background(), owner.ID, CreateOrgInput{Slug: "admin1"})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateOrg(admin1) error = %v, want the same conflict as an occupied slug", err)
	}
}

func TestConfiguredUsernameBlocklistIsRegularUserOnly(t *testing.T) {
	svc := newTestService(t)
	svc.config.Server.Users.Registration.Mode = "open"
	svc.config.Server.Users.UsernameBlocklistExtra = []string{"brandname"}
	owner := newUser(t, svc, "alice")
	if _, err := svc.CreateOrg(context.Background(), owner.ID, CreateOrgInput{Slug: "brandname"}); err != nil {
		t.Fatalf("CreateOrg(brandname): %v; extra username blocks must not apply to orgs", err)
	}
	_, err := svc.Register(context.Background(), RegisterInput{
		Username: "brandname",
		Email:    "brandname@example.test",
		Password: testPassword,
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("Register(brandname) error = %v, want ErrConflict", err)
	}
}

func TestConfiguredUsernameBlocklistDoesNotApplyToOrgSlugs(t *testing.T) {
	svc := newTestService(t)
	svc.config.Server.Users.Registration.Mode = "open"
	svc.config.Server.Users.UsernameBlocklistExtra = []string{"brandname"}
	owner := newUser(t, svc, "alice")
	if _, err := svc.CreateOrg(context.Background(), owner.ID, CreateOrgInput{Slug: "brandname"}); err != nil {
		t.Fatalf("CreateOrg(brandname): %v; extra username blocks must not affect org slugs", err)
	}
	if _, err := svc.Register(context.Background(), RegisterInput{
		Username: "brandname",
		Email:    "blocked@example.test",
		Password: testPassword,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("Register(brandname) error = %v, want ErrConflict", err)
	}
}

// TestRepeatedFailuresLockTheAccount is the PART 34 lockout rule, which
// is what stops an online guessing run.
func TestRepeatedFailuresLockTheAccount(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	const limit = 3
	svc.config.Server.Security.AccountLockout.Soft.Attempts = limit
	svc.config.Server.Security.AccountLockout.Soft.Duration = config.Duration(time.Hour)
	var eventName string
	var eventDetails map[string]any
	svc.securityEvent = func(_ context.Context, event string, details map[string]any) error {
		eventName, eventDetails = event, details
		return nil
	}
	account := newUser(t, svc, "ada")

	for i := 0; i < limit; i++ {
		_, err := svc.Login(ctx, LoginInput{Identifier: "ada", Password: "wrong"})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: err = %v, want %v", i+1, err, ErrInvalidCredentials)
		}
	}
	if eventName != "security.account_soft_locked" || eventDetails["attempts"] != limit {
		t.Fatalf("lockout event = %q %+v", eventName, eventDetails)
	}
	if id, ok := eventDetails["account_id"].(string); !ok || id == "" || id == strconv.FormatInt(account.ID, 10) {
		t.Fatalf("lockout event account id is not masked: %#v", eventDetails["account_id"])
	}

	// Past the limit the correct password must not open a session
	// either, or the lockout would only delay a guessing run rather
	// than stop it.
	_, err := svc.Login(ctx, LoginInput{Identifier: "ada", Password: testPassword})
	if !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("err = %v, want %v", err, ErrAccountLocked)
	}
	var locked *AccountLockedError
	if !errors.As(err, &locked) || locked.Permanent || locked.RetryAfter <= 0 || locked.RetryAfter > time.Hour {
		t.Fatalf("lockout details = %#v, want one-hour temporary lock", locked)
	}

	if _, err = svc.User(ctx, account.ID); err != nil {
		t.Fatalf("User: %v", err)
	}
	resetToken, _, err := svc.StartPasswordReset(ctx, "ada")
	if err != nil || resetToken == "" {
		t.Fatalf("StartPasswordReset: token=%q err=%v", resetToken, err)
	}
	if err := svc.CompletePasswordReset(ctx, resetToken, "Correct-Horse9-New"); err != nil {
		t.Fatalf("CompletePasswordReset: %v", err)
	}
	if eventName != "security.account_unlocked" || eventDetails["unlocked_by"] != "password_reset" {
		t.Fatalf("password-reset unlock event = %q %+v", eventName, eventDetails)
	}
}

// TestSignInIsRefusedTheSameWayWhicheverHalfIsWrong is the PART 11 rule
// against a credential oracle, checked at the service boundary where the
// distinction actually exists.
func TestSignInIsRefusedTheSameWayWhicheverHalfIsWrong(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	newUser(t, svc, "ada")

	_, wrongPassword := svc.Login(ctx, LoginInput{Identifier: "ada", Password: "wrong"})
	_, noSuchUser := svc.Login(ctx, LoginInput{Identifier: "nobody", Password: "wrong"})

	if !errors.Is(wrongPassword, ErrInvalidCredentials) {
		t.Fatalf("wrong password: err = %v, want %v", wrongPassword, ErrInvalidCredentials)
	}
	if !errors.Is(noSuchUser, ErrInvalidCredentials) {
		t.Fatalf("unknown account: err = %v, want %v", noSuchUser, ErrInvalidCredentials)
	}
	if wrongPassword.Error() != noSuchUser.Error() {
		t.Errorf("a wrong password fails with %q and an unknown account with %q, which distinguishes them",
			wrongPassword, noSuchUser)
	}
}

func TestZoneOwnershipVerificationAndRecordLifecycle(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "dnsowner")
	org := newOrg(t, svc, owner.ID, "dnsorg")

	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if zone.Status != "pending" || zone.VerificationToken == "" {
		t.Fatalf("created zone = status %q with challenge %t, want pending with challenge", zone.Status, zone.VerificationToken != "")
	}
	if zone.VerificationTokenEncrypted == "" || zone.VerificationTokenEncrypted == zone.VerificationToken {
		t.Fatal("zone verification challenge was not stored encrypted")
	}
	instructions, err := svc.ZoneVerificationInstructions(ctx, org.ID, owner.ID, zone.ID)
	if err != nil {
		t.Fatalf("ZoneVerificationInstructions: %v", err)
	}
	if instructions.Name != "_verify.example.test." || instructions.Type != "TXT" || instructions.Value != zone.VerificationToken {
		t.Fatalf("verification instructions = %+v, want the pending zone challenge", instructions)
	}

	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + "example.test.": {zone.VerificationToken},
	}})
	verified, err := svc.VerifyZone(ctx, org.ID, owner.ID, zone.ID)
	if err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	if verified.Status != "active" || verified.VerificationTokenHash != "" || verified.VerificationTokenEncrypted != "" {
		t.Fatalf("verified zone = status %q with hash %t and encrypted challenge %t, want active without challenge material", verified.Status, verified.VerificationTokenHash != "", verified.VerificationTokenEncrypted != "")
	}
	if _, err := svc.ZoneVerificationInstructions(ctx, org.ID, owner.ID, zone.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ZoneVerificationInstructions after verification error = %v, want %v", err, ErrNotFound)
	}

	record, err := svc.CreateZoneRecord(ctx, org.ID, owner.ID, zone.ID, RecordInput{
		Name: "www", Type: "A", RData: "192.0.2.10",
	})
	if err != nil {
		t.Fatalf("CreateZoneRecord: %v", err)
	}
	if record.Name != "www.example.test." || record.TTL != zone.DefaultTTL || !record.Healthy {
		t.Fatalf("created record = %+v, want normalized owner, default TTL, healthy", record)
	}

	updated, err := svc.UpdateZoneRecord(ctx, org.ID, owner.ID, zone.ID, record.ID, RecordInput{
		Name: "www", Type: "A", RData: "192.0.2.11",
	})
	if err != nil {
		t.Fatalf("UpdateZoneRecord: %v", err)
	}
	if updated.RData != "192.0.2.11" {
		t.Fatalf("updated record data = %q, want 192.0.2.11", updated.RData)
	}
	if err := svc.DeleteZoneRecord(ctx, org.ID, owner.ID, zone.ID, record.ID); err != nil {
		t.Fatalf("DeleteZoneRecord: %v", err)
	}
	if _, err := svc.ZoneRecord(ctx, org.ID, owner.ID, zone.ID, record.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ZoneRecord after delete error = %v, want %v", err, ErrNotFound)
	}
}

func TestZoneAndRecordMutationsQueueSummaryEvents(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	var events []string
	svc.webhookEvent = func(_ context.Context, event string, details map[string]any) error {
		if _, ok := details["name"].(string); !ok {
			t.Errorf("event %q has no safe resource name: %#v", event, details)
		}
		events = append(events, event)
		return nil
	}
	owner := newUser(t, svc, "webhookowner")
	org := newOrg(t, svc, owner.ID, "webhookorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "events.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if _, err := svc.CreateZoneRecord(ctx, org.ID, owner.ID, zone.ID, RecordInput{Name: "www", Type: "A", RData: "192.0.2.7"}); err != nil {
		t.Fatalf("CreateZoneRecord: %v", err)
	}
	want := []string{"zone.created", "record.created"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("webhook events = %#v, want %#v", events, want)
	}
}

func TestGenerateDNSSECKeyEncryptsPrivateMaterial(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "dnssec-generator")
	org := newOrg(t, svc, owner.ID, "dnssec-generator-org")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "signed.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + "signed.example.test.": {zone.VerificationToken},
	}})
	if _, err := svc.VerifyZone(ctx, org.ID, owner.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	defaultKeys, err := svc.store.DNSSECKeysByZone(ctx, zone.ID)
	if err != nil || len(defaultKeys) != 1 || defaultKeys[0].Role != "csk" || defaultKeys[0].State != "active" || defaultKeys[0].PrivateKeyEncrypted == "" {
		t.Fatalf("default DNSSEC keys after verification = %+v, %v; want one active encrypted CSK", defaultKeys, err)
	}

	key, err := svc.GenerateDNSSECKey(ctx, org.ID, owner.ID, zone.ID, "ksk", mdns.ED25519)
	if err != nil {
		t.Fatalf("GenerateDNSSECKey: %v", err)
	}
	if key.Role != "ksk" || key.Algorithm != mdns.ED25519 || key.Flags != mdns.ZONE|mdns.SEP || key.State != "active" {
		t.Fatalf("generated key metadata = %+v", key)
	}
	if key.PrivateKeyEncrypted == "" {
		t.Fatal("generated key has no encrypted private material")
	}
	privateText, err := svc.cipher.DecryptString(key.PrivateKeyEncrypted)
	if err != nil {
		t.Fatalf("DecryptString: %v", err)
	}
	public := &mdns.DNSKEY{Hdr: mdns.RR_Header{Name: zone.Name, Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET}, Flags: key.Flags, Protocol: 3, Algorithm: key.Algorithm, PublicKey: key.PublicKey}
	if public.KeyTag() != key.KeyTag {
		t.Fatalf("DNSKEY key tag = %d, stored key tag = %d", public.KeyTag(), key.KeyTag)
	}
	if _, err := public.NewPrivateKey(privateText); err != nil {
		t.Fatalf("stored private key does not match its DNSKEY: %v", err)
	}
	audit, err := svc.store.ListOrgAudit(ctx, org.ID, 20, 0)
	if err != nil {
		t.Fatalf("ListOrgAudit: %v", err)
	}
	if len(audit) == 0 || audit[0].Event != "dnssec.key_created" {
		t.Fatalf("latest audit event = %+v, want dnssec.key_created", audit)
	}
	if _, err := database.ExecContext(ctx, svc.store.DB(), database.TimeoutWrite, `DROP TABLE organization_audit`); err != nil {
		t.Fatalf("drop audit table for rollback check: %v", err)
	}
	if _, err := svc.GenerateDNSSECKey(ctx, org.ID, owner.ID, zone.ID, "zsk", mdns.ED25519); err == nil {
		t.Fatal("GenerateDNSSECKey succeeded without a durable audit table")
	}
	remaining, err := svc.store.DNSSECKeysByZone(ctx, zone.ID)
	if err != nil {
		t.Fatalf("DNSSECKeysByZone after audit failure: %v", err)
	}
	if len(remaining) != 2 || remaining[1].ID != key.ID {
		t.Fatalf("DNSSEC keys after audit failure = %+v, want the default CSK and previously audited key", remaining)
	}
}

func TestRotateDNSSECKeyPrepublishesAuditedReplacement(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "dnssec-rotate")
	org := newOrg(t, svc, owner.ID, "dnssec-rotate-org")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "rotate.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + "rotate.example.test.": {zone.VerificationToken},
	}})
	if _, err := svc.VerifyZone(ctx, org.ID, owner.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	current, err := svc.GenerateDNSSECKey(ctx, org.ID, owner.ID, zone.ID, "ksk", mdns.ED25519)
	if err != nil {
		t.Fatalf("GenerateDNSSECKey: %v", err)
	}
	rotation, err := svc.RotateDNSSECKey(ctx, org.ID, owner.ID, zone.ID, current.ID)
	if err != nil {
		t.Fatalf("RotateDNSSECKey: %v", err)
	}
	if rotation.PreviousKeyID != current.ID || rotation.Key.ID == current.ID || rotation.Key.Role != current.Role ||
		rotation.Key.Algorithm != current.Algorithm || rotation.Key.State != "published" || rotation.Status != "pending" || rotation.DSRecord == "" {
		t.Fatalf("rotation response = %+v", rotation)
	}
	if _, err := svc.RotateDNSSECKey(ctx, org.ID, owner.ID, zone.ID, current.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("second pending rotation error = %v, want ErrConflict", err)
	}
	keys, err := svc.DNSSECKeys(ctx, org.ID, owner.ID, zone.ID)
	if err != nil || len(keys) != 3 || keys[0].Role != "csk" || keys[0].State != "active" || keys[1].State != "active" || keys[2].State != "published" {
		t.Fatalf("DNSSEC keys after rotation = %+v, %v", keys, err)
	}
	audits, err := svc.store.ListOrgAudit(ctx, org.ID, 20, 0)
	if err != nil || len(audits) < 2 || audits[0].Event != store.EventDNSSECKeyRotationStarted {
		t.Fatalf("rotation audit = %+v, %v", audits, err)
	}
	if keys[2].PreviousKeyID != current.ID {
		t.Fatalf("replacement previous key ID = %d, want %d", keys[2].PreviousKeyID, current.ID)
	}
	if _, err := svc.store.UpdateDNSSECKeyState(ctx, zone.ID, rotation.Key.ID, "active", model.AuditEntry{
		SubjectID: org.ID, Event: store.EventDNSSECKeyStateChanged, ActorType: model.ActorUser, ActorID: owner.ID,
	}); err != nil {
		t.Fatalf("activate replacement: %v", err)
	}
	if _, err := svc.RotateDNSSECKey(ctx, org.ID, owner.ID, zone.ID, current.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("rotation with an active replacement error = %v, want ErrConflict", err)
	}
}

func TestZoneOwnershipVerificationRejectsWrongChallenge(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "dnsverify")
	org := newOrg(t, svc, owner.ID, "dnsverifyorg")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "verify.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + "verify.example.test.": {"wrong-challenge"},
	}})
	if _, err := svc.VerifyZone(ctx, org.ID, owner.ID, zone.ID); !errors.Is(err, ErrValidation) {
		t.Fatalf("VerifyZone error = %v, want %v", err, ErrValidation)
	}
}

// TestRoleDecidesWhatAMemberMayDo is the PART 35 permission gate,
// exercised through the service rather than the role table alone.
func TestRoleDecidesWhatAMemberMayDo(t *testing.T) {
	tests := []struct {
		name    string
		role    user.Role
		action  func(svc *Service, org model.Org, actorID int64) error
		wantErr bool
	}{
		{
			name: "an editor cannot rename the organization",
			role: user.RoleEditor,
			action: func(svc *Service, org model.Org, actorID int64) error {
				_, err := svc.UpdateOrg(context.Background(), org.ID, actorID,
					CreateOrgInput{Slug: org.Slug, Name: "Renamed"})
				return err
			},
			wantErr: true,
		},
		{
			name: "an editor cannot invite a member",
			role: user.RoleEditor,
			action: func(svc *Service, org model.Org, actorID int64) error {
				_, err := svc.InviteMember(context.Background(), org.ID, actorID,
					InviteInput{Email: "new@example.test", Role: string(user.RoleViewer)})
				return err
			},
			wantErr: true,
		},
		{
			name: "a viewer cannot issue a token",
			role: user.RoleViewer,
			action: func(svc *Service, org model.Org, actorID int64) error {
				_, err := svc.IssueToken(context.Background(), actorID,
					IssueTokenInput{Name: "ci", OrgID: org.ID})
				return err
			},
			wantErr: true,
		},
		{
			name: "a viewer cannot claim a domain",
			role: user.RoleViewer,
			action: func(svc *Service, org model.Org, actorID int64) error {
				_, err := svc.AddDomain(context.Background(), org.ID, actorID,
					AddDomainInput{Domain: "example.test"})
				return err
			},
			wantErr: true,
		},
		{
			name: "an admin may invite a member",
			role: user.RoleAdmin,
			action: func(svc *Service, org model.Org, actorID int64) error {
				_, err := svc.InviteMember(context.Background(), org.ID, actorID,
					InviteInput{Email: "new@example.test", Role: string(user.RoleViewer)})
				return err
			},
		},
		{
			name: "an admin cannot delete the organization",
			role: user.RoleAdmin,
			action: func(svc *Service, org model.Org, actorID int64) error {
				return svc.DeleteOrg(context.Background(), org.ID, actorID)
			},
			wantErr: true,
		},
		{
			name: "a viewer may read the member list",
			role: user.RoleViewer,
			action: func(svc *Service, org model.Org, actorID int64) error {
				_, err := svc.Members(context.Background(), org.ID, actorID)
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newTestService(t)
			owner := newUser(t, svc, "ada")
			member := newUser(t, svc, "grace")
			org := newOrg(t, svc, owner.ID, "acme")
			addMember(t, svc, org, owner.ID, member, tt.role)

			err := tt.action(svc, org, member.ID)
			if tt.wantErr {
				if !errors.Is(err, ErrForbidden) {
					t.Fatalf("err = %v, want %v", err, ErrForbidden)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v, want no error", err)
			}
		})
	}
}

// TestAnOutsiderCannotReachAnOrganization is the PART 35 isolation rule
// at the service boundary. A caller outside the organization is told it
// does not exist, because a refusal would confirm that it does.
func TestAnOutsiderCannotReachAnOrganization(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	owner := newUser(t, svc, "ada")
	outsider := newUser(t, svc, "mallory")
	org := newOrg(t, svc, owner.ID, "acme")

	tests := []struct {
		name   string
		action func() error
	}{
		{name: "read the members", action: func() error {
			_, err := svc.Members(ctx, org.ID, outsider.ID)
			return err
		}},
		{name: "read the audit trail", action: func() error {
			_, err := svc.OrgAudit(ctx, org.ID, outsider.ID, 10, 0)
			return err
		}},
		{name: "rename it", action: func() error {
			_, err := svc.UpdateOrg(ctx, org.ID, outsider.ID, CreateOrgInput{Slug: "acme", Name: "Stolen"})
			return err
		}},
		{name: "delete it", action: func() error {
			return svc.DeleteOrg(ctx, org.ID, outsider.ID)
		}},
		{name: "invite to it", action: func() error {
			_, err := svc.InviteMember(ctx, org.ID, outsider.ID, InviteInput{Email: "x@example.test"})
			return err
		}},
		{name: "issue a token for it", action: func() error {
			_, err := svc.IssueToken(ctx, outsider.ID, IssueTokenInput{Name: "ci", OrgID: org.ID})
			return err
		}},
		{name: "claim a domain for it", action: func() error {
			_, err := svc.AddDomain(ctx, org.ID, outsider.ID, AddDomainInput{Domain: "example.test"})
			return err
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.action(); !errors.Is(err, ErrNotFound) {
				t.Fatalf("err = %v, want %v", err, ErrNotFound)
			}
		})
	}
}

// TestATokenNeverExceedsItsIssuer is the PART 35 rule that a credential
// cannot be used to escalate: whatever role is asked for, the token
// comes back capped at the issuer's own.
func TestATokenNeverExceedsItsIssuer(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	owner := newUser(t, svc, "ada")
	member := newUser(t, svc, "grace")
	org := newOrg(t, svc, owner.ID, "acme")
	addMember(t, svc, org, owner.ID, member, user.RoleAdmin)

	issued, err := svc.IssueToken(ctx, member.ID, IssueTokenInput{
		Name:  "ci",
		OrgID: org.ID,
		Role:  string(user.RoleOwner),
	})
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if issued.Token.Role == string(user.RoleOwner) {
		t.Fatal("an admin issued a token carrying the owner role")
	}
	if issued.Token.Role != string(user.RoleAdmin) {
		t.Fatalf("role = %q, want %q", issued.Token.Role, string(user.RoleAdmin))
	}
	if issued.Token.Scope != string(security.ScopeGlobal) || !issued.Token.ExpiresAt.IsZero() {
		t.Fatalf("default token scope/expiry = %q/%s, want global/never", issued.Token.Scope, issued.Token.ExpiresAt)
	}

	// The secret is returned once and stored only as a digest, so the
	// stored row must not carry anything that can be presented.
	if issued.Secret == "" {
		t.Fatal("no secret returned")
	}
	if got, want := issued.Token.Last4, security.TokenLast4(issued.Secret); got != want {
		t.Fatalf("stored token suffix = %q, want %q", got, want)
	}
	stored, err := svc.store.TokenByID(ctx, issued.Token.ID)
	if err != nil || stored.Last4 != security.TokenLast4(issued.Secret) {
		t.Fatalf("read persisted token suffix = %q, error = %v", stored.Last4, err)
	}
	if strings.Contains(issued.Token.Hash, issued.Secret) {
		t.Error("the stored row carries the presentable secret")
	}

	auth, err := svc.AuthenticateToken(ctx, issued.Secret)
	if err != nil {
		t.Fatalf("AuthenticateToken: %v", err)
	}
	if auth.Role != user.RoleAdmin {
		t.Errorf("authenticated role = %q, want %q", auth.Role, string(user.RoleAdmin))
	}
	if auth.Token.OrgID != org.ID {
		t.Errorf("token org = %d, want %d", auth.Token.OrgID, org.ID)
	}
}

func TestRotatingTokenReplacesStoredSuffix(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "token-owner")
	org := newOrg(t, svc, owner.ID, "token-org")
	issued, err := svc.IssueToken(ctx, owner.ID, IssueTokenInput{Name: "rotate", OrgID: org.ID})
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	rotated, err := svc.RotateToken(ctx, owner.ID, issued.Token.ID)
	if err != nil {
		t.Fatalf("RotateToken: %v", err)
	}
	if rotated.Secret == issued.Secret || rotated.Token.Last4 != security.TokenLast4(rotated.Secret) {
		t.Fatalf("rotated token suffix = %q for secret suffix %q", rotated.Token.Last4, security.TokenLast4(rotated.Secret))
	}
	stored, err := svc.store.TokenByID(ctx, issued.Token.ID)
	if err != nil || stored.Last4 != security.TokenLast4(rotated.Secret) {
		t.Fatalf("read rotated token suffix = %q, error = %v", stored.Last4, err)
	}
}

func TestIssueTokenEnforcesConfiguredMaximumExpiry(t *testing.T) {
	svc := newTestService(t)
	svc.config.Server.Security.Tokens.MaxExpiry = config.Duration(time.Hour)
	ctx := context.Background()
	owner := newUser(t, svc, "ada")
	org := newOrg(t, svc, owner.ID, "acme")
	if _, err := svc.IssueToken(ctx, owner.ID, IssueTokenInput{
		Name: "too-long", OrgID: org.ID, ExpiresIn: 2 * time.Hour,
	}); err == nil {
		t.Fatal("IssueToken accepted an expiry beyond the configured maximum")
	}
	issued, err := svc.IssueToken(ctx, owner.ID, IssueTokenInput{
		Name: "within-limit", OrgID: org.ID, ExpiresIn: 30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("IssueToken within maximum: %v", err)
	}
	if issued.Token.ExpiresAt.IsZero() || time.Until(issued.Token.ExpiresAt) <= 0 || time.Until(issued.Token.ExpiresAt) > time.Hour {
		t.Fatalf("issued token expiry = %s, want a future time within one hour", issued.Token.ExpiresAt)
	}
}

func TestIssueOrgTokenUsesTheTighterLifetimeCapAndAlwaysExpires(t *testing.T) {
	svc := newTestService(t)
	svc.config.Server.Orgs.Tokens.MaxExpiry = config.Duration(2 * time.Hour)
	svc.config.Server.Security.Tokens.MaxExpiry = config.Duration(3 * time.Hour)
	svc.config.Server.Security.Tokens.DefaultExpiry = 0
	ctx := context.Background()
	owner := newUser(t, svc, "org-token-owner")
	org := newOrg(t, svc, owner.ID, "org-token-cap")

	if _, err := svc.IssueOrgToken(ctx, org.ID, owner.ID, OrgTokenInput{Name: "too-long", ExpiresIn: 3 * time.Hour}); err == nil {
		t.Fatal("IssueOrgToken accepted a lifetime beyond the organization cap")
	}
	issued, err := svc.IssueOrgToken(ctx, org.ID, owner.ID, OrgTokenInput{Name: "default-cap"})
	if err != nil {
		t.Fatalf("IssueOrgToken default lifetime: %v", err)
	}
	if issued.Token.OwnerType != string(security.OwnerOrg) || issued.Token.OwnerID != org.ID || issued.Token.OrgID != org.ID {
		t.Fatalf("token owner/org = %s/%d/%d, want org/%d/%d", issued.Token.OwnerType, issued.Token.OwnerID, issued.Token.OrgID, org.ID, org.ID)
	}
	if issued.Token.ExpiresAt.IsZero() || time.Until(issued.Token.ExpiresAt) <= 0 || time.Until(issued.Token.ExpiresAt) > 2*time.Hour {
		t.Fatalf("default organization token expiry = %s, want future within 2h", issued.Token.ExpiresAt)
	}
	if !strings.HasPrefix(issued.Secret, security.PrefixOrg) {
		t.Fatalf("organization token prefix = %q, want %q", issued.Secret, security.PrefixOrg)
	}

	rotated, err := svc.RotateOrgToken(ctx, org.ID, owner.ID, issued.Token.ID)
	if err != nil {
		t.Fatalf("RotateOrgToken: %v", err)
	}
	if rotated.Secret == issued.Secret || rotated.Token.ExpiresAt != issued.Token.ExpiresAt || rotated.Token.OwnerType != string(security.OwnerOrg) {
		t.Fatalf("rotation changed token lifetime/owner or retained secret: before=%+v after=%+v", issued.Token, rotated.Token)
	}
}

func TestIssueOrgTokenUsesGlobalLifetimeCapAndValidatesCustomExpiry(t *testing.T) {
	svc := newTestService(t)
	svc.config.Server.Orgs.Tokens.MaxExpiry = config.Duration(3 * time.Hour)
	svc.config.Server.Security.Tokens.MaxExpiry = config.Duration(time.Hour)
	ctx := context.Background()
	owner := newUser(t, svc, "org-token-global-cap")
	org := newOrg(t, svc, owner.ID, "org-token-global")
	if _, err := svc.IssueOrgToken(ctx, org.ID, owner.ID, OrgTokenInput{Name: "too-long", ExpiresIn: 2 * time.Hour}); err == nil {
		t.Fatal("IssueOrgToken accepted a lifetime beyond the global cap")
	}
	issued, err := svc.IssueOrgToken(ctx, org.ID, owner.ID, OrgTokenInput{
		Name: "custom", Custom: true, ExpiresAt: time.Now().UTC().Add(30 * time.Minute),
	})
	if err != nil || issued.Token.ExpiresAt.IsZero() {
		t.Fatalf("IssueOrgToken custom expiry = %s, error = %v", issued.Token.ExpiresAt, err)
	}
	if _, err = svc.IssueOrgToken(ctx, org.ID, owner.ID, OrgTokenInput{
		Name: "past", Custom: true, ExpiresAt: time.Now().UTC().Add(-time.Minute),
	}); err == nil {
		t.Fatal("IssueOrgToken accepted an expired custom date")
	}
}

// TestAViewerCannotIssueAWritingToken covers the other half of the
// scoping rule: the requested scope is refused rather than quietly
// widened past what the role can do.
func TestAViewerCannotIssueAWritingToken(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	owner := newUser(t, svc, "ada")
	member := newUser(t, svc, "grace")
	org := newOrg(t, svc, owner.ID, "acme")
	addMember(t, svc, org, owner.ID, member, user.RoleViewer)

	_, err := svc.IssueToken(ctx, member.ID, IssueTokenInput{
		Name:  "ci",
		OrgID: org.ID,
		Scope: string(security.ScopeReadWrite),
	})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("err = %v, want %v", err, ErrForbidden)
	}
}

// TestATokenIsRefusedOnceRevoked covers the lifecycle: a credential that
// was withdrawn must stop working immediately.
func TestATokenIsRefusedOnceRevoked(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	owner := newUser(t, svc, "ada")
	org := newOrg(t, svc, owner.ID, "acme")

	issued, err := svc.IssueToken(ctx, owner.ID, IssueTokenInput{Name: "ci", OrgID: org.ID})
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if err = svc.RevokeToken(ctx, owner.ID, issued.Token.ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, err = svc.AuthenticateToken(ctx, issued.Secret); err == nil {
		t.Fatal("a revoked token still authenticates")
	}
}

// TestGarbageIsNotAToken covers the invalid-input path on the credential
// check, which must fail rather than fall through to a match.
func TestGarbageIsNotAToken(t *testing.T) {
	svc := newTestService(t)

	for _, presented := range []string{"", "   ", "not-a-token", strings.Repeat("a", 512)} {
		if _, err := svc.AuthenticateToken(context.Background(), presented); err == nil {
			t.Errorf("AuthenticateToken(%q) succeeded", presented)
		}
	}
}

// TestADomainIsNotServedUntilItIsVerified is the PART 36 rule that
// ownership is proven before a custom domain is activated. Skipping it
// would let one organization claim a name another controls.
func TestADomainIsNotServedUntilItIsVerified(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	owner := newUser(t, svc, "ada")
	org := newOrg(t, svc, owner.ID, "acme")

	domain, err := svc.AddDomain(ctx, org.ID, owner.ID, AddDomainInput{Domain: "dns.example.test"})
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	if domain.Verified() {
		t.Fatal("a freshly claimed domain is already verified")
	}
	if domain.VerificationToken == "" {
		t.Fatal("no verification token was issued")
	}
	if requested, requestErr := svc.ResolveDomainRequest(ctx, domain.Name); requestErr != nil || requested.ID != domain.ID || requested.Status != model.DomainPending {
		t.Fatalf("ResolveDomainRequest for pending claim = (%+v, %v), want pending domain %d", requested, requestErr, domain.ID)
	}
	if _, err = svc.ResolveServableDomain(ctx, domain.Name); err == nil {
		t.Fatal("an unverified domain is already being served")
	}

	// With nothing published the check must fail and leave the domain
	// where it was.
	svc.SetResolver(stubResolver{records: map[string][]string{}})
	if _, err = svc.VerifyDomain(ctx, org.ID, owner.ID, domain.ID); err == nil {
		t.Fatal("verification passed with no record published")
	}
	if _, err = svc.ResolveServableDomain(ctx, domain.Name); err == nil {
		t.Fatal("a failed verification activated the domain")
	}

	// A record carrying the wrong value must not pass either.
	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + domain.Name: {"some-other-value"},
	}})
	if _, err = svc.VerifyDomain(ctx, org.ID, owner.ID, domain.ID); err == nil {
		t.Fatal("verification passed on a mismatched record")
	}

	// The published token activates it.
	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + domain.Name: {domain.VerificationToken},
	}})
	verified, err := svc.VerifyDomain(ctx, org.ID, owner.ID, domain.ID)
	if err != nil {
		t.Fatalf("VerifyDomain: %v", err)
	}
	if !verified.Verified() {
		t.Fatal("a domain with its record published is still unverified")
	}
	if resolved, resolveErr := svc.ResolveServableDomain(ctx, domain.Name+":443"); resolveErr != nil || resolved.ID != domain.ID {
		t.Fatalf("ResolveServableDomain = (%+v, %v), want domain %d", resolved, resolveErr, domain.ID)
	}
	if err = svc.SuspendDomain(ctx, org.ID, owner.ID, domain.ID, "security"); err != nil {
		t.Fatalf("SuspendDomain: %v", err)
	}
	if _, err = svc.ResolveServableDomain(ctx, domain.Name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveServableDomain after suspension = %v, want ErrNotFound", err)
	}
	if requested, requestErr := svc.ResolveDomainRequest(ctx, domain.Name); requestErr != nil || requested.ID != domain.ID || requested.Status != model.DomainSuspended {
		t.Fatalf("ResolveDomainRequest after suspension = (%+v, %v), want suspended domain %d", requested, requestErr, domain.ID)
	}
}

func TestResolveServableWildcardDomainMatchesOneLabelOnly(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "wildcard-domain-owner")
	org := newOrg(t, svc, owner.ID, "wildcard-domain-org")
	svc.config.Server.Features.CustomDomains.AllowWildcard = true
	domain, err := svc.AddDomain(ctx, org.ID, owner.ID, AddDomainInput{Domain: "*.wild.example.test"})
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + "wild.example.test": {domain.VerificationToken},
	}})
	if _, err = svc.VerifyDomain(ctx, org.ID, owner.ID, domain.ID); err != nil {
		t.Fatalf("VerifyDomain: %v", err)
	}
	resolved, err := svc.ResolveServableDomain(ctx, "one.wild.example.test")
	if err != nil || resolved.ID != domain.ID {
		t.Fatalf("one-label resolution = (%+v, %v), want domain %d", resolved, err, domain.ID)
	}
	if _, err = svc.ResolveServableDomain(ctx, "two.one.wild.example.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deep wildcard resolution = %v, want ErrNotFound", err)
	}
}

func TestExpiredDomainVerificationMustBeReissued(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "domain-expiry")
	org := newOrg(t, svc, owner.ID, "domain-expiry-org")
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	svc.clock = func() time.Time { return now }
	svc.config.Server.Features.CustomDomains.VerificationTTL = config.Duration(time.Hour)

	domain, err := svc.AddDomain(ctx, org.ID, owner.ID, AddDomainInput{Domain: "expiry.example.test"})
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	if !domain.VerificationExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("verification expiry = %s, want %s", domain.VerificationExpiresAt, now.Add(time.Hour))
	}

	now = now.Add(time.Hour)
	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + domain.Name: {domain.VerificationToken},
	}})
	if _, err := svc.VerifyDomain(ctx, org.ID, owner.ID, domain.ID); err == nil {
		t.Fatal("expired verification token was accepted")
	} else {
		var verificationErr *VerificationError
		if !errors.As(err, &verificationErr) || verificationErr.Code != CodeVerificationExpired {
			t.Fatalf("expired verification error = %v, want %s", err, CodeVerificationExpired)
		}
	}

	instructions, err := svc.VerificationInstructions(ctx, org.ID, owner.ID, domain.ID)
	if err != nil {
		t.Fatalf("VerificationInstructions after expiry: %v", err)
	}
	if instructions.Value == domain.VerificationToken {
		t.Fatal("expired verification token was not replaced")
	}
	refreshed, err := svc.store.DomainByID(ctx, domain.ID)
	if err != nil {
		t.Fatalf("DomainByID after renewal: %v", err)
	}
	if !refreshed.VerificationExpiresAt.Equal(now.Add(time.Hour)) || refreshed.VerificationStatus != model.VerificationPending {
		t.Fatalf("renewed verification state = %+v", refreshed)
	}

	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + domain.Name: {instructions.Value},
	}})
	if _, err := svc.VerifyDomain(ctx, org.ID, owner.ID, domain.ID); err != nil {
		t.Fatalf("VerifyDomain with renewed token: %v", err)
	}
}

// TestAnotherOrganizationCannotVerifyTheDomain closes the path where the
// ownership proof is satisfied but the caller is not entitled to the
// claim in the first place.
func TestAnotherOrganizationCannotVerifyTheDomain(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	owner := newUser(t, svc, "ada")
	outsider := newUser(t, svc, "mallory")
	org := newOrg(t, svc, owner.ID, "acme")
	other := newOrg(t, svc, outsider.ID, "rival")

	domain, err := svc.AddDomain(ctx, org.ID, owner.ID, AddDomainInput{Domain: "dns.example.test"})
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	svc.SetResolver(stubResolver{records: map[string][]string{
		VerificationPrefix + domain.Name: {domain.VerificationToken},
	}})

	if _, err = svc.VerifyDomain(ctx, org.ID, outsider.ID, domain.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("outsider on the owning org: err = %v, want %v", err, ErrNotFound)
	}
	if _, err = svc.VerifyDomain(ctx, other.ID, outsider.ID, domain.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("domain addressed through another org: err = %v, want %v", err, ErrNotFound)
	}
}

// TestPasswordChangeRequiresTheCurrentOne stops a borrowed session from
// being turned into permanent control of the account.
func TestPasswordChangeRequiresTheCurrentOne(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "ada")

	if err := svc.ChangePassword(ctx, account.ID, "wrong", "Another-Pass9-Here"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("err = %v, want %v", err, ErrInvalidCredentials)
	}
	if err := svc.ChangePassword(ctx, account.ID, testPassword, "short"); !errors.Is(err, ErrValidation) {
		t.Fatalf("weak replacement: err = %v, want %v", err, ErrValidation)
	}
	if err := svc.ChangePassword(ctx, account.ID, testPassword, "Another-Pass9-Here"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if _, err := svc.Login(ctx, LoginInput{Identifier: "ada", Password: testPassword}); !errors.Is(err, ErrInvalidCredentials) {
		t.Error("the old password still signs in")
	}
	if _, err := svc.Login(ctx, LoginInput{Identifier: "ada", Password: "Another-Pass9-Here"}); err != nil {
		t.Errorf("the new password does not sign in: %v", err)
	}
}

// TestEveryUserGetsAPersonalOrganization is the PART 35 rule that gives
// a new account somewhere to put a zone, since nothing attaches to a
// user directly.
func TestEveryUserGetsAPersonalOrganization(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "ada")

	orgs, err := svc.OrgsForUser(ctx, account.ID)
	if err != nil {
		t.Fatalf("OrgsForUser: %v", err)
	}
	if len(orgs) != 1 {
		t.Fatalf("orgs = %d, want 1", len(orgs))
	}

	access, err := svc.Access(ctx, orgs[0].ID, account.ID)
	if err != nil {
		t.Fatalf("Access: %v", err)
	}
	if access.Role != user.RoleOwner {
		t.Errorf("role = %q, want %q", access.Role, string(user.RoleOwner))
	}
}

func TestPersonalCustomDomainLimitAppliesPerUser(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "domain-owner")
	svc.config.Server.Features.CustomDomains.MaxDomainsPerUser = 1
	orgs, err := svc.OrgsForUser(ctx, account.ID)
	if err != nil || len(orgs) != 1 {
		t.Fatalf("personal organizations = %v, err = %v", orgs, err)
	}
	if _, err := svc.AddDomain(ctx, orgs[0].ID, account.ID, AddDomainInput{Domain: "first.example.test"}); err != nil {
		t.Fatalf("first personal domain: %v", err)
	}
	personalDomains, err := svc.store.ListDomainsByOwner(ctx, "user", account.ID)
	if err != nil || len(personalDomains) != 1 || personalDomains[0].Name != "first.example.test" {
		t.Fatalf("user-owned personal domains = %+v, error %v", personalDomains, err)
	}
	if _, err := svc.AddDomain(ctx, orgs[0].ID, account.ID, AddDomainInput{Domain: "second.example.test"}); !errors.Is(err, ErrDomainLimit) {
		t.Fatalf("second personal domain error = %v, want %v", err, ErrDomainLimit)
	}
}

func TestSharedCustomDomainLimitReturnsDomainLimit(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "domain-org-owner")
	svc.config.Server.Features.CustomDomains.MaxDomainsPerOrg = 1
	org := newOrg(t, svc, account.ID, "domain-cap")
	if _, err := svc.AddDomain(ctx, org.ID, account.ID, AddDomainInput{Domain: "first.example.test"}); err != nil {
		t.Fatalf("first organization domain: %v", err)
	}
	if _, err := svc.AddDomain(ctx, org.ID, account.ID, AddDomainInput{Domain: "second.example.test"}); !errors.Is(err, ErrDomainLimit) {
		t.Fatalf("second organization domain error = %v, want %v", err, ErrDomainLimit)
	}
}

func TestSharedCustomDomainLimitIsAtomicAcrossConcurrentClaims(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "domain-race-owner")
	svc.config.Server.Features.CustomDomains.MaxDomainsPerOrg = 1
	org := newOrg(t, svc, account.ID, "domain-race")
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, name := range []string{"first.example.test", "second.example.test"} {
		go func(domain string) {
			<-start
			_, err := svc.AddDomain(ctx, org.ID, account.ID, AddDomainInput{Domain: domain})
			results <- err
		}(name)
	}
	close(start)
	created, limited := 0, 0
	for range 2 {
		err := <-results
		switch {
		case err == nil:
			created++
		case errors.Is(err, ErrDomainLimit):
			limited++
		default:
			t.Fatalf("concurrent domain claim error = %v, want success or ErrDomainLimit", err)
		}
	}
	if created != 1 || limited != 1 {
		t.Fatalf("concurrent claims created=%d limit_errors=%d, want one each", created, limited)
	}
}

// TestAPrivateProfileIsHiddenFromStrangers covers the PART 34 privacy
// setting the public vanity URL has to respect.
func TestAPrivateProfileIsHiddenFromStrangers(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()

	account := newUser(t, svc, "ada")
	stranger := newUser(t, svc, "grace")

	if _, err := svc.UpdateProfile(ctx, account.ID, ProfileInput{
		DisplayName: "Ada",
		Visibility:  model.VisibilityPrivate,
	}); err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}

	if _, err := svc.UserProfile(ctx, "ada", 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("anonymous viewer: err = %v, want %v", err, ErrNotFound)
	}
	if _, err := svc.UserProfile(ctx, "ada", stranger.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("signed-in stranger: err = %v, want %v", err, ErrNotFound)
	}
	if _, err := svc.UserProfile(ctx, "ada", account.ID); err != nil {
		t.Errorf("the owner cannot see their own profile: %v", err)
	}
}

func TestPasswordHistoryRejectsReuseAndPasswordAgeForcesChangeAtLogin(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "password-history")
	svc.config.Server.Security.Password.HistoryCount = 2

	changed := "Correct-Horse9-Changed"
	if err := svc.ChangePassword(ctx, account.ID, testPassword, changed); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if err := svc.ChangePassword(ctx, account.ID, changed, testPassword); err == nil || !strings.Contains(err.Error(), "Password was used recently") {
		t.Fatalf("reusing the old password returned %v, want password-history rejection", err)
	}

	account, err := svc.User(ctx, account.ID)
	if err != nil {
		t.Fatalf("User: %v", err)
	}
	if account.PasswordChangedAt.IsZero() {
		t.Fatal("password change did not set password_changed_at")
	}
	svc.config.Server.Security.Password.MaxAgeDays = 1
	svc.clock = func() time.Time { return account.PasswordChangedAt.Add(48 * time.Hour) }

	result, err := svc.Login(ctx, LoginInput{Identifier: account.Username, Password: changed})
	if err != nil {
		t.Fatalf("Login with expired password: %v", err)
	}
	if !result.User.MustChangePassword {
		t.Fatal("expired password login did not enter forced-change state")
	}
	required, err := svc.PasswordChangeRequired(ctx, account.ID)
	if err != nil || !required {
		t.Fatalf("PasswordChangeRequired = %t, err %v; want true", required, err)
	}
}

func TestLoginRehashesVerifiedBcryptPassword(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "bcrypt-rehash")
	legacyHash, err := bcrypt.GenerateFromPassword([]byte(testPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	if err := svc.store.UpdatePasswordWithHistory(ctx, account.ID, string(legacyHash), 0); err != nil {
		t.Fatalf("seed legacy password hash: %v", err)
	}
	if _, err := svc.Login(ctx, LoginInput{Identifier: account.Username, Password: testPassword}); err != nil {
		t.Fatalf("Login with legacy bcrypt password: %v", err)
	}
	updated, err := svc.User(ctx, account.ID)
	if err != nil {
		t.Fatalf("User after login: %v", err)
	}
	if strings.HasPrefix(updated.PasswordHash, "$2") {
		t.Fatal("successful login did not replace the bcrypt hash")
	}
	valid, err := security.VerifyPassword(testPassword, updated.PasswordHash)
	if err != nil || !valid {
		t.Fatalf("VerifyPassword(rehashed value) = (%v, %v), want (true, nil)", valid, err)
	}
}

func TestMissingPasswordChangedAtExpiresWhenMaxAgeEnabled(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "legacy-password-age")
	svc.config.Server.Security.Password.MaxAgeDays = 1
	if _, err := svc.store.DB().ExecContext(ctx, `UPDATE users SET password_changed_at = NULL WHERE id = ?`, account.ID); err != nil {
		t.Fatalf("clear password_changed_at fixture: %v", err)
	}

	result, err := svc.Login(ctx, LoginInput{Identifier: account.Username, Password: testPassword})
	if err != nil {
		t.Fatalf("Login with missing password_changed_at: %v", err)
	}
	if !result.User.MustChangePassword {
		t.Fatal("account with missing password_changed_at did not enter forced-change state")
	}
}

func TestCompleteRequiredPasswordChangeUpdatesHistoryAndRotatesSession(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	account := newUser(t, svc, "forced-password-change")
	if err := svc.store.SetMustChangePassword(ctx, account.ID); err != nil {
		t.Fatalf("set forced-change state: %v", err)
	}
	svc.config.Server.Security.Password.HistoryCount = 2

	token, err := svc.CompleteRequiredPasswordChange(ctx, account.ID, "New-Password-93", true, "192.0.2.4", "test-agent")
	if err != nil {
		t.Fatalf("CompleteRequiredPasswordChange: %v", err)
	}
	if token == "" {
		t.Fatal("forced change returned no replacement browser session")
	}
	updated, err := svc.User(ctx, account.ID)
	if err != nil {
		t.Fatalf("read changed account: %v", err)
	}
	if updated.MustChangePassword || updated.PasswordChangedAt.IsZero() {
		t.Fatalf("updated password state = must_change:%t changed_at:%v", updated.MustChangePassword, updated.PasswordChangedAt)
	}
	if _, _, err := svc.ResolveSession(ctx, token); err != nil {
		t.Fatalf("replacement session does not resolve: %v", err)
	}
	history, err := svc.store.PasswordHistory(ctx, account.ID, 2)
	if err != nil {
		t.Fatalf("read password history: %v", err)
	}
	if len(history) != 1 || history[0] != account.PasswordHash {
		t.Fatalf("password history = %v, want the previous Argon2id hash", history)
	}
}

func TestCreateZoneFromTemplateExpandsDefaultsAndOverridesAtomically(t *testing.T) {
	svc := newTestService(t)
	ctx := context.Background()
	owner := newUser(t, svc, "template-owner")
	org := newOrg(t, svc, owner.ID, "template-org")
	template, err := svc.CreateZoneTemplate(ctx, org.ID, owner.ID, ZoneTemplateInput{
		Name: "web",
		Variables: []model.ZoneTemplateVariable{
			{Name: "address", Default: "192.0.2.10"},
			{Name: "mail_host"},
		},
		Records: []model.ZoneTemplateRecord{
			{Name: "@", Type: "A", RData: "{address}"},
			{Name: "mail", Type: "CNAME", RData: "${MAIL_HOST}."},
		},
	})
	if err != nil {
		t.Fatalf("CreateZoneTemplate: %v", err)
	}
	if _, err := svc.CreateZoneFromTemplate(ctx, org.ID, owner.ID, template.ID, ZoneInput{Name: "invalid-template.test"}, nil); !errors.Is(err, ErrValidation) {
		t.Fatalf("missing required variable error = %v, want validation error", err)
	}
	zones, err := svc.ListZones(ctx, org.ID, owner.ID)
	if err != nil {
		t.Fatalf("ListZones after rejected expansion: %v", err)
	}
	if len(zones) != 0 {
		t.Fatalf("failed template expansion created zones: %+v", zones)
	}
	zone, err := svc.CreateZoneFromTemplate(ctx, org.ID, owner.ID, template.ID, ZoneInput{Name: "templated.test"}, map[string]string{"address": "192.0.2.20", "mail_host": "mx.example.test"})
	if err != nil {
		t.Fatalf("CreateZoneFromTemplate: %v", err)
	}
	records, err := svc.ListZoneRecords(ctx, org.ID, owner.ID, zone.ID)
	if err != nil {
		t.Fatalf("ListZoneRecords: %v", err)
	}
	actual := make(map[string]string, len(records))
	for _, record := range records {
		actual[record.Name] = record.RData
	}
	if len(records) != 2 || actual["templated.test."] != "192.0.2.20" || actual["mail.templated.test."] != "MX.EXAMPLE.TEST." {
		t.Fatalf("template records = %+v, want substituted values", records)
	}
}
