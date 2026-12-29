package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/user"
)

// newTestStore opens a real users.db and converges the schema onto it,
// so the constraints under test are the ones the running server gets
// rather than an approximation of them.
func newTestStore(t *testing.T) *Store {
	t.Helper()

	db, err := database.OpenUsers(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err = database.EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	return New(db)
}

// makeUser inserts one account row.
func makeUser(t *testing.T, s *Store, username, email string) model.User {
	t.Helper()

	account, err := s.CreateUser(context.Background(), model.User{
		Username:     username,
		Email:        email,
		PasswordHash: "hash-" + username,
		DisplayName:  username,
		Role:         string(user.RoleViewer),
		Visibility:   model.VisibilityPrivate,
		Status:       model.StatusActive,
	})
	if err != nil {
		t.Fatalf("CreateUser %s: %v", username, err)
	}
	return account
}

// makeOrg inserts one organization row.
func makeOrg(t *testing.T, s *Store, slug string, ownerID int64) model.Org {
	t.Helper()

	org, err := s.CreateOrg(context.Background(), model.Org{
		Slug:       slug,
		Name:       slug,
		OwnerID:    ownerID,
		Visibility: model.VisibilityPrivate,
	})
	if err != nil {
		t.Fatalf("CreateOrg %s: %v", slug, err)
	}
	return org
}

// makeZone inserts one zone row directly (the store package has no zone
// service yet), so tests can exercise zone-grant FK-backed behavior
// against a zone that genuinely belongs to orgID.
func makeZone(t *testing.T, s *Store, orgID int64, name string) int64 {
	t.Helper()

	res, err := s.DB().ExecContext(context.Background(),
		`INSERT INTO zones (org_id, name) VALUES (?, ?)`, orgID, name)
	if err != nil {
		t.Fatalf("insert zone %s: %v", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("zone LastInsertId: %v", err)
	}
	return id
}

// TestAnAccountIsUniqueByNameAndAddress covers the uniqueness the schema
// has to enforce: two accounts sharing a name or an address would make
// the sign-in identifier ambiguous.
func TestAnAccountIsUniqueByNameAndAddress(t *testing.T) {
	s := newTestStore(t)
	makeUser(t, s, "ada", "ada@example.test")

	tests := []struct {
		name     string
		username string
		email    string
	}{
		{name: "same username", username: "ada", email: "other@example.test"},
		{name: "same email", username: "other", email: "ada@example.test"},
		{name: "both the same", username: "ada", email: "ada@example.test"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.CreateUser(context.Background(), model.User{
				Username:     tt.username,
				Email:        tt.email,
				PasswordHash: "hash",
				Role:         string(user.RoleViewer),
				Visibility:   model.VisibilityPrivate,
				Status:       model.StatusActive,
			})
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("err = %v, want %v", err, ErrConflict)
			}
		})
	}
}

func TestNotificationsAreOwnerScopedAndCapped(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	first := makeUser(t, s, "notify-first", "notify-first@example.test")
	second := makeUser(t, s, "notify-second", "notify-second@example.test")
	if _, err := s.CreateNotification(ctx, AccountUser, model.Notification{
		OwnerID: first.ID, Level: "info", Title: "External redirect", Link: "https://attacker.example.test/",
	}, 30); err == nil {
		t.Fatal("CreateNotification accepted an external link")
	}
	for i := 0; i < notificationLimit+1; i++ {
		if _, err := s.CreateNotification(ctx, AccountUser, model.Notification{
			OwnerID: first.ID, Level: "info", Title: "Saved", Body: "Settings saved", Link: "/users/settings",
		}, 30); err != nil {
			t.Fatalf("CreateNotification(%d): %v", i, err)
		}
	}
	list, err := s.ListNotifications(ctx, AccountUser, first.ID, false)
	if err != nil {
		t.Fatalf("ListNotifications: %v", err)
	}
	if len(list) != notificationLimit {
		t.Fatalf("notification count = %d, want %d", len(list), notificationLimit)
	}
	if _, err := logging.ParseULIDTime(strings.TrimPrefix(list[0].ID, "notif_")); err != nil || !strings.HasPrefix(list[0].ID, "notif_") {
		t.Fatalf("notification id = %q, error = %v", list[0].ID, err)
	}
	if _, err := s.ListNotifications(ctx, AccountUser, second.ID, false); err != nil {
		t.Fatalf("ListNotifications for other owner: %v", err)
	} else if rows, _ := s.ListNotifications(ctx, AccountUser, second.ID, false); len(rows) != 0 {
		t.Fatalf("other owner sees %d notifications", len(rows))
	}
	if err := s.MarkNotificationRead(ctx, AccountUser, first.ID, list[0].ID); err != nil {
		t.Fatalf("MarkNotificationRead: %v", err)
	}
	if err := s.MarkNotificationRead(ctx, AccountUser, second.ID, list[1].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner read error = %v, want ErrNotFound", err)
	}
	count, err := s.UnreadNotificationCount(ctx, AccountUser, first.ID)
	if err != nil || count != notificationLimit-1 {
		t.Fatalf("unread count = %d, %v; want %d", count, err, notificationLimit-1)
	}
	if err := s.ClearNotifications(ctx, AccountUser, first.ID); err != nil {
		t.Fatalf("ClearNotifications: %v", err)
	}
	list, err = s.ListNotifications(ctx, AccountUser, first.ID, false)
	if err != nil || len(list) != 0 {
		t.Fatalf("notifications after clear = %d, %v; want zero", len(list), err)
	}
}

func TestNotificationLinkRequiresSafeSameOriginPath(t *testing.T) {
	for _, test := range []struct {
		link string
		want bool
	}{
		{link: "", want: true},
		{link: "/users/settings", want: true},
		{link: "//example.test/path", want: false},
		{link: "https://example.test/path", want: false},
		{link: `/users\\settings`, want: false},
		{link: "/users/\tsettings", want: false},
		{link: "/users/\x7fsettings", want: false},
		{link: "/users/\u0085settings", want: false},
	} {
		if got := ValidNotificationLink(test.link); got != test.want {
			t.Errorf("ValidNotificationLink(%q) = %t, want %t", test.link, got, test.want)
		}
	}
}

func TestLegacyNotificationIDsUsePublicIDsWithoutChangingInternalKeys(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	account := makeUser(t, s, "legacy-notification", "legacy-notification@example.test")
	if _, err := s.db.ExecContext(ctx, `DROP TABLE user_notifications`); err != nil {
		t.Fatalf("drop fresh notification table: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE user_notifications (
		id INTEGER PRIMARY KEY,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		level TEXT NOT NULL CHECK(level IN ('success', 'info', 'warning', 'error', 'security')),
		title TEXT NOT NULL,
		body TEXT NOT NULL DEFAULT '',
		link TEXT NOT NULL DEFAULT '',
		read_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL
	)`); err != nil {
		t.Fatalf("create legacy notification table: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO user_notifications (id, user_id, level, title, body, link, created_at)
		VALUES (73, ?, 'info', 'Legacy', 'Preserved row', '/users/settings', ?)`, account.ID, database.FormatTime(time.Now().UTC())); err != nil {
		t.Fatalf("seed legacy notification: %v", err)
	}
	if err := database.EnsureUsersSchema(ctx, s.db); err != nil {
		t.Fatalf("upgrade legacy notification table: %v", err)
	}
	items, err := s.ListNotifications(ctx, AccountUser, account.ID, false)
	if err != nil || len(items) != 1 {
		t.Fatalf("list upgraded notifications = %d, %v; want 1", len(items), err)
	}
	if !validNotificationID(items[0].ID) {
		t.Fatalf("upgraded public id = %q, want notif_ ULID", items[0].ID)
	}
	if err := s.MarkNotificationRead(ctx, AccountUser, account.ID, items[0].ID); err != nil {
		t.Fatalf("mark upgraded notification read: %v", err)
	}
	created, err := s.CreateNotification(ctx, AccountUser, model.Notification{OwnerID: account.ID, Level: "info", Title: "New"}, 30)
	if err != nil || !validNotificationID(created.ID) {
		t.Fatalf("create upgraded notification = %+v, %v", created, err)
	}
	var internalID int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM user_notifications WHERE public_id = ?`, items[0].ID).Scan(&internalID); err != nil || internalID != 73 {
		t.Fatalf("legacy internal id = %d, error = %v; want 73", internalID, err)
	}
}

// TestAMissingRowIsReportedAsNotFound covers the lookup path every
// caller branches on.
func TestAMissingRowIsReportedAsNotFound(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	tests := []struct {
		name   string
		lookup func() error
	}{
		{name: "user by id", lookup: func() error { _, err := s.UserByID(ctx, 9999); return err }},
		{name: "user by name", lookup: func() error { _, err := s.UserByUsername(ctx, "nobody"); return err }},
		{name: "user by email", lookup: func() error { _, err := s.UserByEmail(ctx, "no@example.test"); return err }},
		{name: "org by id", lookup: func() error { _, err := s.OrgByID(ctx, 9999); return err }},
		{name: "org by slug", lookup: func() error { _, err := s.OrgBySlug(ctx, "nowhere"); return err }},
		{name: "token by hash", lookup: func() error { _, err := s.TokenByHash(ctx, "nothing"); return err }},
		{name: "session by hash", lookup: func() error { _, err := s.SessionByHash(ctx, "nothing"); return err }},
		{name: "domain by name", lookup: func() error { _, err := s.DomainByName(ctx, "nowhere.test"); return err }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.lookup(); !errors.Is(err, ErrNotFound) {
				t.Fatalf("err = %v, want %v", err, ErrNotFound)
			}
		})
	}
}

// TestMembershipIsScopedToOneOrganization is the storage half of the
// PART 35 isolation rule: a membership row in one organization must not
// answer for another.
func TestMembershipIsScopedToOneOrganization(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	owner := makeUser(t, s, "ada", "ada@example.test")
	member := makeUser(t, s, "grace", "grace@example.test")
	acme := makeOrg(t, s, "acme", owner.ID)
	rival := makeOrg(t, s, "rival", owner.ID)

	if err := s.AddMember(ctx, acme.ID, member.ID, string(user.RoleEditor)); err != nil {
		t.Fatalf("AddMember: %v", err)
	}

	got, err := s.Membership(ctx, acme.ID, member.ID)
	if err != nil {
		t.Fatalf("Membership: %v", err)
	}
	if got.Role != string(user.RoleEditor) {
		t.Errorf("role = %q, want %q", got.Role, string(user.RoleEditor))
	}

	if _, err = s.Membership(ctx, rival.ID, member.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("membership leaked into another org: err = %v, want %v", err, ErrNotFound)
	}

	// A grant made in one organization must not carry into another.
	zoneID := makeZone(t, s, acme.ID, "acme.example.test")
	if err = s.GrantZone(ctx, acme.ID, member.ID, zoneID, "write"); err != nil {
		t.Fatalf("GrantZone: %v", err)
	}
	granted, err := s.ZoneGranted(ctx, rival.ID, member.ID, zoneID)
	if err != nil {
		t.Fatalf("ZoneGranted: %v", err)
	}
	if granted {
		t.Error("a zone grant in one organization applies in another")
	}
}

// TestRemovingAMemberWithdrawsTheirOrgTokens closes the path where a
// removed member keeps acting through a credential the organization can
// no longer see.
func TestRemovingAMemberWithdrawsTheirOrgTokens(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	owner := makeUser(t, s, "ada", "ada@example.test")
	member := makeUser(t, s, "grace", "grace@example.test")
	org := makeOrg(t, s, "acme", owner.ID)

	if err := s.AddMember(ctx, org.ID, member.ID, string(user.RoleEditor)); err != nil {
		t.Fatalf("AddMember: %v", err)
	}

	token, err := s.CreateToken(ctx, model.Token{
		Name:      "ci",
		Hash:      "hash-ci",
		OwnerType: model.ActorUser,
		OwnerID:   member.ID,
		OrgID:     org.ID,
		Role:      string(user.RoleEditor),
		Scope:     "read",
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	if err = s.RevokeOrgTokensForUser(ctx, org.ID, member.ID); err != nil {
		t.Fatalf("RevokeOrgTokensForUser: %v", err)
	}

	after, err := s.TokenByID(ctx, token.ID)
	if err != nil {
		t.Fatalf("TokenByID: %v", err)
	}
	if after.Usable(time.Now().UTC()) {
		t.Error("the token survived the member's removal")
	}
}

// TestExpiredSessionsArePurged covers the scheduled cleanup, without
// which a stolen session token would stay usable indefinitely.
func TestExpiredSessionsArePurged(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	account := makeUser(t, s, "ada", "ada@example.test")
	now := time.Now().UTC()

	stale, err := s.CreateSession(ctx, model.Session{
		UserID:    account.ID,
		Hash:      "stale",
		ExpiresAt: now.Add(-time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateSession stale: %v", err)
	}
	if _, err = s.CreateSession(ctx, model.Session{
		UserID:    account.ID,
		Hash:      "live",
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession live: %v", err)
	}

	purged, err := s.PurgeExpiredSessions(ctx, now)
	if err != nil {
		t.Fatalf("PurgeExpiredSessions: %v", err)
	}
	if purged != 1 {
		t.Fatalf("purged = %d, want 1", purged)
	}
	if _, err = s.SessionByHash(ctx, "stale"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the expired session survived: err = %v", err)
	}
	if _, err = s.SessionByHash(ctx, "live"); err != nil {
		t.Errorf("the live session was purged: %v", err)
	}
	if stale.ID == "" {
		t.Error("the stale session was never assigned an id")
	}
}

// TestFailuresAccumulateUntilTheAccountLocks covers the counter the
// lockout rule is built on.
func TestFailuresAccumulateUntilTheAccountLocks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	account := makeUser(t, s, "ada", "ada@example.test")
	const max = 3
	policy := LockoutPolicy{SoftAttempts: max, SoftWindow: time.Minute, SoftDuration: time.Hour, HardAttempts: max + 2, HardWindow: time.Hour, HardDuration: time.Hour, PermanentAttempts: max + 4, PermanentWindow: 24 * time.Hour}

	for i := 1; i <= max; i++ {
		if err := s.RecordLoginFailure(ctx, account.ID, policy); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		reloaded, err := s.UserByID(ctx, account.ID)
		if err != nil {
			t.Fatalf("UserByID: %v", err)
		}
		locked := reloaded.Locked(time.Now().UTC())
		if i < max && locked {
			t.Fatalf("locked after %d of %d failures", i, max)
		}
		if i == max && !locked {
			t.Fatalf("still unlocked after %d failures", i)
		}
	}
}

func TestAccountLockoutEscalatesAndAdminUnlockClearsHistory(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	account := makeUser(t, s, "lockout-user", "lockout@example.test")
	now := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	policy := LockoutPolicy{
		SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute,
		HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour,
		PermanentAttempts: 15, PermanentWindow: 24 * time.Hour,
	}
	for attempt := 1; attempt <= 15; attempt++ {
		at := now.Add(time.Duration(attempt-1) * time.Second)
		event, err := s.RecordAccountLoginFailureEvent(ctx, AccountUser, account.ID, policy, at)
		if err != nil {
			t.Fatalf("record failure %d: %v", attempt, err)
		}
		got, err := s.UserByID(ctx, account.ID)
		if err != nil {
			t.Fatalf("load account after failure %d: %v", attempt, err)
		}
		switch attempt {
		case 5:
			if event.Name != "security.account_soft_locked" || event.Attempts != 5 || event.Duration != 15*time.Minute {
				t.Fatalf("soft-lock event = %+v", event)
			}
			want := at.Add(15 * time.Minute)
			if !got.LockedUntil.Equal(want) || got.PermanentlyLocked {
				t.Fatalf("soft lock state = until %s permanent %t; want %s and false", got.LockedUntil, got.PermanentlyLocked, want)
			}
		case 10:
			if event.Name != "security.account_hard_locked" || event.Attempts != 10 || event.Duration != time.Hour {
				t.Fatalf("hard-lock event = %+v", event)
			}
			want := at.Add(time.Hour)
			if !got.LockedUntil.Equal(want) || got.PermanentlyLocked {
				t.Fatalf("hard lock state = until %s permanent %t; want %s and false", got.LockedUntil, got.PermanentlyLocked, want)
			}
		case 15:
			if event.Name != "security.account_locked" || event.Attempts != 15 || !event.Permanent {
				t.Fatalf("permanent-lock event = %+v", event)
			}
			if !got.PermanentlyLocked || !got.LockedUntil.IsZero() {
				t.Fatalf("permanent lock state = until %s permanent %t", got.LockedUntil, got.PermanentlyLocked)
			}
		}
	}
	locked, err := s.ListLockedAccounts(ctx, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("list locked accounts: %v", err)
	}
	if len(locked) != 1 || locked[0].Kind != AccountUser || locked[0].ID != account.ID || !locked[0].Permanent {
		t.Fatalf("locked accounts = %+v", locked)
	}
	if err := s.UnlockAccount(ctx, AccountUser, account.ID, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("unlock account: %v", err)
	}
	got, err := s.UserByID(ctx, account.ID)
	if err != nil {
		t.Fatalf("load unlocked account: %v", err)
	}
	if got.FailedLogins != 0 || !got.LockedUntil.IsZero() || got.PermanentlyLocked {
		t.Fatalf("unlocked account retained lock state: %+v", got)
	}
	if err := s.RecordAccountLoginFailure(ctx, AccountUser, account.ID, policy, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("record post-unlock failure: %v", err)
	}
	got, err = s.UserByID(ctx, account.ID)
	if err != nil {
		t.Fatalf("load account after post-unlock failure: %v", err)
	}
	if got.FailedLogins != 1 || got.PermanentlyLocked {
		t.Fatalf("post-unlock history was not cleared: %+v", got)
	}
	for attempt := 2; attempt <= 5; attempt++ {
		if err := s.RecordAccountLoginFailure(ctx, AccountUser, account.ID, policy, now.Add(time.Duration(attempt+2)*time.Minute)); err != nil {
			t.Fatalf("record pre-reset failure %d: %v", attempt, err)
		}
	}
	if err := s.UpdatePassword(ctx, account.ID, "new-argon2id-hash"); err != nil {
		t.Fatalf("password reset: %v", err)
	}
	got, err = s.UserByID(ctx, account.ID)
	if err != nil {
		t.Fatalf("load account after password reset: %v", err)
	}
	if got.FailedLogins != 0 || !got.LockedUntil.IsZero() || got.PermanentlyLocked {
		t.Fatalf("password reset retained lockout state: %+v", got)
	}
	if err := s.RecordAccountLoginFailure(ctx, AccountUser, account.ID, policy, now.Add(10*time.Minute)); err != nil {
		t.Fatalf("record post-reset failure: %v", err)
	}
	got, err = s.UserByID(ctx, account.ID)
	if err != nil {
		t.Fatalf("load account after post-reset failure: %v", err)
	}
	if got.FailedLogins != 1 || !got.LockedUntil.IsZero() || got.PermanentlyLocked {
		t.Fatalf("password reset did not clear the failure window: %+v", got)
	}
	for attempt := 2; attempt <= 5; attempt++ {
		if err := s.RecordAccountLoginFailure(ctx, AccountUser, account.ID, policy, now.Add(time.Duration(attempt+10)*time.Minute)); err != nil {
			t.Fatalf("record post-reset failure %d: %v", attempt, err)
		}
	}
	got, err = s.UserByID(ctx, account.ID)
	if err != nil {
		t.Fatalf("load account after post-reset threshold: %v", err)
	}
	if got.FailedLogins != 5 || got.LockedUntil.IsZero() || got.PermanentlyLocked {
		t.Fatalf("password reset did not start a fresh failure window: %+v", got)
	}
}

// TestADomainIsNotServableUntilActivated is the storage half of the
// PART 36 rule: an unverified claim must never appear in the set of
// names the server will answer for.
func TestADomainIsNotServableUntilActivated(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	owner := makeUser(t, s, "ada", "ada@example.test")
	org := makeOrg(t, s, "acme", owner.ID)

	domain, err := s.CreateDomain(ctx, model.Domain{
		OrgID:             org.ID,
		Name:              "dns.example.test",
		Purpose:           model.PurposeUI,
		VerificationToken: "token-value",
	})
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if domain.OwnerType != "org" || domain.OwnerID != org.ID {
		t.Fatalf("organization domain owner = %q/%d, want org/%d", domain.OwnerType, domain.OwnerID, org.ID)
	}
	ownerDomain, err := s.DomainByOwnerName(ctx, "org", org.ID, "DNS.EXAMPLE.TEST.")
	if err != nil || ownerDomain.ID != domain.ID {
		t.Fatalf("DomainByOwnerName = %+v, error %v", ownerDomain, err)
	}
	personalOrg, err := s.CreateOrg(ctx, model.Org{
		Slug: "ada-personal", Name: "ada", OwnerID: owner.ID,
		Visibility: model.VisibilityPrivate, Personal: true,
	})
	if err != nil {
		t.Fatalf("PersonalOrg: %v", err)
	}
	userDomain, err := s.CreateDomain(ctx, model.Domain{
		OwnerType: "user", OwnerID: owner.ID, OrgID: personalOrg.ID,
		Name: "personal.example.test", Purpose: model.PurposeUI, VerificationToken: "user-token",
	})
	if err != nil {
		t.Fatalf("CreateDomain user-owned: %v", err)
	}
	if userDomain.OwnerType != "user" || userDomain.OwnerID != owner.ID {
		t.Fatalf("user domain owner = %q/%d, want user/%d", userDomain.OwnerType, userDomain.OwnerID, owner.ID)
	}
	if _, err := s.DomainByOwnerName(ctx, "org", org.ID, userDomain.Name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner lookup error = %v, want ErrNotFound", err)
	}
	userDomains, err := s.ListDomainsByOwner(ctx, "user", owner.ID)
	if err != nil || len(userDomains) != 1 || userDomains[0].ID != userDomain.ID {
		t.Fatalf("ListDomainsByOwner = %+v, error %v", userDomains, err)
	}

	servable, err := s.ListServableDomains(ctx)
	if err != nil {
		t.Fatalf("ListServableDomains: %v", err)
	}
	if len(servable) != 0 {
		t.Fatalf("servable = %d, want 0 before verification", len(servable))
	}

	if err = s.RecordVerificationAttempt(ctx, domain.ID, model.VerificationVerified); err != nil {
		t.Fatalf("RecordVerificationAttempt: %v", err)
	}
	if err = s.ActivateDomain(ctx, domain.ID); err != nil {
		t.Fatalf("ActivateDomain: %v", err)
	}

	servable, err = s.ListServableDomains(ctx)
	if err != nil {
		t.Fatalf("ListServableDomains: %v", err)
	}
	if len(servable) != 1 {
		t.Fatalf("servable = %d, want 1 after verification", len(servable))
	}

	// Suspending it takes the name back out of service without
	// discarding the proof that was already given.
	if err = s.SuspendDomain(ctx, domain.ID, "operator request"); err != nil {
		t.Fatalf("SuspendDomain: %v", err)
	}
	servable, err = s.ListServableDomains(ctx)
	if err != nil {
		t.Fatalf("ListServableDomains: %v", err)
	}
	if len(servable) != 0 {
		t.Fatalf("servable = %d, want 0 after suspension", len(servable))
	}
}

// TestTheSameNameCannotBeClaimedTwice stops two organizations from
// holding the same custom domain, which would make the name ambiguous
// at request time.
func TestTheSameNameCannotBeClaimedTwice(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	owner := makeUser(t, s, "ada", "ada@example.test")
	acme := makeOrg(t, s, "acme", owner.ID)
	rival := makeOrg(t, s, "rival", owner.ID)

	claim := model.Domain{Name: "dns.example.test", Purpose: model.PurposeUI, VerificationToken: "token"}

	claim.OrgID = acme.ID
	if _, err := s.CreateDomain(ctx, claim); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}

	claim.OrgID = rival.ID
	if _, err := s.CreateDomain(ctx, claim); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v, want %v", err, ErrConflict)
	}
}

// TestAnInviteIsSpentOnceItIsRedeemed covers the single-use guarantee,
// without which one code would onboard an unbounded number of accounts.
func TestAnInviteIsSpentOnceItIsRedeemed(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	owner := makeUser(t, s, "ada", "ada@example.test")
	org := makeOrg(t, s, "acme", owner.ID)

	invite, err := s.CreateInvite(ctx, model.Invite{
		OrgID:     org.ID,
		Email:     "grace@example.test",
		Role:      string(user.RoleViewer),
		CodeHash:  "hash-code",
		MaxUses:   1,
		InvitedBy: owner.ID,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	if err = s.RedeemInvite(ctx, invite.ID); err != nil {
		t.Fatalf("RedeemInvite: %v", err)
	}

	spent, err := s.InviteByHash(ctx, "hash-code")
	if err != nil {
		t.Fatalf("InviteByHash: %v", err)
	}
	if spent.UseCount != 1 {
		t.Errorf("uses = %d, want 1", spent.UseCount)
	}
	if spent.Redeemable(time.Now().UTC()) {
		t.Error("a spent single-use invite is still usable")
	}
}

func TestExternalUserIdentityLookupIsStable(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	created, err := s.CreateUser(ctx, model.User{Username: "chosen-user", Email: "changed@example.test", PasswordHash: "hash", DisplayName: "Chosen", Role: string(user.RoleViewer), Visibility: model.VisibilityPrivate, Status: model.StatusActive, Source: "saml:corp", ExternalID: "persistent-subject", Groups: `["users"]`, LastSyncAt: time.Now().UTC().Truncate(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	found, err := s.UserByExternalIdentity(ctx, "saml:corp", "persistent-subject")
	if err != nil {
		t.Fatal(err)
	}
	if found.ID != created.ID || found.Username != "chosen-user" || found.Groups != `["users"]` || found.Source != "saml:corp" {
		t.Fatalf("external user lookup = %#v", found)
	}
	if _, err := s.UserByExternalIdentity(ctx, "saml:corp", "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing external identity error = %v", err)
	}
}

func TestUserNotificationPreferencesSynthesizeAndPersistOwnerChoices(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "notification-pref-user", "notification-pref@example.test")
	defaults, err := s.UserNotificationPreferences(ctx, account.ID)
	if err != nil {
		t.Fatalf("read default notification preferences: %v", err)
	}
	if !defaults.WebUI["password_changed"] || !defaults.Email["password_changed"] || !defaults.WebUI["profile_updated"] {
		t.Fatalf("notification defaults = %+v", defaults)
	}
	defaults.WebUI["profile_updated"] = false
	if err := s.SaveUserNotificationPreferences(ctx, account.ID, defaults); err != nil {
		t.Fatalf("save notification preferences: %v", err)
	}
	loaded, err := s.UserNotificationPreferences(ctx, account.ID)
	if err != nil {
		t.Fatalf("read saved notification preferences: %v", err)
	}
	if loaded.WebUI["profile_updated"] || !loaded.WebUI["password_changed"] || !loaded.Email["password_changed"] {
		t.Fatalf("loaded preferences = %+v", loaded)
	}
	var stored string
	if err := s.DB().QueryRowContext(ctx, `SELECT notifications FROM user_preferences WHERE user_id = ?`, account.ID).Scan(&stored); err != nil {
		t.Fatalf("read persisted notification JSON: %v", err)
	}
	if strings.Contains(stored, "password_changed") || strings.Contains(stored, "recovery_keys_low") {
		t.Fatalf("persisted required or unsupported choices: %s", stored)
	}
}
