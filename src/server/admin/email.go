package admin

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

const adminEmailVerificationLifetime = 48 * time.Hour

type PendingEmailVerification struct {
	Email   string
	Purpose string
	Token   string
}

func (s *Service) SetEmailVerificationPolicy(required func() bool, smtpAvailable func(context.Context) bool) {
	s.emailVerificationRequired = required
	s.smtpAvailable = smtpAvailable
}

func (s *Service) EmailVerificationActive(ctx context.Context) bool {
	return s != nil && s.emailVerificationRequired != nil && s.emailVerificationRequired() &&
		s.smtpAvailable != nil && s.smtpAvailable(ctx)
}

func (s *Service) UpdateProfile(ctx context.Context, adminID int64, username, email string, notificationEmail *string, currentPassword, totpCode string) ([]PendingEmailVerification, error) {
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	username, err = user.ValidateAdminName(username)
	if err != nil {
		return nil, err
	}
	email, err = user.ValidateEmail(email)
	if err != nil {
		return nil, err
	}
	var normalizedNotification *string
	if notificationEmail != nil && strings.TrimSpace(*notificationEmail) != "" {
		normalized, validateErr := user.ValidateEmail(*notificationEmail)
		if validateErr != nil {
			return nil, validateErr
		}
		normalizedNotification = &normalized
	}
	accountEmailChanged := email != account.Email
	notificationChanged := !sameOptionalEmail(normalizedNotification, account.NotificationEmail)
	if accountEmailChanged || notificationChanged {
		valid, verifyErr := security.VerifyPassword(currentPassword, account.PasswordHash)
		if verifyErr != nil || !valid {
			return nil, ErrInvalidCredentials
		}
	}
	if accountEmailChanged {
		enabled, factorErr := s.TwoFactorEnabled(ctx, adminID)
		if factorErr != nil || (enabled && s.VerifyAdminSecondFactor(ctx, adminID, totpCode) != nil) {
			return nil, ErrInvalidCredentials
		}
	}

	active := s.EmailVerificationActive(ctx)
	pending := make([]PendingEmailVerification, 0, 2)
	accountVerified := account.EmailVerified
	if accountEmailChanged {
		accountVerified = !active
		if active {
			verification, createErr := s.newAdminEmailVerification(ctx, adminID, email, "account")
			if createErr != nil {
				return nil, createErr
			}
			pending = append(pending, verification)
		}
	}
	notificationVerified := account.NotificationEmailVerified
	if notificationChanged {
		notificationVerified = !active || normalizedNotification == nil
		if active && normalizedNotification != nil {
			verification, createErr := s.newAdminEmailVerification(ctx, adminID, *normalizedNotification, "notification")
			if createErr != nil {
				return nil, createErr
			}
			pending = append(pending, verification)
		}
	}
	_, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE admins SET username = ?,
		 email = CASE WHEN ? THEN ? ELSE email END,
		 email_verified = CASE WHEN ? THEN ? ELSE email_verified END,
		 notification_email = CASE WHEN ? THEN ? ELSE notification_email END,
		 notification_email_verified = CASE WHEN ? THEN ? ELSE notification_email_verified END,
		 updated_at = ? WHERE id = ?`,
		username, accountEmailChanged && !active, email,
		accountEmailChanged && !active, boolInt(accountVerified),
		notificationChanged && (!active || normalizedNotification == nil), nullableEmail(normalizedNotification),
		notificationChanged && (!active || normalizedNotification == nil), boolInt(notificationVerified), database.FormatTime(time.Now()), adminID)
	if isUniqueViolation(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return pending, nil
}

func (h *Handler) saveProfilePage(w http.ResponseWriter, r *http.Request) {
	account, ok := h.requireAdminSelf(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.renderErr(w, r, http.StatusBadRequest, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{"Username": account.Username}, h.translate(w, r, "admin_profile.form_error"))
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	email := strings.TrimSpace(r.PostFormValue("email"))
	notificationEmail := strings.TrimSpace(r.PostFormValue("notification_email"))
	changedEmail := email != account.Email || !sameOptionalEmail(optionalEmail(notificationEmail), account.NotificationEmail)
	verificationActive := changedEmail && h.svc.EmailVerificationActive(r.Context())
	if verificationActive {
		if h.emailVerificationLink(r, "origin-check") == "" {
			h.renderErr(w, r, http.StatusServiceUnavailable, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{"Username": account.Username}, h.translate(w, r, "admin_profile.save_error"))
			return
		}
	}
	pending, err := h.svc.UpdateProfile(r.Context(), account.ID, username, email, optionalEmail(notificationEmail), r.PostFormValue("current_password"), r.PostFormValue("totp_code"))
	if err != nil {
		var status int
		var message string
		switch {
		case errors.Is(err, ErrInvalidCredentials):
			status, message = http.StatusUnauthorized, h.translate(w, r, "admin_profile.current_password_error")
		case errors.Is(err, ErrConflict):
			status, message = http.StatusConflict, h.translate(w, r, "admin_profile.form_error")
		default:
			status, message = http.StatusInternalServerError, h.translate(w, r, "admin_profile.save_error")
		}
		h.renderErr(w, r, status, "adminprofile", h.translate(w, r, "admin_profile.title"), map[string]any{"Username": account.Username}, message)
		return
	}
	if err := h.deliverEmailVerifications(r, pending, username); err != nil {
		http.Error(w, h.translate(w, r, "admin_panel.server_error"), http.StatusServiceUnavailable)
		return
	}
	if h.audit != nil {
		h.audit("admin.profile.updated", account.Username, map[string]any{
			"username_changed": username != account.Username, "account_email_changed": email != account.Email,
			"notification_email_changed": !sameOptionalEmail(optionalEmail(notificationEmail), account.NotificationEmail),
		}, true)
	}
	if len(pending) > 0 {
		redirect(w, r, h.config.AdminBasePath()+"/"+username+"/profile?verification_pending=1")
		return
	}
	redirect(w, r, h.config.AdminBasePath()+"/"+username+"/profile?saved=1")
}

func optionalEmail(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func (h *Handler) emailVerificationLink(r *http.Request, token string) string {
	if h.publicURLs == nil {
		return ""
	}
	path := strings.TrimRight(h.publicURLs.BaseURLPrefix(r), "/") + "/server/auth/verify/" + url.PathEscape(token)
	return h.publicURLs.BuildURL(r, path)
}

func (h *Handler) deliverEmailVerifications(r *http.Request, pending []PendingEmailVerification, username string) error {
	for _, verification := range pending {
		link := h.emailVerificationLink(r, verification.Token)
		if link == "" || h.svc.notificationEmail == nil {
			return errors.New("admin: email verification delivery unavailable")
		}
		if err := h.svc.notificationEmail(r.Context(), verification.Email, "email_verify", map[string]string{
			"verify_link": link, "expires": "48 hours", "recipient_username": username,
		}); err != nil {
			return err
		}
	}
	return nil
}

func sameOptionalEmail(value *string, current string) bool {
	if value == nil {
		return current == ""
	}
	return *value == current
}

func nullableEmail(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func (s *Service) newAdminEmailVerification(ctx context.Context, adminID int64, email, purpose string) (PendingEmailVerification, error) {
	token, err := security.RandomString(security.RandomLength)
	if err != nil {
		return PendingEmailVerification{}, err
	}
	if err := serverstore.New(s.store.db).CreateAccountEmailVerification(ctx, "admin", adminID, email, purpose,
		security.HashToken(token), time.Now().Add(adminEmailVerificationLifetime)); err != nil {
		return PendingEmailVerification{}, err
	}
	return PendingEmailVerification{Email: email, Purpose: purpose, Token: token}, nil
}

func (s *Service) ValidateEmailVerification(ctx context.Context, token string) error {
	challenge, err := serverstore.New(s.store.db).EmailVerification(ctx, security.HashToken(token))
	if err != nil || challenge.UserType != "admin" || (challenge.Purpose != "account" && challenge.Purpose != "notification") || !challenge.Usable(time.Now()) {
		return ErrInvalidCredentials
	}
	return nil
}

func (s *Service) CompleteEmailVerification(ctx context.Context, token string) error {
	challenge, err := serverstore.New(s.store.db).EmailVerification(ctx, security.HashToken(token))
	if err != nil || challenge.UserType != "admin" || (challenge.Purpose != "account" && challenge.Purpose != "notification") || !challenge.Usable(time.Now()) {
		return ErrInvalidCredentials
	}
	return database.WithTransaction(ctx, s.store.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE email_verifications SET verified_at = ?
			WHERE id = ? AND user_type = 'admin' AND user_id = ? AND purpose = ?
			AND verified_at IS NULL AND expires_at > ?`, time.Now().Unix(), challenge.ID,
			challenge.UserID, challenge.Purpose, time.Now().Unix())
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return errors.New("admin: invalid email verification")
		}
		column := "email"
		verifiedColumn := "email_verified"
		if challenge.Purpose == "notification" {
			column, verifiedColumn = "notification_email", "notification_email_verified"
		}
		result, err = tx.ExecContext(ctx, `UPDATE admins SET `+column+` = ?, `+verifiedColumn+` = 1,
			updated_at = ? WHERE id = ?`, challenge.Email, database.FormatTime(time.Now()), challenge.UserID)
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return errors.New("admin: email verification owner missing")
		}
		return nil
	})
}
