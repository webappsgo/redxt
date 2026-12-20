package admin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

type securitySettingsView struct {
	Server   map[string]any `json:"server"`
	Limit    map[string]any `json:"limit"`
	Web      map[string]any `json:"web"`
	Security map[string]any `json:"security"`
}

type securitySettingsUpdate struct {
	Server   *adminPathUpdate        `json:"server"`
	Limit    *securityLimitUpdate    `json:"limit"`
	Web      *securityWebUpdate      `json:"web"`
	Security *securitySecurityUpdate `json:"security"`
}

const maxDurationSeconds = int64((1<<63 - 1) / int64(time.Second))

type adminPathUpdate struct {
	AdminPath *string `json:"admin_path"`
}

type securityLimitUpdate struct {
	Read         *securityBucketUpdate       `json:"read"`
	Write        *securityBucketUpdate       `json:"write"`
	Health       *securityBucketUpdate       `json:"health"`
	Strict       *securityBucketUpdate       `json:"strict"`
	AuthFailures *securityAuthFailuresUpdate `json:"auth_failures"`
	FileUpload   *securityBucketUpdate       `json:"file_upload"`
	GlobalBurst  *int                        `json:"global_burst"`
}

type securityBucketUpdate struct {
	Requests *int `json:"requests"`
	Window   *int `json:"window"`
}

type securityAuthFailuresUpdate struct {
	Requests       *int `json:"requests"`
	Window         *int `json:"window"`
	PrefixRequests *int `json:"prefix_requests"`
	GlobalRequests *int `json:"global_requests"`
}

type securityWebUpdate struct {
	CORS *string             `json:"cors"`
	CSP  *securityCSPUpdate  `json:"csp"`
	HSTS *securityHSTSUpdate `json:"hsts"`
}

type securityCSPUpdate struct {
	Enabled *bool `json:"enabled"`
}
type securityHSTSUpdate struct {
	Enabled       *bool `json:"enabled"`
	MaxAgeSeconds *int  `json:"max_age_seconds"`
}

type securitySecurityUpdate struct {
	AccountLockout *securityAccountLockoutUpdate `json:"account_lockout"`
	IPBlock        *securityIPBlockUpdate        `json:"ip_block"`
}

type securityIPBlockUpdate struct {
	Enabled       *bool `json:"enabled"`
	Escalation    *bool `json:"escalation"`
	FirstDuration *int  `json:"first_duration"`
	MaxDuration   *int  `json:"max_duration"`
}

type securityAccountLockoutUpdate struct {
	SoftLockAttempts      *int `json:"soft_lock_attempts"`
	SoftLockWindow        *int `json:"soft_lock_window"`
	SoftLockDuration      *int `json:"soft_lock_duration"`
	HardLockAttempts      *int `json:"hard_lock_attempts"`
	HardLockWindow        *int `json:"hard_lock_window"`
	HardLockDuration      *int `json:"hard_lock_duration"`
	PermanentLockAttempts *int `json:"permanent_lock_attempts"`
	PermanentLockWindow   *int `json:"permanent_lock_window"`
}

func (h *Handler) apiSecuritySettings(w http.ResponseWriter, r *http.Request) {
	auth, ok := h.authorizeAdminAPI(w, r, security.HashToken(h.config.Server.Token))
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = apierror.SendOK(w, map[string]any{"settings": h.securitySettings()})
	case http.MethodPatch:
		if !auth.operator && auth.scope != string(security.ScopeGlobal) {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
			return
		}
		var update securitySettingsUpdate
		if err := decodeStrictSecuritySettings(w, r, &update); err != nil {
			var tooLarge *http.MaxBytesError
			var wrongType *json.UnmarshalTypeError
			switch {
			case errors.As(err, &tooLarge):
				_ = apierror.SendErrorCode(w, apierror.CodePayloadTooLarge)
			case errors.As(err, &wrongType):
				validation := apierror.New(apierror.CodeValidationFailed)
				validation.HTTPStatusCode = http.StatusUnprocessableEntity
				_ = apierror.SendError(w, validation)
			default:
				_ = apierror.SendErrorCode(w, apierror.CodeBadRequest)
			}
			return
		}
		previous := *h.config
		if err := h.applySecuritySettings(update); err != nil {
			*h.config = previous
			validation := apierror.New(apierror.CodeValidationFailed)
			validation.HTTPStatusCode = http.StatusUnprocessableEntity
			_ = apierror.SendError(w, validation)
			return
		}
		if err := h.config.Save(); err != nil {
			*h.config = previous
			_ = apierror.SendErrorCode(w, apierror.CodeServerError)
			return
		}
		actor := auth.actor
		if actor == "" {
			actor = "operator"
		}
		h.auditAPI(r.Context(), "security.settings_updated", actor, map[string]any{"settings": h.securitySettings()}, true)
		_ = apierror.SendOK(w, map[string]any{"settings": h.securitySettings()})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		_ = apierror.SendErrorCode(w, apierror.CodeMethodNotAllowed)
	}
}

func (h *Handler) securitySettings() securitySettingsView {
	r := h.config.Server.RateLimit
	lock := h.config.Server.Security.AccountLockout
	block := h.config.Server.Security.IPBlock
	return securitySettingsView{
		Server: map[string]any{"admin_path": h.config.Server.AdminPath},
		Limit: map[string]any{
			"read":   map[string]any{"requests": r.Read.Requests, "window": int(time.Duration(r.Read.Window).Seconds())},
			"write":  map[string]any{"requests": r.Write.Requests, "window": int(time.Duration(r.Write.Window).Seconds())},
			"health": map[string]any{"requests": r.Health.Requests, "window": int(time.Duration(r.Health.Window).Seconds())},
			"strict": map[string]any{"requests": h.config.Limit.Strict.Requests, "window": h.config.Limit.Strict.Window},
			"auth_failures": map[string]any{"requests": h.config.Limit.AuthFailures.Requests, "window": h.config.Limit.AuthFailures.Window,
				"prefix_requests": h.config.Limit.AuthFailures.PrefixRequests, "global_requests": h.config.Limit.AuthFailures.GlobalRequests},
			"file_upload":  map[string]any{"requests": h.config.Limit.FileUpload.Requests, "window": h.config.Limit.FileUpload.Window},
			"global_burst": r.GlobalBurst,
		},
		Web: map[string]any{"cors": h.config.Web.CORS, "csp": map[string]any{"enabled": h.config.Web.CSP.Enabled}, "hsts": map[string]any{"enabled": h.config.Web.HSTS.Enabled, "max_age_seconds": h.config.Web.HSTS.MaxAge}},
		Security: map[string]any{
			"account_lockout": map[string]any{
				"soft_lock_attempts": lock.SoftLockAttempts, "soft_lock_window": int(time.Duration(lock.SoftLockWindow).Seconds()), "soft_lock_duration": int(time.Duration(lock.SoftLockDuration).Seconds()),
				"hard_lock_attempts": lock.HardLockAttempts, "hard_lock_window": int(time.Duration(lock.HardLockWindow).Seconds()), "hard_lock_duration": int(time.Duration(lock.HardLockDuration).Seconds()),
				"permanent_lock_attempts": lock.PermanentLockAttempts, "permanent_lock_window": int(time.Duration(lock.PermanentLockWindow).Seconds()),
			},
			"ip_block": map[string]any{"enabled": block.Enabled, "escalation": block.Escalation, "first_duration": int(time.Duration(block.FirstDuration).Seconds()), "max_duration": int(time.Duration(block.MaxDuration).Seconds())},
		},
	}
}

func decodeStrictSecuritySettings(w http.ResponseWriter, r *http.Request, update *securitySettingsUpdate) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminAPIBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(update); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("admin: multiple JSON values")
	}
	return nil
}

func (h *Handler) applySecuritySettings(u securitySettingsUpdate) error {
	if u.Server != nil && u.Server.AdminPath != nil {
		path := strings.TrimSpace(*u.Server.AdminPath)
		if !config.IsAdminPath(path) || strings.ContainsAny(path, "?#\\") {
			return errors.New("admin: invalid admin path")
		}
		h.config.Server.AdminPath = path
	}
	if u.Limit != nil {
		for _, item := range []struct {
			value  *securityBucketUpdate
			target *config.RateBucket
		}{{u.Limit.Read, &h.config.Server.RateLimit.Read}, {u.Limit.Write, &h.config.Server.RateLimit.Write}, {u.Limit.Health, &h.config.Server.RateLimit.Health}} {
			if item.value == nil {
				continue
			}
			if item.value.Requests != nil {
				if *item.value.Requests < 1 || *item.value.Requests > 1_000_000 {
					return errors.New("admin: rate limit requests out of range")
				}
				item.target.Requests = *item.value.Requests
			}
			if item.value.Window != nil {
				if *item.value.Window < 1 || *item.value.Window > 86400 {
					return errors.New("admin: rate limit window out of range")
				}
				item.target.Window = config.Duration(time.Duration(*item.value.Window) * time.Second)
			}
		}
		for _, item := range []struct {
			value  *securityBucketUpdate
			target *config.LimitBucket
		}{{u.Limit.Strict, &h.config.Limit.Strict}, {u.Limit.FileUpload, &h.config.Limit.FileUpload}} {
			if item.value == nil {
				continue
			}
			if item.value.Requests != nil {
				if *item.value.Requests < 1 || *item.value.Requests > 1_000_000 {
					return errors.New("admin: rate limit requests out of range")
				}
				item.target.Requests = *item.value.Requests
			}
			if item.value.Window != nil {
				if *item.value.Window < 1 || *item.value.Window > 86400 {
					return errors.New("admin: rate limit window out of range")
				}
				item.target.Window = *item.value.Window
			}
		}
		if u.Limit.AuthFailures != nil {
			a := u.Limit.AuthFailures
			values := []struct {
				value  *int
				target *int
				window bool
			}{{a.Requests, &h.config.Limit.AuthFailures.Requests, false}, {a.Window, &h.config.Limit.AuthFailures.Window, true},
				{a.PrefixRequests, &h.config.Limit.AuthFailures.PrefixRequests, false}, {a.GlobalRequests, &h.config.Limit.AuthFailures.GlobalRequests, false}}
			for _, item := range values {
				if item.value == nil {
					continue
				}
				max := 1_000_000
				if item.window {
					max = 86400
				}
				if *item.value < 1 || *item.value > max {
					return errors.New("admin: authentication rate limit out of range")
				}
				*item.target = *item.value
			}
			h.config.Server.RateLimit.Auth.Login = config.RateBucket{Requests: h.config.Limit.AuthFailures.Requests,
				Window: config.Duration(time.Duration(h.config.Limit.AuthFailures.Window) * time.Second)}
		}
		if u.Limit.GlobalBurst != nil {
			if *u.Limit.GlobalBurst < 1 || *u.Limit.GlobalBurst > 1_000_000 {
				return errors.New("admin: global burst out of range")
			}
			h.config.Server.RateLimit.GlobalBurst = *u.Limit.GlobalBurst
		}
		h.config.SetRateLimit(h.config.Server.RateLimit)
	}
	if u.Web != nil {
		if u.Web.CORS != nil {
			cors := strings.TrimSpace(*u.Web.CORS)
			if err := config.ValidateCORS(cors); err != nil {
				return errors.New("admin: invalid CORS setting")
			}
			h.config.Web.CORS = cors
		}
		if u.Web.HSTS != nil {
			if u.Web.HSTS.Enabled != nil {
				h.config.Web.HSTS.Enabled = *u.Web.HSTS.Enabled
			}
			if u.Web.HSTS.MaxAgeSeconds != nil {
				if *u.Web.HSTS.MaxAgeSeconds < 0 || *u.Web.HSTS.MaxAgeSeconds > 63072000 {
					return errors.New("admin: HSTS max age out of range")
				}
				h.config.Web.HSTS.MaxAge = *u.Web.HSTS.MaxAgeSeconds
			}
		}
		if u.Web.CSP != nil && u.Web.CSP.Enabled != nil {
			h.config.Web.CSP.Enabled = *u.Web.CSP.Enabled
		}
	}
	if u.Security != nil {
		if u.Security.AccountLockout != nil {
			if err := applySecuritySettingsLockout(&h.config.Server.Security.AccountLockout, u.Security.AccountLockout); err != nil {
				return err
			}
		}
		if u.Security.IPBlock != nil {
			b := u.Security.IPBlock
			if b.Enabled != nil {
				h.config.Server.Security.IPBlock.Enabled = *b.Enabled
			}
			if b.Escalation != nil {
				h.config.Server.Security.IPBlock.Escalation = *b.Escalation
			}
			for _, value := range []struct {
				input  *int
				target *config.Duration
			}{{b.FirstDuration, &h.config.Server.Security.IPBlock.FirstDuration}, {b.MaxDuration, &h.config.Server.Security.IPBlock.MaxDuration}} {
				if value.input == nil {
					continue
				}
				if *value.input < 1 || *value.input > int((365*24*time.Hour)/time.Second) {
					return errors.New("admin: invalid IP block duration")
				}
				*value.target = config.Duration(time.Duration(*value.input) * time.Second)
			}
			if h.config.Server.Security.IPBlock.MaxDuration < h.config.Server.Security.IPBlock.FirstDuration {
				return errors.New("admin: maximum IP block duration is below first duration")
			}
		}
	}
	return nil
}

func applySecuritySettingsLockout(lockout *config.AccountLockout, update *securityAccountLockoutUpdate) error {
	if update.SoftLockAttempts != nil {
		lockout.SoftLockAttempts = *update.SoftLockAttempts
	}
	if update.HardLockAttempts != nil {
		lockout.HardLockAttempts = *update.HardLockAttempts
	}
	if update.PermanentLockAttempts != nil {
		lockout.PermanentLockAttempts = *update.PermanentLockAttempts
	}
	for _, field := range []struct {
		value  *int
		target *config.Duration
	}{
		{update.SoftLockWindow, &lockout.SoftLockWindow},
		{update.SoftLockDuration, &lockout.SoftLockDuration},
		{update.HardLockWindow, &lockout.HardLockWindow},
		{update.HardLockDuration, &lockout.HardLockDuration},
		{update.PermanentLockWindow, &lockout.PermanentLockWindow},
	} {
		if field.value == nil {
			continue
		}
		if *field.value < 1 || int64(*field.value) > maxDurationSeconds {
			return errors.New("admin: account lockout duration out of range")
		}
		*field.target = config.Duration(time.Duration(*field.value) * time.Second)
	}
	if lockout.SoftLockAttempts < 1 || lockout.HardLockAttempts <= lockout.SoftLockAttempts || lockout.PermanentLockAttempts <= lockout.HardLockAttempts {
		return errors.New("admin: invalid account lockout attempt thresholds")
	}
	if lockout.SoftLockWindow <= 0 || lockout.SoftLockDuration <= 0 || lockout.HardLockWindow <= 0 || lockout.HardLockDuration <= 0 || lockout.PermanentLockWindow <= 0 {
		return errors.New("admin: invalid account lockout durations")
	}
	return nil
}
