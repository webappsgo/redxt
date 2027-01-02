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

type adminPathUpdate struct {
	AdminPath *string `json:"admin_path"`
}

type securityLimitUpdate struct {
	Rate *securityRateUpdate `json:"rate"`
}

type securityRateUpdate struct {
	Read         *securityRateRequestsUpdate     `json:"read"`
	Write        *securityRateRequestsUpdate     `json:"write"`
	Health       *securityRateRequestsUpdate     `json:"health"`
	TokenOps     *securityRateRequestsUpdate     `json:"token_ops"`
	AuthFailures *securityAuthFailuresRateUpdate `json:"auth_failures"`
	Upload       *securityRateRequestsUpdate     `json:"upload"`
	PerClientMax *int                            `json:"per_client_max"`
}

type securityRateRequestsUpdate struct {
	Requests *int `json:"requests"`
}

type securityAuthFailuresRateUpdate struct {
	PerIP *int `json:"per_ip"`
}

type securityWebUpdate struct {
	CORS *string             `json:"cors"`
	CSP  *securityCSPUpdate  `json:"csp"`
	HSTS *securityHSTSUpdate `json:"hsts"`
}

type securityCSPUpdate struct {
	Mode *string `json:"mode"`
}
type securityHSTSUpdate struct {
	MaxAge *string `json:"max_age"`
}

type securitySecurityUpdate struct {
	AccountLockout *securityAccountLockoutUpdate `json:"account_lockout"`
	IPBlock        *securityIPBlockUpdate        `json:"ip_block"`
}

type securityIPBlockUpdate struct {
	Enabled       *bool `json:"enabled"`
	FirstDuration *int  `json:"first_duration"`
	MaxDuration   *int  `json:"max_duration"`
}

type securityAccountLockoutUpdate struct {
	Soft      *securityLockoutTierUpdate      `json:"soft"`
	Hard      *securityLockoutTierUpdate      `json:"hard"`
	Permanent *securityPermanentLockoutUpdate `json:"permanent"`
}

type securityLockoutTierUpdate struct {
	Attempts *int    `json:"attempts"`
	Duration *string `json:"duration"`
}

type securityPermanentLockoutUpdate struct {
	Attempts *int `json:"attempts"`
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
	limit := h.config.Limit
	lock := h.config.Server.Security.AccountLockout
	block := h.config.Server.Security.IPBlock
	return securitySettingsView{
		Server: map[string]any{"admin_path": h.config.Server.AdminPath},
		Limit: map[string]any{
			"rate": map[string]any{
				"read": map[string]any{"requests": limit.Rate.Read.Requests}, "write": map[string]any{"requests": limit.Rate.Write.Requests},
				"health": map[string]any{"requests": limit.Rate.Health.Requests}, "token_ops": map[string]any{"requests": limit.Rate.TokenOps.Requests},
				"auth_failures": map[string]any{"per_ip": limit.Rate.AuthFailures.PerIP},
				"upload":        map[string]any{"requests": limit.Rate.Upload.Requests}, "per_client_max": limit.Rate.PerClientMax,
			},
		},
		Web: map[string]any{"cors": h.config.Web.CORS, "csp": map[string]any{"mode": h.config.Web.CSP.Mode}, "hsts": map[string]any{"max_age": formatHSTSMaxAge(h.config.Web.HSTS.MaxAge)}},
		Security: map[string]any{
			"account_lockout": map[string]any{
				"soft":      map[string]any{"attempts": lock.Soft.Attempts, "duration": lock.Soft.Duration.String()},
				"hard":      map[string]any{"attempts": lock.Hard.Attempts, "duration": lock.Hard.Duration.String()},
				"permanent": map[string]any{"attempts": lock.Permanent.Attempts},
			},
			"ip_block": map[string]any{"enabled": block.Enabled, "first_duration": int(time.Duration(block.FirstDuration).Seconds()), "max_duration": int(time.Duration(block.MaxDuration).Seconds())},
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
		if rate := u.Limit.Rate; rate != nil {
			for _, item := range []struct {
				value  *securityRateRequestsUpdate
				target *int
			}{
				{rate.Read, &h.config.Limit.Rate.Read.Requests}, {rate.Write, &h.config.Limit.Rate.Write.Requests},
				{rate.Health, &h.config.Limit.Rate.Health.Requests}, {rate.TokenOps, &h.config.Limit.Rate.TokenOps.Requests},
				{rate.Upload, &h.config.Limit.Rate.Upload.Requests},
			} {
				if item.value == nil || item.value.Requests == nil {
					continue
				}
				if *item.value.Requests < 1 || *item.value.Requests > 1_000_000 {
					return errors.New("admin: rate limit out of range")
				}
				*item.target = *item.value.Requests
			}
			if rate.AuthFailures != nil && rate.AuthFailures.PerIP != nil {
				if *rate.AuthFailures.PerIP < 1 || *rate.AuthFailures.PerIP > 1_000_000 {
					return errors.New("admin: rate limit out of range")
				}
				h.config.Limit.Rate.AuthFailures.PerIP = *rate.AuthFailures.PerIP
			}
			if rate.PerClientMax != nil {
				if *rate.PerClientMax < 1 || *rate.PerClientMax > 1_000_000 {
					return errors.New("admin: rate limit out of range")
				}
				h.config.Limit.Rate.PerClientMax = *rate.PerClientMax
			}
		}
		limit := &h.config.Limit
		h.config.Server.RateLimit.Read.Requests = limit.Rate.Read.Requests
		h.config.Server.RateLimit.Write.Requests = limit.Rate.Write.Requests
		h.config.Server.RateLimit.Health.Requests = limit.Rate.Health.Requests
		h.config.Server.RateLimit.Auth.Login.Requests = limit.Rate.AuthFailures.PerIP
		h.config.Server.RateLimit.GlobalBurst = limit.Rate.PerClientMax
		h.config.Server.Limits.ReadTimeout = limit.Timeout.Read
		h.config.Server.Limits.WriteTimeout = limit.Timeout.Write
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
			if u.Web.HSTS.MaxAge != nil {
				duration, err := config.ParseDuration(*u.Web.HSTS.MaxAge)
				if err != nil || duration < 0 || duration%time.Second != 0 || duration/time.Second > 63_072_000 {
					return errors.New("admin: HSTS max age out of range")
				}
				h.config.Web.HSTS.MaxAge = int(duration / time.Second)
				h.config.Web.HSTS.Enabled = h.config.Web.HSTS.MaxAge > 0
			}
		}
		if u.Web.CSP != nil && u.Web.CSP.Mode != nil {
			mode := *u.Web.CSP.Mode
			if mode != "enforce" && mode != "report-only" && mode != "off" {
				return errors.New("admin: invalid CSP mode")
			}
			h.config.Web.CSP.Mode = mode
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
			for _, value := range []struct {
				input  *int
				target *config.Duration
			}{
				{b.FirstDuration, &h.config.Server.Security.IPBlock.FirstDuration}, {b.MaxDuration, &h.config.Server.Security.IPBlock.MaxDuration},
			} {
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
	for _, item := range []struct {
		update *securityLockoutTierUpdate
		target *config.AccountLockoutTier
	}{
		{update.Soft, &lockout.Soft}, {update.Hard, &lockout.Hard},
	} {
		if item.update == nil {
			continue
		}
		if item.update.Attempts != nil {
			item.target.Attempts = *item.update.Attempts
		}
		if item.update.Duration != nil {
			duration, err := config.ParseDuration(*item.update.Duration)
			if err != nil || duration <= 0 {
				return errors.New("admin: account lockout duration out of range")
			}
			item.target.Duration = config.Duration(duration)
		}
	}
	if update.Permanent != nil && update.Permanent.Attempts != nil {
		lockout.Permanent.Attempts = *update.Permanent.Attempts
	}
	if lockout.Soft.Attempts < 1 || lockout.Hard.Attempts <= lockout.Soft.Attempts || lockout.Permanent.Attempts <= lockout.Hard.Attempts {
		return errors.New("admin: invalid account lockout attempt thresholds")
	}
	if lockout.Soft.Duration <= 0 || lockout.Hard.Duration <= 0 {
		return errors.New("admin: invalid account lockout duration")
	}
	return nil
}
