package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/service"
)

func (h *Handler) apiReauthPasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	result, err := h.svc.BeginReauthPasskey(r.Context(), c.UserID, c.Binding, h.webAuthnOrigin(r))
	if err != nil {
		writeReauthenticationError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, result)
}

func (h *Handler) apiReauthenticate(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	var body struct {
		Password     string `json:"password"`
		SecondFactor *struct {
			Type        string          `json:"type"`
			Proof       json.RawMessage `json:"proof"`
			ChallengeID string          `json:"challenge_id"`
		} `json:"second_factor"`
	}
	if _, err := bind(r, &body); err != nil || strings.TrimSpace(body.Password) == "" {
		badRequest(w)
		return
	}
	factorType, proof, challengeID := "", "", ""
	if body.SecondFactor != nil {
		factorType = strings.TrimSpace(body.SecondFactor.Type)
		challengeID = strings.TrimSpace(body.SecondFactor.ChallengeID)
		switch factorType {
		case "totp", "recovery_key":
			if challengeID != "" || len(body.SecondFactor.Proof) == 0 || json.Unmarshal(body.SecondFactor.Proof, &proof) != nil {
				writeReauthenticationError(w, service.ErrInvalidCredentials)
				return
			}
		case "passkey":
			if challengeID == "" || len(body.SecondFactor.Proof) == 0 || !json.Valid(body.SecondFactor.Proof) {
				writeReauthenticationError(w, service.ErrInvalidCredentials)
				return
			}
			proof = string(body.SecondFactor.Proof)
		default:
			writeReauthenticationError(w, service.ErrInvalidCredentials)
			return
		}
	}
	expires, err := h.svc.Reauthenticate(r.Context(), c.UserID, c.Binding, body.Password,
		factorType, proof, challengeID)
	if err != nil {
		writeReauthenticationError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{"verified": true, "expires_at": expires.UTC()})
}

func writeReauthenticationError(w http.ResponseWriter, err error) {
	if errors.Is(err, service.ErrInvalidCredentials) {
		_ = apierror.SendErrorCode(w, apierror.CodeReauthenticationRequired)
		return
	}
	sendErr(w, err)
}
