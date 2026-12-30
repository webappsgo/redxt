package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/security"
)

type securityContactForm struct {
	Type                  string `json:"type"`
	SecurityID            string `json:"security_id"`
	FormToken             string `json:"form_token"`
	ReviewToken           string `json:"review_token"`
	Step                  string `json:"step"`
	Website               string `json:"website"`
	Name                  string `json:"name"`
	Email                 string `json:"email"`
	ResearcherGPG         string `json:"researcher_gpg"`
	Component             string `json:"component"`
	Endpoint              string `json:"endpoint"`
	Severity              string `json:"severity"`
	Summary               string `json:"summary"`
	Steps                 string `json:"steps"`
	Impact                string `json:"impact"`
	SuggestedFix          string `json:"suggested_fix"`
	CVERequested          bool   `json:"cve_requested"`
	DisclosureDays        string `json:"disclosure_days"`
	CreditPreference      string `json:"credit_preference"`
	CreditHandle          string `json:"credit_handle"`
	CoordinatedDisclosure bool   `json:"coordinated_disclosure"`
	Confirmed             bool   `json:"confirmed"`
	CaptchaID             string `json:"captcha_id"`
	CaptchaAnswer         string `json:"captcha_answer"`
	ReportedURL           string `json:"reported_url"`
	Reason                string `json:"reason"`
	CopyrightedWork       string `json:"copyrighted_work"`
	GoodFaith             bool   `json:"good_faith"`
	Accuracy              bool   `json:"accuracy"`
	Signature             string `json:"signature"`
	RequestKind           string `json:"request_kind"`
	Subject               string `json:"subject"`
	Message               string `json:"message"`
}

type securityFormPage struct {
	Mode            string
	Form            securityContactForm
	CaptchaID       string
	CaptchaQuestion string
	TrackingID      string
	Error           string
	Types           []contactTypeLink
	AbuseEmail      string
	RequestHost     string
}

type contactTypeLink struct {
	Name string
	Path string
}

type contactReview struct {
	Type    string `json:"type"`
	Email   string `json:"email"`
	Subject string `json:"subject"`
}

type contactReviewResponse struct {
	Review              contactReview `json:"review"`
	ReviewToken         string        `json:"review_token"`
	ConfirmAfterSeconds int           `json:"confirm_after_seconds"`
}

func (h *Handler) webContact(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiContact(w, r)
		return
	}
	if !h.config.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	form := securityContactForm{SecurityID: r.URL.Query().Get("security_id")}
	_, _, valid, err := h.securityID(r.Context(), form.SecurityID, time.Now().UTC())
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if !valid {
		if form.SecurityID != "" {
			h.logInvalidSecurityID(r, form.SecurityID)
		}
		form.SecurityID = ""
	}
	if form.SecurityID == "" {
		typeName := r.URL.Query().Get("type")
		if !containsValue([]string{"abuse", "dmca", "privacy"}, typeName) {
			h.webContactChooser(w, r)
			return
		}
		form.Type = typeName
	}
	captchaID, question, err := h.issueCaptcha(r.Context())
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	formToken, err := h.issueContactToken(r.Context())
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	form.FormToken = formToken
	h.renderContact(w, r, securityFormPage{Mode: "form", Form: form, CaptchaID: captchaID, CaptchaQuestion: question, AbuseEmail: h.publicAbuseEmailForRequest(r)})
}

func (h *Handler) webContactReceived(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiContactReceived(w, r)
		return
	}
	if !h.config.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "contactreceived", i18n.Translate(lang, "public.security.message_received"), map[string]string{
		"Message": h.config.Server.Pages.Contact.SuccessMessage,
	})
}

func (h *Handler) apiContactReceived(w http.ResponseWriter, r *http.Request) {
	if !h.config.Server.Pages.Contact.Enabled {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	_ = apierror.SendOK(w, map[string]string{"message": h.config.Server.Pages.Contact.SuccessMessage})
}

func (h *Handler) webSecurityReportReceived(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiSecurityReportReceived(w, r)
		return
	}
	if !h.config.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	trackingID, ok := securityReportTrackingID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	lang := h.requestLanguage(w, r)
	h.render(w, r, http.StatusOK, "securitycontactthanks", i18n.Translate(lang, "public.security.report_received"), map[string]any{
		"TrackingID": trackingID,
		"AckSent":    r.URL.Query().Get("ack_sent") == "1",
	})
}

func (h *Handler) apiSecurityReportReceived(w http.ResponseWriter, r *http.Request) {
	if !h.config.Server.Pages.Contact.Enabled {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	trackingID, ok := securityReportTrackingID(r)
	if !ok {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	_ = apierror.SendOK(w, map[string]any{
		"tracking_id": trackingID,
		"ack_sent":    r.URL.Query().Get("ack_sent") == "1",
	})
}

func securityReportTrackingID(r *http.Request) (string, bool) {
	trackingID := r.URL.Query().Get("tracking_id")
	if len(trackingID) != 20 || !strings.HasPrefix(trackingID, "sec_") {
		return "", false
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(trackingID, "sec_")); err != nil {
		return "", false
	}
	return trackingID, true
}

func (h *Handler) webContactChooser(w http.ResponseWriter, r *http.Request) {
	lang := h.requestLanguage(w, r)
	h.renderContact(w, r, securityFormPage{Mode: "chooser", AbuseEmail: h.publicAbuseEmailForRequest(r), Types: []contactTypeLink{
		{Name: i18n.Translate(lang, "public.security.report_abuse"), Path: "/server/contact?type=abuse"},
		{Name: i18n.Translate(lang, "public.security.send_dmca"), Path: "/server/contact?type=dmca"},
		{Name: i18n.Translate(lang, "public.security.privacy_request"), Path: "/server/contact?type=privacy"},
	}})
}

func (h *Handler) renderContact(w http.ResponseWriter, r *http.Request, data securityFormPage) {
	if h.resolveOrigin != nil {
		_, origin := h.resolveOrigin(r)
		data.RequestHost = requestHost(origin)
	}
	lang := h.requestLanguage(w, r)
	name := "contactchooser"
	if data.Mode == "form" {
		name = "contactform"
		if data.Form.SecurityID != "" {
			name = "securitycontact"
		}
	}
	h.render(w, r, http.StatusOK, name, i18n.Translate(lang, "public.security.contact_title"), data)
}

func (h *Handler) apiContact(w http.ResponseWriter, r *http.Request) {
	if !h.config.Server.Pages.Contact.Enabled {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	form := securityContactForm{SecurityID: r.URL.Query().Get("security_id")}
	form.Type = r.URL.Query().Get("type")
	_, _, valid, err := h.securityID(r.Context(), form.SecurityID, time.Now().UTC())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	if !valid {
		if form.SecurityID != "" {
			h.logInvalidSecurityID(r, form.SecurityID)
		}
		form.SecurityID = ""
	}
	token, err := h.issueContactToken(r.Context())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	id, question, err := h.issueCaptcha(r.Context())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	fields := securityContactFields()
	types := []string{}
	if form.SecurityID == "" {
		types = []string{"abuse", "dmca", "privacy"}
		fields = contactFields(form.Type)
	}
	_ = apierror.SendOK(w, map[string]any{
		"fields": fields, "captcha": map[string]string{"provider": "simple", "captcha_id": id, "question": question},
		"form_token": token, "types": types,
		"security_url": h.absoluteURL(r, "/server/security"),
		"abuse_email":  h.publicAbuseEmailForRequest(r),
	})
}

func (h *Handler) apiContactPost(w http.ResponseWriter, r *http.Request) {
	if !h.config.Server.Pages.Contact.Enabled {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&raw); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	var input securityContactForm
	if err := json.Unmarshal(encoded, &input); err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	_, _, valid, err := h.securityID(r.Context(), input.SecurityID, time.Now().UTC())
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeServerError)
		return
	}
	securityMode := input.SecurityID != "" && valid
	if securityMode && input.Type != "" {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	if !contactKeysAllowed(input, securityMode, mapKeys(raw), false) {
		_ = apierror.SendErrorCode(w, apierror.CodeValidationFailed)
		return
	}
	h.processSecurityContact(w, r, input, true)
}

func (h *Handler) webContactPost(w http.ResponseWriter, r *http.Request) {
	if !h.config.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if retry := h.contactBanRetry(r); retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
		return
	}
	if !validContactOrigin(r, h.resolveOrigin) {
		h.recordContactStrike(r)
		http.Error(w, "Please submit the form from this site", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	input := securityContactForm{
		Type:       r.FormValue("type"),
		SecurityID: r.FormValue("security_id"), FormToken: r.FormValue("form_token"), ReviewToken: r.FormValue("review_token"),
		Step: r.FormValue("step"), Website: r.FormValue("website"), Name: r.FormValue("name"), Email: r.FormValue("email"),
		ResearcherGPG: r.FormValue("researcher_gpg"), Component: r.FormValue("component"), Endpoint: r.FormValue("endpoint"),
		Severity: r.FormValue("severity"), Summary: r.FormValue("summary"), Steps: r.FormValue("steps"), Impact: r.FormValue("impact"),
		SuggestedFix: r.FormValue("suggested_fix"), CVERequested: r.FormValue("cve_requested") == "on", DisclosureDays: r.FormValue("disclosure_days"),
		CreditPreference: r.FormValue("credit_preference"), CreditHandle: r.FormValue("credit_handle"),
		CoordinatedDisclosure: r.FormValue("coordinated_disclosure") == "on", Confirmed: r.FormValue("confirmed") == "on",
		CaptchaID: r.FormValue("captcha_id"), CaptchaAnswer: r.FormValue("captcha_answer"),
		ReportedURL: r.FormValue("reported_url"), Reason: r.FormValue("reason"), CopyrightedWork: r.FormValue("copyrighted_work"),
		GoodFaith: r.FormValue("good_faith") == "on", Accuracy: r.FormValue("accuracy") == "on", Signature: r.FormValue("signature"),
		RequestKind: r.FormValue("request_kind"), Subject: r.FormValue("subject"), Message: r.FormValue("message"),
	}
	h.processSecurityContact(w, r, input, false)
}

func (h *Handler) processSecurityContact(w http.ResponseWriter, r *http.Request, input securityContactForm, api bool) {
	if retry := h.contactBanRetry(r); retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		contactFail(w, api, apierror.CodeRateLimited, http.StatusTooManyRequests)
		return
	}
	_, window, valid, err := h.securityID(r.Context(), input.SecurityID, time.Now().UTC())
	if err != nil {
		contactFail(w, api, apierror.CodeServerError, http.StatusServiceUnavailable)
		return
	}
	invalidSecurityID := input.SecurityID != "" && !valid
	if invalidSecurityID {
		h.logInvalidSecurityID(r, input.SecurityID)
		input.SecurityID = ""
	}
	securityMode := valid && input.SecurityID != ""
	if securityMode && input.Type != "" {
		contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
		return
	}
	if invalidSecurityID && input.Type == "" {
		if api {
			contactFail(w, true, apierror.CodeValidationFailed, http.StatusBadRequest)
		} else {
			h.webContactChooser(w, r)
		}
		return
	}
	if !api && !contactKeysAllowed(input, securityMode, formKeys(r.Form), true) {
		contactFail(w, false, apierror.CodeValidationFailed, http.StatusBadRequest)
		return
	}
	if !securityMode && !containsValue([]string{"abuse", "dmca", "privacy"}, input.Type) {
		contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
		return
	}
	step := input.Step
	if step == "" {
		step = "submit"
	}
	if step != "submit" && step != "confirm" && step != "edit" {
		contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
		return
	}
	if !validContactUnicode(input) || securityMode && !h.validSecurityFields(input) || !securityMode && !h.validGeneralFields(r, input) {
		contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
		return
	}
	if !securityMode && !h.validGeneralContent(r, input) {
		h.recordContactStrike(r)
		contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
		return
	}
	if step == "edit" {
		input.FormToken, err = h.issueContactToken(r.Context())
		if err != nil {
			contactFail(w, api, apierror.CodeServerError, http.StatusInternalServerError)
			return
		}
		captchaID, question, issueErr := h.issueCaptcha(r.Context())
		if issueErr != nil {
			contactFail(w, api, apierror.CodeServerError, http.StatusInternalServerError)
			return
		}
		h.renderContact(w, r, securityFormPage{Mode: "form", Form: input, CaptchaID: captchaID, CaptchaQuestion: question})
		return
	}
	if step == "submit" {
		if err := h.consumeContactToken(r.Context(), input.FormToken, false); err != nil {
			if strings.Contains(err.Error(), "contact replay") {
				h.recordContactStrike(r)
			}
			contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
			return
		}
		ok, verifyErr := h.verifyCaptcha(r.Context(), input.CaptchaID, input.CaptchaAnswer)
		if verifyErr != nil || !ok {
			h.recordContactStrike(r)
			contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
			return
		}
		if securityMode && strings.TrimSpace(input.ResearcherGPG) != "" {
			if _, keyErr := security.ResolveResearcherPublicKey(r.Context(), input.ResearcherGPG); keyErr != nil {
				contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
				return
			}
		}
		if limited, retry := h.contactRateLimit(r, input.Email, false); limited {
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			contactFail(w, api, apierror.CodeRateLimited, http.StatusTooManyRequests)
			return
		}
		if input.Website != "" {
			h.recordContactStrike(r)
		}
		input.FormToken, err = h.issueContactToken(r.Context())
		if err != nil {
			contactFail(w, api, apierror.CodeServerError, http.StatusInternalServerError)
			return
		}
		reviewToken, err := h.issueReviewToken(r.Context(), input)
		if err != nil {
			contactFail(w, api, apierror.CodeServerError, http.StatusInternalServerError)
			return
		}
		if api {
			subject := input.Subject
			typeName := input.Type
			if securityMode {
				subject, typeName = input.Summary, "security"
			}
			_ = apierror.SendOK(w, contactReviewResponse{Review: contactReview{Type: typeName, Email: input.Email, Subject: subject}, ReviewToken: reviewToken, ConfirmAfterSeconds: h.config.Server.Pages.Contact.Antispam.ReviewMinSeconds})
			return
		}
		lang := h.requestLanguage(w, r)
		templateName, title := "contactreview", i18n.Translate(lang, "public.security.review_title")
		if securityMode {
			templateName = "securityreview"
		}
		h.render(w, r, http.StatusOK, templateName, title, map[string]any{"Form": input, "ReviewToken": reviewToken})
		return
	}
	if !input.Confirmed {
		contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
		return
	}
	if err := h.consumeContactToken(r.Context(), input.FormToken, true); err != nil {
		if strings.Contains(err.Error(), "contact replay") {
			h.recordContactStrike(r)
		}
		contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
		return
	}
	if err := h.verifyReviewToken(r.Context(), input.ReviewToken, input); err != nil {
		if strings.Contains(err.Error(), "contact replay") {
			h.recordContactStrike(r)
		}
		contactFail(w, api, apierror.CodeValidationFailed, http.StatusBadRequest)
		return
	}
	if limited, retry := h.contactRateLimit(r, input.Email, true); limited {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		contactFail(w, api, apierror.CodeRateLimited, http.StatusTooManyRequests)
		return
	}
	trackingID := ""
	duplicateKey := contactDuplicateKey(input)
	ackSent := false
	if h.isContactDuplicate(duplicateKey) {
		h.recordContactStrike(r)
		if h.securityEvent != nil {
			_ = h.securityEvent(r.Context(), "contact.spam_blocked", map[string]any{"reason": "duplicate"})
		}
		if securityMode {
			trackingID = fakeTrackingID()
		} else {
			trackingID = ""
		}
		if api {
			_ = apierror.SendOK(w, map[string]string{"tracking_id": trackingID})
			return
		}
		redirect(w, r, "/server/contact/received")
		return
	}
	if input.Website != "" {
		h.recordContactStrike(r)
		if h.securityEvent != nil {
			_ = h.securityEvent(r.Context(), "contact.spam_blocked", map[string]any{"reason": "honeypot"})
		}
		if securityMode {
			trackingID = fakeTrackingID()
		} else {
			if api {
				_ = apierror.SendOK(w, map[string]string{"message": h.config.Server.Pages.Contact.SuccessMessage})
				return
			}
			redirect(w, r, "/server/contact/received")
			return
		}
	} else {
		if !securityMode {
			if h.contactDeliver == nil {
				contactFail(w, api, apierror.CodeServerError, http.StatusServiceUnavailable)
				return
			}
			if err := h.contactDeliver(r.Context(), input.Type, h.generalRecipient(input.Type), input.Subject, generalContactBody(input), input.Email); err != nil {
				contactFail(w, api, apierror.CodeServerError, http.StatusInternalServerError)
				return
			}
			h.rememberContactDuplicate(duplicateKey)
			if api {
				_ = apierror.SendOK(w, map[string]string{"message": h.config.Server.Pages.Contact.SuccessMessage})
				return
			}
			redirect(w, r, "/server/contact/received")
			return
		}
		if h.securitySubmit == nil {
			contactFail(w, api, apierror.CodeServerError, http.StatusServiceUnavailable)
			return
		}
		storedInput := reviewableContact(input)
		storedInput.SecurityID = ""
		body, _ := json.Marshal(storedInput)
		contact, _ := json.Marshal(map[string]string{"email": input.Email, "researcher_gpg": input.ResearcherGPG})
		trackingHex, randomErr := randomHex(8)
		if randomErr != nil {
			contactFail(w, api, apierror.CodeServerError, http.StatusInternalServerError)
			return
		}
		statusToken, randomErr := randomHex(32)
		if randomErr != nil {
			contactFail(w, api, apierror.CodeServerError, http.StatusInternalServerError)
			return
		}
		tracking, notified, sentAck, submitErr := h.securitySubmit(r.Context(), SecurityReportInput{
			TrackingID: "sec_" + trackingHex, StatusToken: statusToken, TokenHash: security.HashToken(statusToken),
			IDWindow: window, Severity: strings.ToLower(input.Severity), Component: strings.TrimSpace(input.Component),
			Body: string(body), Contact: string(contact), CreditPreference: input.CreditPreference,
			CreditName: securityCreditName(input), CVERequested: input.CVERequested,
			SecurityRecipient: h.securityRecipient(r),
			StatusURL:         h.absoluteURL(r, "/server/security/report/sec_"+trackingHex+"?token="+url.QueryEscape(statusToken)),
			Language:          i18n.LangFromRequest(r),
		})
		if submitErr != nil {
			contactFail(w, api, apierror.CodeServerError, http.StatusInternalServerError)
			return
		}
		ackSent = sentAck
		trackingID = tracking
		if h.securityEvent != nil {
			_ = h.securityEvent(r.Context(), "security.report_received", map[string]any{"tracking_id": tracking, "notified": notified, "severity": strings.ToLower(input.Severity), "component": strings.TrimSpace(input.Component)})
		}
	}
	h.rememberContactDuplicate(duplicateKey)
	if api {
		lang := h.requestLanguage(w, r)
		response := map[string]string{"tracking_id": trackingID, "message": i18n.TranslateFormat(lang, "public.security.report_received_api", map[string]string{"tracking_id": trackingID})}
		if ackSent {
			response["message"] += " " + i18n.Translate(lang, "public.security.confirmation_email_sent")
		}
		_ = apierror.SendOK(w, response)
		return
	}
	query := url.Values{"tracking_id": {trackingID}}
	if ackSent {
		query.Set("ack_sent", "1")
	}
	redirect(w, r, "/server/security/report-received?"+query.Encode())
}

func (h *Handler) validSecurityFields(in securityContactForm) bool {
	if !utf8.ValidString(in.Name + in.Email + in.Component + in.Endpoint + in.Severity + in.Summary + in.Steps + in.Impact + in.SuggestedFix + in.CreditHandle) {
		return false
	}
	if runeLength(in.Name) == 0 || runeLength(in.Name) > 100 || runeLength(in.Email) == 0 || runeLength(in.Email) > 254 || runeLength(in.Component) == 0 || runeLength(in.Component) > 255 || runeLength(in.Endpoint) > 2048 || runeLength(in.Summary) == 0 || runeLength(in.Summary) > 200 || runeLength(in.Steps) == 0 || runeLength(in.Steps) > 10000 || runeLength(in.Impact) == 0 || runeLength(in.Impact) > 5000 || runeLength(in.SuggestedFix) > 5000 || runeLength(in.CreditHandle) > 100 {
		return false
	}
	if _, err := mail.ParseAddress(in.Email); err != nil || strings.ContainsAny(in.Name+in.Email+in.Summary, "\r\n\x00") {
		return false
	}
	if !containsValue([]string{"critical", "high", "medium", "low", "informational"}, strings.ToLower(in.Severity)) {
		return false
	}
	if !containsValue([]string{"name", "handle", "no", "anonymous"}, in.CreditPreference) || (in.CreditPreference == "handle" && strings.TrimSpace(in.CreditHandle) == "") || !in.CoordinatedDisclosure {
		return false
	}
	if strings.HasPrefix(in.ResearcherGPG, "https://") && runeLength(in.ResearcherGPG) > 2048 || runeLength(in.ResearcherGPG) > 16384 {
		return false
	}
	if strings.TrimSpace(in.DisclosureDays) != "" {
		days, err := strconv.Atoi(in.DisclosureDays)
		if err != nil || days < 1 || days > 365 {
			return false
		}
	}
	return true
}

func (h *Handler) validGeneralFields(r *http.Request, in securityContactForm) bool {
	if runeLength(in.Name) == 0 || runeLength(in.Name) > 100 || runeLength(in.Email) == 0 || runeLength(in.Email) > 254 || runeLength(in.Subject) == 0 || runeLength(in.Subject) > 200 || runeLength(in.Message) == 0 || runeLength(in.Message) > 5000 {
		return false
	}
	address, err := mail.ParseAddress(in.Email)
	if err != nil || strings.ContainsAny(in.Name+in.Email+in.Subject, "\r\n\x00") {
		return false
	}
	if strings.ContainsAny(in.Email, ",;<>") {
		return false
	}
	addressParts := strings.SplitN(address.Address, "@", 2)
	return len(addressParts) == 2
}

func (h *Handler) validGeneralContent(r *http.Request, in securityContactForm) bool {
	address, err := mail.ParseAddress(in.Email)
	if err != nil {
		return false
	}
	addressParts := strings.SplitN(address.Address, "@", 2)
	if len(addressParts) != 2 {
		return false
	}
	emailDomain := strings.ToLower(strings.TrimSpace(addressParts[1]))
	for _, blocked := range h.config.Server.Pages.Contact.Antispam.BlockedEmailDomains {
		blocked = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(blocked), "@"))
		if emailDomain == blocked || strings.HasSuffix(emailDomain, "."+blocked) {
			return false
		}
	}
	if len(h.config.Server.Pages.Contact.Antispam.BlockedWords) > 0 {
		content := strings.ToLower(strings.Join(contactTextFields(in), "\n"))
		for _, blocked := range h.config.Server.Pages.Contact.Antispam.BlockedWords {
			if blocked = strings.ToLower(strings.TrimSpace(blocked)); blocked != "" && strings.Contains(content, blocked) {
				return false
			}
		}
	}
	switch in.Type {
	case "abuse":
		if runeLength(in.ReportedURL) == 0 || runeLength(in.ReportedURL) > 2048 || !containsValue([]string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}, in.Reason) {
			return false
		}
	case "dmca":
		if runeLength(in.ReportedURL) == 0 || runeLength(in.ReportedURL) > 2048 || runeLength(in.CopyrightedWork) == 0 || runeLength(in.CopyrightedWork) > 2000 || !in.GoodFaith || !in.Accuracy || runeLength(in.Signature) == 0 || runeLength(in.Signature) > 100 {
			return false
		}
	case "privacy":
		if !containsValue([]string{"access", "export", "deletion", "correction", "opt_out", "other"}, in.RequestKind) {
			return false
		}
	}
	if h.config.Server.Pages.Contact.Antispam.RejectMarkup {
		for _, value := range contactTextFields(in) {
			lower := strings.ToLower(html.UnescapeString(value))
			if strings.Contains(lower, "<") || strings.Contains(lower, ">") || strings.Contains(lower, "[url") || strings.Contains(lower, "[img") || strings.Contains(lower, "[b]") || strings.Contains(lower, "[/") {
				return false
			}
		}
	}
	if !h.validContactLinks(r, in) {
		return false
	}
	if in.Type != "privacy" && !h.validReportedURL(r, in.ReportedURL) {
		return false
	}
	return true
}

func (h *Handler) validReportedURL(r *http.Request, value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Host == "" {
		return false
	}
	if h.resolveOrigin == nil {
		return false
	}
	_, origin := h.resolveOrigin(r)
	originURL, err := url.Parse(origin)
	if err != nil || !strings.EqualFold(parsed.Hostname(), originURL.Hostname()) || parsed.Path == "" || parsed.Path == "/" {
		return false
	}
	path := strings.TrimSuffix(parsed.Path, "/")
	basePath := strings.TrimSuffix(h.config.Server.BaseURL, "/")
	if basePath != "" && strings.HasPrefix(path, basePath+"/") {
		path = strings.TrimPrefix(path, basePath)
	}
	adminPath := h.config.AdminBasePath()
	if path == "/server/contact" || strings.HasPrefix(path, "/api/") || path == adminPath || strings.HasPrefix(path, adminPath+"/") {
		return false
	}
	request := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: path}}
	_, pattern := h.Web().(*http.ServeMux).Handler(request)
	return pattern != "" && !strings.Contains(pattern, "{")
}

var contactLinkPattern = regexp.MustCompile(`(?i)(?:https?://|ftp://|www\.)[^\s<>()]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>()]*)?`)
var contactEmailPattern = regexp.MustCompile(`(?i)\b[^\s@]+@[^\s@]+\b`)

func (h *Handler) validContactLinks(r *http.Request, in securityContactForm) bool {
	if in.Type == "security" {
		return true
	}
	fields := contactTextFields(in)
	if strings.TrimSpace(in.Name) != "" && len(contactLinkPattern.FindAllString(in.Name, -1)) > 0 {
		return false
	}
	if strings.TrimSpace(in.Subject) != "" && len(contactLinkPattern.FindAllString(in.Subject, -1)) > 0 {
		return false
	}
	allowedHost := ""
	if h.resolveOrigin != nil {
		_, origin := h.resolveOrigin(r)
		allowedHost = requestHost(origin)
	}
	if allowedHost == "" {
		return false
	}
	allowedHosts := map[string]struct{}{strings.ToLower(allowedHost): {}}
	if h.overlayAddresses != nil {
		onion, i2p := h.overlayAddresses()
		for _, address := range []string{onion, i2p} {
			if host := requestHost(address); host != "" {
				allowedHosts[strings.ToLower(host)] = struct{}{}
			}
		}
	}
	links := 0
	for _, field := range fields {
		withoutEmail := contactEmailPattern.ReplaceAllString(field, " ")
		for _, raw := range contactLinkPattern.FindAllString(withoutEmail, -1) {
			links++
			host := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(raw), "https://"), "http://")
			host = strings.TrimPrefix(host, "ftp://")
			host = strings.TrimPrefix(host, "www.")
			host = strings.SplitN(host, "/", 2)[0]
			host = strings.SplitN(host, ":", 2)[0]
			if _, ok := allowedHosts[strings.ToLower(host)]; !ok {
				return false
			}
		}
	}
	return links <= h.config.Server.Pages.Contact.Antispam.MaxLinks
}

func contactTextFields(in securityContactForm) []string {
	return []string{in.Name, in.Email, in.ResearcherGPG, in.Component, in.Endpoint, in.Severity, in.Summary, in.Steps, in.Impact, in.SuggestedFix, in.DisclosureDays, in.CreditHandle, in.ReportedURL, in.Reason, in.CopyrightedWork, in.Signature, in.RequestKind, in.Subject, in.Message}
}

func validContactUnicode(in securityContactForm) bool {
	for _, value := range contactTextFields(in) {
		if !utf8.ValidString(value) {
			return false
		}
		for _, r := range value {
			if r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2060 && r <= 0x2069 || r == 0xfeff {
				return false
			}
		}
	}
	if strings.ContainsAny(in.Name+in.Email+in.Subject, "\r\n\x00") || strings.ContainsAny(in.Email, ",;<>") {
		return false
	}
	return true
}

func validContactOrigin(r *http.Request, resolve func(*http.Request) (string, string)) bool {
	if r == nil || resolve == nil {
		return false
	}
	if site := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); site != "" && site != "same-origin" {
		return false
	}
	requestOrigin := strings.TrimSpace(r.Header.Get("Origin"))
	if requestOrigin == "" {
		requestOrigin = strings.TrimSpace(r.Referer())
	}
	if requestOrigin == "" {
		return false
	}
	parsed, err := url.Parse(requestOrigin)
	if err != nil {
		return false
	}
	_, expected := resolve(r)
	expectedURL, err := url.Parse(expected)
	return err == nil && strings.EqualFold(parsed.Scheme, expectedURL.Scheme) && strings.EqualFold(parsed.Host, expectedURL.Host)
}

func formKeys(values url.Values) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	return keys
}

func mapKeys(values map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	return keys
}

func contactKeysAllowed(in securityContactForm, securityMode bool, keys []string, allowCSRF bool) bool {
	allowed := map[string]bool{"security_id": true, "form_token": true, "review_token": true, "step": true, "website": true, "name": true, "email": true, "captcha_id": true, "captcha_answer": true, "confirmed": true}
	if allowCSRF {
		allowed["csrf_token"] = true
	}
	if securityMode {
		for _, name := range []string{"researcher_gpg", "component", "endpoint", "severity", "summary", "steps", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure"} {
			allowed[name] = true
		}
	} else {
		allowed["type"] = true
		switch in.Type {
		case "abuse":
			for _, name := range []string{"reported_url", "reason", "subject", "message"} {
				allowed[name] = true
			}
		case "dmca":
			for _, name := range []string{"reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message"} {
				allowed[name] = true
			}
		case "privacy":
			for _, name := range []string{"request_kind", "subject", "message"} {
				allowed[name] = true
			}
		default:
			return false
		}
	}
	for _, name := range keys {
		if !allowed[name] {
			return false
		}
	}
	return true
}

func generalContactBody(in securityContactForm) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Type: %s\nName: %s\nEmail: %s\nSubject: %s\n", in.Type, in.Name, in.Email, in.Subject)
	if in.ReportedURL != "" {
		fmt.Fprintf(&b, "Reported URL: %s\n", in.ReportedURL)
	}
	if in.Reason != "" {
		fmt.Fprintf(&b, "Reason: %s\n", in.Reason)
	}
	if in.CopyrightedWork != "" {
		fmt.Fprintf(&b, "Copyrighted work: %s\n", in.CopyrightedWork)
	}
	if in.Signature != "" {
		fmt.Fprintf(&b, "Signature: %s\n", in.Signature)
	}
	if in.RequestKind != "" {
		fmt.Fprintf(&b, "Request kind: %s\n", in.RequestKind)
	}
	fmt.Fprintf(&b, "\n%s", in.Message)
	return b.String()
}

func (h *Handler) issueContactToken(ctx context.Context) (string, error) {
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", err
	}
	issued := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	nonce := hex.EncodeToString(nonceBytes[:])
	payload := "contact-form|" + issued + "|" + nonce
	sig, _, err := h.contactMAC(ctx, payload, "")
	if err != nil {
		return "", err
	}
	return issued + "." + nonce + "." + sig, nil
}

func (h *Handler) consumeContactToken(ctx context.Context, token string, review bool) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("invalid form token")
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	age := now.Unix() - issued
	limits := h.config.Server.Pages.Contact.Antispam
	if age < int64(limits.MinFillSeconds) || age > int64(limits.MaxAgeSeconds) {
		return fmt.Errorf("form token outside its valid age")
	}
	payload := "contact-form|" + parts[0] + "|" + parts[1]
	_, valid, err := h.contactMAC(ctx, payload, parts[2])
	if err != nil || !valid {
		return fmt.Errorf("invalid form token signature")
	}
	return h.consumeNonce(parts[1], time.Unix(issued, 0).Add(time.Duration(limits.MaxAgeSeconds)*time.Second))
}

func (h *Handler) issueReviewToken(ctx context.Context, in securityContactForm) (string, error) {
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", err
	}
	issued := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	nonce := hex.EncodeToString(nonceBytes[:])
	flags := ""
	if in.Website != "" {
		flags = "d"
	}
	encoded, err := json.Marshal(reviewableContact(in))
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	fieldsHash := hex.EncodeToString(digest[:])
	payload := "contact-review|" + issued + "|" + nonce + "|" + flags + "|" + fieldsHash
	sig, _, err := h.contactMAC(ctx, payload, "")
	if err != nil {
		return "", err
	}
	return issued + "." + nonce + "." + flags + "." + sig, nil
}

func (h *Handler) verifyReviewToken(ctx context.Context, token string, in securityContactForm) error {
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return fmt.Errorf("invalid review token")
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return err
	}
	age := time.Now().UTC().Unix() - issued
	limits := h.config.Server.Pages.Contact.Antispam
	if age < int64(limits.ReviewMinSeconds) || age > int64(limits.ReviewMaxSeconds) {
		return fmt.Errorf("review token outside its valid age")
	}
	encoded, err := json.Marshal(reviewableContact(in))
	if err != nil {
		return err
	}
	digest := sha256.Sum256(encoded)
	fieldsHash := hex.EncodeToString(digest[:])
	payload := "contact-review|" + parts[0] + "|" + parts[1] + "|" + parts[2] + "|" + fieldsHash
	_, valid, err := h.contactMAC(ctx, payload, parts[3])
	if err != nil || !valid {
		return fmt.Errorf("invalid review token signature")
	}
	return h.consumeNonce(parts[1], time.Unix(issued, 0).Add(time.Duration(limits.ReviewMaxSeconds)*time.Second))
}

func (h *Handler) consumeNonce(nonce string, expires time.Time) error {
	now := time.Now()
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	for key, until := range h.contactNonces {
		if !until.After(now) {
			delete(h.contactNonces, key)
		}
	}
	if _, exists := h.contactNonces[nonce]; exists {
		return fmt.Errorf("contact replay: nonce already used")
	}
	if len(h.contactNonces) >= 50000 {
		return fmt.Errorf("contact nonce set is full")
	}
	h.contactNonces[nonce] = expires
	return nil
}

func (h *Handler) contactIP(r *http.Request) string {
	if h.clientIP != nil {
		return strings.TrimSpace(h.clientIP(r))
	}
	return remoteHost(r)
}

func (h *Handler) contactOverlayRequest(r *http.Request) bool {
	if h.resolveOrigin == nil {
		return false
	}
	_, origin := h.resolveOrigin(r)
	host := strings.ToLower(requestHost(origin))
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func (h *Handler) contactBanRetry(r *http.Request) int {
	if h.contactOverlayRequest(r) {
		return 0
	}
	ip := h.contactIP(r)
	if ip == "" {
		return 0
	}
	now := time.Now()
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	until := h.contactBans[ip]
	if !until.After(now) {
		delete(h.contactBans, ip)
		return 0
	}
	seconds := int(time.Until(until).Seconds())
	if time.Until(until)%time.Second != 0 {
		seconds++
	}
	if seconds < 1 {
		seconds = 1
	}
	return seconds
}

func (h *Handler) recordContactStrike(r *http.Request) {
	if h.contactOverlayRequest(r) {
		return
	}
	ip := h.contactIP(r)
	if ip == "" {
		return
	}
	now := time.Now()
	limits := h.config.Server.Pages.Contact.Antispam
	window := limits.Window.Duration()
	if window <= 0 {
		window = time.Hour
	}
	threshold := limits.Strikes
	if threshold <= 0 {
		threshold = 3
	}
	banFor := time.Duration(limits.BanHours) * time.Hour
	if banFor <= 0 {
		banFor = 24 * time.Hour
	}
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	strikes := keepRecent(h.contactStrikes[ip], now.Add(-window))
	strikes = append(strikes, now)
	if len(strikes) > threshold*2 {
		strikes = strikes[len(strikes)-threshold*2:]
	}
	h.contactStrikes[ip] = strikes
	if len(strikes) >= threshold {
		h.contactBans[ip] = now.Add(banFor)
	}
}

func (h *Handler) contactRateLimit(r *http.Request, email string, count bool) (bool, int) {
	limits := h.config.Server.Pages.Contact.Antispam
	window := limits.Window.Duration()
	if window <= 0 {
		window = time.Hour
	}
	now := time.Now()
	cutoff := now.Add(-window)
	ip := h.contactIP(r)
	keys := []struct {
		key   string
		limit int
	}{}
	if !h.contactOverlayRequest(r) && limits.PerIP > 0 {
		keys = append(keys, struct {
			key   string
			limit int
		}{"ip:" + ip, limits.PerIP})
	}
	if limits.PerEmail > 0 {
		keys = append(keys, struct {
			key   string
			limit int
		}{"email:" + strings.ToLower(strings.TrimSpace(email)), limits.PerEmail})
	}
	if limits.Global > 0 {
		keys = append(keys, struct {
			key   string
			limit int
		}{"global", limits.Global})
	}
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	if h.contactRates == nil {
		h.contactRates = make(map[string][]time.Time)
	}
	for key, timestamps := range h.contactRates {
		kept := keepRecent(timestamps, cutoff)
		if len(kept) == 0 {
			delete(h.contactRates, key)
		} else {
			h.contactRates[key] = kept
		}
	}
	for _, item := range keys {
		if len(h.contactRates[item.key]) >= item.limit {
			oldest := h.contactRates[item.key][0]
			retry := int(oldest.Add(window).Sub(now).Seconds()) + 1
			if retry < 1 {
				retry = 1
			}
			return true, retry
		}
	}
	if count {
		if len(h.contactRates) >= 50000 {
			return true, int(window.Seconds())
		}
		for _, item := range keys {
			h.contactRates[item.key] = append(h.contactRates[item.key], now)
		}
	}
	return false, 0
}

func keepRecent(timestamps []time.Time, cutoff time.Time) []time.Time {
	first := 0
	for first < len(timestamps) && !timestamps[first].After(cutoff) {
		first++
	}
	return append([]time.Time(nil), timestamps[first:]...)
}

func contactDuplicateKey(in securityContactForm) string {
	subject, body := in.Subject, in.Message
	if in.SecurityID != "" {
		subject, body = in.Summary, in.Steps+"\n"+in.Impact
	}
	normalize := func(value string) string {
		return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
	}
	digest := sha256.Sum256([]byte(normalize(in.Email) + "\x00" + normalize(subject) + "\x00" + normalize(body)))
	return hex.EncodeToString(digest[:])
}

func (h *Handler) isContactDuplicate(key string) bool {
	now := time.Now()
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	for existing, expiry := range h.contactDuplicates {
		if !expiry.After(now) {
			delete(h.contactDuplicates, existing)
		}
	}
	return h.contactDuplicates[key].After(now)
}

func (h *Handler) rememberContactDuplicate(key string) {
	now := time.Now()
	window := time.Duration(h.config.Server.Pages.Contact.Antispam.DuplicateWindowHours) * time.Hour
	if window <= 0 {
		window = 24 * time.Hour
	}
	h.contactMu.Lock()
	defer h.contactMu.Unlock()
	for existing, expiry := range h.contactDuplicates {
		if !expiry.After(now) {
			delete(h.contactDuplicates, existing)
		}
	}
	if len(h.contactDuplicates) >= 10000 {
		var oldestKey string
		var oldest time.Time
		for candidate, expiry := range h.contactDuplicates {
			if oldest.IsZero() || expiry.Before(oldest) {
				oldestKey, oldest = candidate, expiry
			}
		}
		delete(h.contactDuplicates, oldestKey)
	}
	h.contactDuplicates[key] = now.Add(window)
}

func (h *Handler) issueCaptcha(ctx context.Context) (string, string, error) {
	if h.captchaIssue == nil {
		return "", "", fmt.Errorf("captcha provider is unavailable")
	}
	return h.captchaIssue(ctx)
}

func (h *Handler) verifyCaptcha(ctx context.Context, id, answer string) (bool, error) {
	if h.captchaVerify == nil {
		return false, fmt.Errorf("captcha provider is unavailable")
	}
	return h.captchaVerify(ctx, id, answer)
}

func (h *Handler) webSecurityReportStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		w = headOnlyResponseWriter{ResponseWriter: w}
	}
	if wantsFrontendJSON(r) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotAcceptable)
		return
	}
	if h.securityStatus == nil {
		http.NotFound(w, r)
		return
	}
	status, err := h.securityStatus(r.Context(), r.PathValue("tracking_id"), r.URL.Query().Get("token"), r.Method != http.MethodHead)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h.render(w, r, http.StatusOK, "securityreportstatus", i18n.Translate(h.requestLanguage(w, r), "public.security.report_status"), status)
}

type headOnlyResponseWriter struct {
	http.ResponseWriter
}

func (w headOnlyResponseWriter) Write(body []byte) (int, error) {
	return len(body), nil
}

func securityContactFields() []map[string]any {
	return []map[string]any{
		{"name": "name", "type": "text", "required": true, "max_length": 100},
		{"name": "email", "type": "email", "required": true, "max_length": 254},
		{"name": "researcher_gpg", "type": "text", "required": false, "max_length": 16384, "max_length_when": []map[string]any{{"prefix": "https://", "max_length": 2048}}},
		{"name": "component", "type": "text", "required": true, "max_length": 255},
		{"name": "endpoint", "type": "text", "required": false, "max_length": 2048},
		{"name": "severity", "type": "select", "required": true, "max_length": nil},
		{"name": "summary", "type": "text", "required": true, "max_length": 200},
		{"name": "steps", "type": "textarea", "required": true, "max_length": 10000},
		{"name": "impact", "type": "textarea", "required": true, "max_length": 5000},
		{"name": "suggested_fix", "type": "textarea", "required": false, "max_length": 5000},
		{"name": "cve_requested", "type": "checkbox", "required": false, "max_length": nil},
		{"name": "disclosure_days", "type": "number", "required": false, "max_length": nil},
		{"name": "credit_preference", "type": "select", "required": true, "max_length": nil},
		{"name": "credit_handle", "type": "text", "required": false, "max_length": 100, "required_when": map[string]string{"field": "credit_preference", "equals": "handle"}},
		{"name": "coordinated_disclosure", "type": "checkbox", "required": true, "max_length": nil},
	}
}

func (h *Handler) publicAbuseEmail() string {
	if email := strings.TrimSpace(h.config.Server.Contact.Abuse.Email); email != "" {
		return email
	}
	return strings.TrimSpace(h.config.Server.Contact.General.Email)
}

func (h *Handler) publicAbuseEmailForRequest(r *http.Request) string {
	origin := ""
	if h.resolveOrigin != nil {
		_, origin = h.resolveOrigin(r)
	}
	if origin == "" && r != nil {
		origin = "http://" + r.Host
	}
	if strings.HasSuffix(strings.ToLower(requestHost(origin)), ".onion") {
		return strings.TrimSpace(h.config.Server.Tor.ContactEmail)
	}
	if isI2POrigin(origin) {
		return ""
	}
	return h.publicAbuseEmail()
}

func (h *Handler) generalRecipient(kind string) string {
	switch kind {
	case "privacy":
		if email := strings.TrimSpace(h.config.Server.Contact.DPO.Email); email != "" {
			return email
		}
		if email := strings.TrimSpace(h.config.Server.Contact.General.Email); email != "" {
			return email
		}
	default:
		if email := strings.TrimSpace(h.config.Server.Contact.Abuse.Email); email != "" {
			return email
		}
		if email := strings.TrimSpace(h.config.Server.Contact.General.Email); email != "" {
			return email
		}
	}
	return strings.TrimSpace(h.config.Server.Contact.Admin.Email)
}

func (h *Handler) securityRecipient(r *http.Request) string {
	_, origin := h.resolveOrigin(r)
	if h.config.Server.Tor.OnionAddress != "" && strings.Contains(strings.ToLower(origin), ".onion") && strings.TrimSpace(h.config.Server.Tor.ContactEmail) != "" {
		return strings.TrimSpace(h.config.Server.Tor.ContactEmail)
	}
	if email := strings.TrimSpace(h.config.Server.Contact.Security.Email); email != "" {
		return strings.ReplaceAll(email, "{fqdn}", requestHost(origin))
	}
	return strings.TrimSpace(h.config.Server.Contact.Admin.Email)
}

func contactFields(kind string) []map[string]any {
	fields := []map[string]any{
		{"name": "name", "type": "text", "required": true, "max_length": 100},
		{"name": "email", "type": "email", "required": true, "max_length": 254},
	}
	switch kind {
	case "abuse":
		fields = append(fields,
			map[string]any{"name": "reason", "type": "select", "required": true, "max_length": nil},
		)
	case "dmca":
		fields = append(fields,
			map[string]any{"name": "copyrighted_work", "type": "textarea", "required": true, "max_length": 2000},
			map[string]any{"name": "good_faith", "type": "checkbox", "required": true, "max_length": nil},
			map[string]any{"name": "accuracy", "type": "checkbox", "required": true, "max_length": nil},
			map[string]any{"name": "signature", "type": "text", "required": true, "max_length": 100},
		)
	case "privacy":
		fields = append(fields, map[string]any{"name": "request_kind", "type": "select", "required": true, "max_length": nil})
	}
	if kind != "privacy" {
		fields = append(fields, map[string]any{"name": "reported_url", "type": "url", "required": false, "max_length": 2048, "required_when": map[string]any{"field": "type", "in": []string{"abuse", "dmca"}}})
	}
	fields = append(fields,
		map[string]any{"name": "subject", "type": "text", "required": true, "max_length": 200},
		map[string]any{"name": "message", "type": "textarea", "required": true, "max_length": 5000},
	)
	return fields
}

func securityCreditName(in securityContactForm) string {
	switch in.CreditPreference {
	case "name":
		return strings.TrimSpace(in.Name)
	case "handle":
		return strings.TrimSpace(in.CreditHandle)
	default:
		return ""
	}
}

func fakeTrackingID() string {
	var value [8]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "sec_0000000000000000"
	}
	return "sec_" + hex.EncodeToString(value[:])
}

func randomHex(length int) (string, error) {
	value := make([]byte, length)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func contactFail(w http.ResponseWriter, api bool, code string, status int) {
	if api {
		_ = apierror.SendErrorCode(w, code)
		return
	}
	http.Error(w, http.StatusText(status), status)
}

func reviewableContact(in securityContactForm) securityContactForm {
	in.FormToken = ""
	in.ReviewToken = ""
	in.Step = ""
	in.Confirmed = false
	in.CaptchaID = ""
	in.CaptchaAnswer = ""
	return in
}

func runeLength(value string) int {
	return utf8.RuneCountInString(strings.TrimSpace(value))
}

func containsValue(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
