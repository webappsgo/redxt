package handler

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

// maxAuditPage bounds an audit listing. A caller asking for more is
// served this many rows rather than refused, so paging stays simple and
// a single request can never ask the database for the whole trail.
const maxAuditPage = 200

// apiListOrgs lists the organizations the caller belongs to.
func (h *Handler) apiListOrgs(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	orgs, total, err := h.svc.OrgsForUserPage(r.Context(), c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, orgViews(orgs), listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

// apiCreateOrg starts a shared organization owned by the caller.
func (h *Handler) apiCreateOrg(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}

	var body struct {
		Slug        string `json:"slug"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Website     string `json:"website"`
		Location    string `json:"location"`
		Invite      string `json:"invite"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Slug = formValue(r, "slug")
		body.Name = formValue(r, "name")
		body.Description = formValue(r, "description")
		body.Website = formValue(r, "website")
		body.Location = formValue(r, "location")
		body.Invite = formValue(r, "invite")
	}

	// ByAdmin is deliberately not read from the body. It marks a
	// Server Admin path, and a Regular User naming it in a request must
	// not be able to take it.
	org, err := h.svc.CreateOrg(r.Context(), c.UserID, service.CreateOrgInput{
		Slug:        body.Slug,
		Name:        body.Name,
		Description: body.Description,
		Website:     body.Website,
		Location:    body.Location,
		InviteCode:  body.Invite,
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newOrgView(org))
}

// apiAcceptInvite joins the caller to an organization from an invite.
func (h *Handler) apiAcceptInvite(w http.ResponseWriter, r *http.Request) {
	c, ok := h.requireSession(w, r)
	if !ok {
		return
	}
	org, err := h.svc.AcceptInvite(r.Context(), c.UserID, r.PathValue("code"))
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newOrgView(org))
}

// apiOrg returns one organization the caller belongs to.
func (h *Handler) apiOrg(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	sendOK(w, map[string]any{
		"org":         newOrgView(access.Org),
		"role":        string(access.Role),
		"permissions": access.Role.Permissions(),
	})
}

// apiUpdateOrg writes an organization's profile.
func (h *Handler) apiUpdateOrg(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}

	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Website     string `json:"website"`
		Location    string `json:"location"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Name = formValue(r, "name")
		body.Description = formValue(r, "description")
		body.Website = formValue(r, "website")
		body.Location = formValue(r, "location")
	}

	// The slug is not carried in the update. It is the organization's
	// address, and changing it would break every URL and every token
	// scoped through it.
	org, err := h.svc.UpdateOrg(r.Context(), access.Org.ID, c.UserID, service.CreateOrgInput{
		Slug:        access.Org.Slug,
		Name:        body.Name,
		Description: body.Description,
		Website:     body.Website,
		Location:    body.Location,
	})
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newOrgView(org))
}

// apiDeleteOrg removes an organization.
func (h *Handler) apiDeleteOrg(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteOrg(r.Context(), access.Org.ID, c.UserID); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"deleted": true})
}

// apiOrgSettings returns the settings a member may change.
func (h *Handler) apiOrgSettings(w http.ResponseWriter, r *http.Request) {
	_, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	sendOK(w, map[string]any{
		"slug":        access.Org.Slug,
		"name":        access.Org.Name,
		"description": access.Org.Description,
		"website":     access.Org.Website,
		"location":    access.Org.Location,
		"visibility":  access.Org.Visibility,
		"personal":    access.Org.Personal,
		"can_edit":    access.Can(user.PermOrgSettings),
	})
}

// apiUpdateOrgSettings writes an organization's visibility.
func (h *Handler) apiUpdateOrgSettings(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}

	var body struct {
		Visibility string `json:"visibility"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Visibility = formValue(r, "visibility")
	}

	if err = h.svc.SetOrgVisibility(r.Context(), access.Org.ID, c.UserID, body.Visibility); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"visibility": body.Visibility})
}

// apiTransferOrg hands ownership to another member.
func (h *Handler) apiTransferOrg(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}

	var body struct {
		OwnerID int64 `json:"owner_id"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.OwnerID, _ = strconv.ParseInt(formValue(r, "owner_id"), 10, 64)
	}

	if err = h.svc.TransferOrg(r.Context(), access.Org.ID, c.UserID, body.OwnerID); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"owner_id": body.OwnerID})
}

// apiMembers lists an organization's members.
func (h *Handler) apiMembers(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	members, total, err := h.svc.MembersPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}

	out := make([]memberView, 0, len(members))
	for _, m := range members {
		out = append(out, memberView{
			UserID:   m.UserID,
			Username: m.Username,
			Role:     m.Role,
			JoinedAt: m.CreatedAt,
		})
	}
	_ = apierror.SendOKWithPagination(w, out, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

// apiSetMemberRole changes a member's role.
func (h *Handler) apiSetMemberRole(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	target, ok := pathID(r, "member_id")
	if !ok {
		notFound(w)
		return
	}

	var body struct {
		Role string `json:"role"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Role = formValue(r, "role")
	}

	if err = h.svc.SetMemberRole(r.Context(), access.Org.ID, c.UserID, target, body.Role); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"user_id": target, "role": body.Role})
}

// apiRemoveMember removes a member from an organization.
func (h *Handler) apiRemoveMember(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	target, ok := pathID(r, "member_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.RemoveMember(r.Context(), access.Org.ID, c.UserID, target); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"removed": true})
}

// apiListInvites lists an organization's outstanding invitations.
func (h *Handler) apiListInvites(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	invites, total, err := h.svc.ListInvitesPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}

	out := make([]inviteView, 0, len(invites))
	for _, inv := range invites {
		out = append(out, newInviteView(inv))
	}
	_ = apierror.SendOKWithPagination(w, out, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

// apiCreateInvite issues an invitation into an organization.
func (h *Handler) apiCreateInvite(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}

	var body struct {
		Email   string `json:"email"`
		Role    string `json:"role"`
		MaxUses int    `json:"max_uses"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.Email = formValue(r, "email")
		body.Role = formValue(r, "role")
		body.MaxUses, _ = strconv.Atoi(formValue(r, "max_uses"))
	}

	result, err := h.svc.InviteMember(r.Context(), access.Org.ID, c.UserID, service.InviteInput{
		Email:   body.Email,
		Role:    body.Role,
		MaxUses: body.MaxUses,
	})
	if err != nil {
		sendErr(w, err)
		return
	}

	// The code appears here once. Only its hash is stored, so a caller
	// that loses it must issue a new invitation.
	sendOK(w, map[string]any{
		"invite": newInviteView(result.Invite),
		"code":   result.Code,
	})
}

// apiRevokeInvite withdraws an outstanding invitation.
func (h *Handler) apiRevokeInvite(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "invite_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.RevokeInvite(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"revoked": true})
}

// apiOrgAudit reads an organization's audit trail.
func (h *Handler) apiOrgAudit(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}

	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	entries, total, err := h.svc.OrgAuditPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}

	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		out = append(out, map[string]any{
			"id":         e.ID,
			"event":      e.Event,
			"actor_type": e.ActorType,
			"actor_id":   e.ActorID,
			"target_id":  e.TargetID,
			"details":    e.Details,
			"created_at": e.CreatedAt,
		})
	}
	_ = apierror.SendOKWithPagination(w, out, listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

// apiListOrgTokens lists the tokens issued inside an organization.
func (h *Handler) apiListOrgTokens(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	page, limit, valid := domainListPage(r)
	if !valid || page-1 > int(^uint(0)>>1)/limit {
		badRequest(w)
		return
	}
	tokens, total, err := h.svc.ListOrgTokensPage(r.Context(), access.Org.ID, c.UserID, limit, (page-1)*limit)
	if err != nil {
		sendErr(w, err)
		return
	}
	_ = apierror.SendOKWithPagination(w, tokenViews(tokens), listPagination{Page: page, Limit: limit, Total: total, Pages: (total + limit - 1) / limit})
}

// apiGetOrgToken returns one organization-owned token without its secret.
func (h *Handler) apiGetOrgToken(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		notFound(w)
		return
	}
	token, err := h.svc.OrgToken(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, newTokenView(token))
}

// apiCreateOrgToken creates an organization-owned credential and returns
// its plaintext once.
func (h *Handler) apiCreateOrgToken(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	var body struct {
		Name      string `json:"name"`
		Scope     string `json:"scope"`
		ExpiresIn string `json:"expires_in"`
		ExpiresAt string `json:"expires_at"`
	}
	if _, err := bind(r, &body); err != nil {
		badRequest(w)
		return
	}
	in, err := parseOrgTokenInput(body.Name, body.Scope, body.ExpiresIn, body.ExpiresAt)
	if err != nil {
		sendErr(w, err)
		return
	}
	issued, err := h.svc.IssueOrgToken(r.Context(), access.Org.ID, c.UserID, in)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	sendOK(w, map[string]any{
		"id": issued.Token.ID, "name": issued.Token.Name, "prefix": issued.Token.Prefix,
		"scope": issued.Token.Scope, "created_at": issued.Token.CreatedAt,
		"expires_at": issued.Token.ExpiresAt, "status": "active", "token": issued.Secret,
	})
}

// webOrgTokensPage lists organization-owned tokens and offers the create
// form to credential managers.
func (h *Handler) webOrgTokensPage(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiListOrgTokens(w, r)
		return
	}
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if !access.Can(user.PermTokensManage) {
		h.orgError(w, r, access, service.ErrForbidden)
		return
	}
	data, err := h.orgPageData(w, r, c, access)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	data.TokensOnly = true
	h.render(w, r, http.StatusOK, "org", access.Org.Name+" tokens", data)
}

// webCreateOrgToken creates an organization token and displays its
// plaintext only in the immediate response page.
func (h *Handler) webCreateOrgToken(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiCreateOrgToken(w, r)
		return
	}
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	if err := parseForm(r); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	in, err := parseOrgTokenInput(formValue(r, "name"), formValue(r, "scope"), formValue(r, "expires_in"), formValue(r, "expires_at"))
	if err == nil {
		var issued service.IssuedToken
		issued, err = h.svc.IssueOrgToken(r.Context(), access.Org.ID, c.UserID, in)
		if err == nil {
			w.Header().Set("Cache-Control", "no-store")
			h.render(w, r, http.StatusCreated, "secret", i18n.Translate(h.requestLanguage(w, r), "tokens.created_title"), secretData{
				Secret: issued.Secret, ExtraTitle: i18n.Translate(h.requestLanguage(w, r), "tokens.one_time"),
				LinkURL: "/orgs/" + access.Org.Slug + "/tokens", LinkText: i18n.Translate(h.requestLanguage(w, r), "tokens.title"),
			})
			return
		}
	}
	h.renderErr(w, r, "message", "Organization token", messageData{
		LinkURL: "/orgs/" + access.Org.Slug + "/tokens", LinkText: i18n.Translate(h.requestLanguage(w, r), "tokens.title"),
	}, err)
}

// webRotateOrgToken rotates one organization-owned token and displays
// the replacement secret only once.
func (h *Handler) webRotateOrgToken(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRotateOrgToken(w, r)
		return
	}
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		notFound(w)
		return
	}
	issued, err := h.svc.RotateOrgToken(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		h.orgError(w, r, access, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, r, http.StatusOK, "secret", i18n.Translate(h.requestLanguage(w, r), "tokens.created_title"), secretData{
		Secret: issued.Secret, LinkURL: "/orgs/" + access.Org.Slug + "/tokens", LinkText: "Back to organization tokens",
	})
}

// webRevokeOrgToken revokes one organization-owned token.
func (h *Handler) webRevokeOrgToken(w http.ResponseWriter, r *http.Request) {
	if wantsFrontendJSON(r) {
		h.apiRevokeOrgToken(w, r)
		return
	}
	c, access, ok := h.webOrg(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.RevokeOrgToken(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		h.orgError(w, r, access, err)
		return
	}
	redirect(w, r, "/orgs/"+access.Org.Slug+"/tokens")
}

func parseOrgTokenInput(name, scope, expiresIn, expiresAt string) (service.OrgTokenInput, error) {
	in := service.OrgTokenInput{Name: strings.TrimSpace(name), Scope: strings.TrimSpace(scope)}
	expiresIn = strings.TrimSpace(expiresIn)
	expiresAt = strings.TrimSpace(expiresAt)
	if expiresIn == "custom" {
		if expiresAt == "" {
			return in, service.ErrValidation
		}
		parsed, err := time.Parse(time.RFC3339, expiresAt)
		if err != nil || parsed.IsZero() {
			return in, service.ErrValidation
		}
		_, offset := parsed.Zone()
		if offset != 0 {
			return in, service.ErrValidation
		}
		in.ExpiresAt = parsed.UTC()
		in.Custom = true
		return in, nil
	}
	if expiresAt != "" {
		return in, service.ErrValidation
	}
	switch expiresIn {
	case "":
	case "7d":
		in.ExpiresIn = 7 * 24 * time.Hour
	case "1m":
		in.ExpiresIn = 30 * 24 * time.Hour
	case "6m":
		in.ExpiresIn = 180 * 24 * time.Hour
	case "1y":
		in.ExpiresIn = 365 * 24 * time.Hour
	default:
		return in, service.ErrValidation
	}
	return in, nil
}

// apiRotateOrgToken replaces an organization's token secret and returns
// the new value once.
func (h *Handler) apiRotateOrgToken(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		notFound(w)
		return
	}
	issued, err := h.svc.RotateOrgToken(r.Context(), access.Org.ID, c.UserID, id)
	if err != nil {
		sendErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendOK(w, map[string]any{"token": newTokenView(issued.Token), "secret": issued.Secret})
}

// apiRevokeOrgToken revokes a token issued inside an organization.
func (h *Handler) apiRevokeOrgToken(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	id, ok := pathID(r, "token_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.RevokeOrgToken(r.Context(), access.Org.ID, c.UserID, id); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"revoked": true})
}

// apiGrantZone gives a member access to a single zone.
func (h *Handler) apiGrantZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}

	var body struct {
		MemberID   int64  `json:"member_id"`
		Permission string `json:"permission"`
	}
	form, err := bind(r, &body)
	if err != nil {
		badRequest(w)
		return
	}
	if form {
		body.MemberID, _ = strconv.ParseInt(formValue(r, "member_id"), 10, 64)
		body.Permission = formValue(r, "permission")
	}

	err = h.svc.GrantZone(r.Context(), access.Org.ID, c.UserID, body.MemberID, zoneID, body.Permission)
	if err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{
		"zone_id":    zoneID,
		"member_id":  body.MemberID,
		"permission": body.Permission,
	})
}

// apiRevokeZone withdraws a member's access to a single zone.
func (h *Handler) apiRevokeZone(w http.ResponseWriter, r *http.Request) {
	c, access, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	zoneID, ok := pathID(r, "zone_id")
	if !ok {
		notFound(w)
		return
	}
	target, ok := pathID(r, "member_id")
	if !ok {
		notFound(w)
		return
	}
	if err := h.svc.RevokeZone(r.Context(), access.Org.ID, c.UserID, target, zoneID); err != nil {
		sendErr(w, err)
		return
	}
	sendOK(w, map[string]any{"revoked": true})
}
