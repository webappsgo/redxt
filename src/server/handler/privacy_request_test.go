package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/service"
)

func TestPrivacyRequestAPIConsumesFreshProofAndScopesStatus(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "privacy-export-api")
	account, session, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatalf("ResolveSession: %v", err)
	}
	path := ts.base + "/users/data/export"
	response := ts.do(t, http.MethodPost, path, nil, cookie)
	if response.Code != http.StatusUnauthorized || response.Body.String() == "" || !containsReauthRequired(response.Body.String()) {
		t.Fatalf("export without proof = %d %s", response.Code, response.Body.String())
	}

	issuePrivacyProof(t, ts, account.ID, session.ID)
	response = ts.do(t, http.MethodPost, path, nil, cookie)
	if response.Code != http.StatusAccepted {
		t.Fatalf("export request = %d %s", response.Code, response.Body.String())
	}
	var accepted struct {
		OK   bool `json:"ok"`
		Data struct {
			RequestID string `json:"request_id"`
			StatusURL string `json:"status_url"`
			Status    string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &accepted); err != nil || !accepted.OK || accepted.Data.RequestID == "" || accepted.Data.Status != "queued" || accepted.Data.StatusURL != ts.base+"/users/data/requests/"+accepted.Data.RequestID {
		t.Fatalf("export accepted body = %+v, error %v", accepted, err)
	}

	issuePrivacyProof(t, ts, account.ID, session.ID)
	duplicate := ts.do(t, http.MethodPost, path, nil, cookie)
	var duplicateBody struct {
		Data struct {
			RequestID string `json:"request_id"`
		} `json:"data"`
	}
	if duplicate.Code != http.StatusAccepted || json.Unmarshal(duplicate.Body.Bytes(), &duplicateBody) != nil || duplicateBody.Data.RequestID != accepted.Data.RequestID {
		t.Fatalf("duplicate export request = %d %s", duplicate.Code, duplicate.Body.String())
	}

	statusPath := accepted.Data.StatusURL
	status := ts.do(t, http.MethodGet, statusPath, nil, cookie)
	if status.Code != http.StatusOK || !containsStatus(status.Body.String(), "queued") {
		t.Fatalf("request status = %d %s", status.Code, status.Body.String())
	}
	otherCookie := ts.account(t, "privacy-export-other")
	other := ts.do(t, http.MethodGet, statusPath, nil, otherCookie)
	if other.Code != http.StatusNotFound {
		t.Fatalf("other account request status = %d %s", other.Code, other.Body.String())
	}
}

func TestPrivacyExportDownloadRequiresOwnedReadyRequest(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "privacy-export-download")
	account, session, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatalf("ResolveSession: %v", err)
	}
	issuePrivacyProof(t, ts, account.ID, session.ID)
	accepted := ts.do(t, http.MethodPost, ts.base+"/users/data/export", nil, cookie)
	if accepted.Code != http.StatusAccepted {
		t.Fatalf("request export = %d %s", accepted.Code, accepted.Body.String())
	}
	var result struct {
		Data struct {
			RequestID string `json:"request_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(accepted.Body.Bytes(), &result); err != nil || result.Data.RequestID == "" {
		t.Fatalf("decode accepted export = %+v, error %v", result, err)
	}
	if processed, err := ts.svc.ProcessPrivacyExport(context.Background(), "handler-test-worker"); err != nil || !processed {
		t.Fatalf("ProcessPrivacyExport = %t, error %v", processed, err)
	}
	path := ts.base + "/users/data/export/" + result.Data.RequestID
	downloaded := ts.do(t, http.MethodGet, path, nil, cookie)
	if downloaded.Code != http.StatusOK || downloaded.Header().Get("Cache-Control") != "no-store" || !strings.Contains(downloaded.Body.String(), account.Email) {
		t.Fatalf("owned export download = %d %s", downloaded.Code, downloaded.Body.String())
	}
	if downloaded.Header().Get("Content-Disposition") != `attachment; filename="redxt-data-export.json"` {
		t.Fatalf("Content-Disposition = %q", downloaded.Header().Get("Content-Disposition"))
	}
	otherCookie := ts.account(t, "privacy-export-downloader")
	other := ts.do(t, http.MethodGet, path, nil, otherCookie)
	if other.Code != http.StatusNotFound {
		t.Fatalf("other account download = %d %s", other.Code, other.Body.String())
	}
}

func TestPrivacyDeletionAPIRequiresConfirmationAndReturnsCapabilityOnce(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "privacy-delete-api")
	account, session, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatalf("ResolveSession: %v", err)
	}
	path := ts.base + "/users/data/delete"
	missingConfirm := privacyJSONRequest(ts, http.MethodPost, path, `{"confirm":false}`, cookie)
	if missingConfirm.Code != http.StatusBadRequest {
		t.Fatalf("delete without confirmation = %d %s", missingConfirm.Code, missingConfirm.Body.String())
	}
	issuePrivacyProof(t, ts, account.ID, session.ID)
	response := privacyJSONRequest(ts, http.MethodPost, path, `{"confirm":true}`, cookie)
	if response.Code != http.StatusAccepted {
		t.Fatalf("delete request = %d %s", response.Code, response.Body.String())
	}
	var first struct {
		Data struct {
			RequestID        string `json:"request_id"`
			StatusCapability string `json:"status_capability"`
			StatusURL        string `json:"status_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &first); err != nil || first.Data.RequestID == "" || len(first.Data.StatusCapability) != 43 || first.Data.StatusURL != "/users/data/requests/"+first.Data.RequestID+"/status" {
		t.Fatalf("delete response = %+v, error %v", first, err)
	}
	issuePrivacyProof(t, ts, account.ID, session.ID)
	duplicate := privacyJSONRequest(ts, http.MethodPost, path, `{"confirm":true}`, cookie)
	var second struct {
		Data struct {
			RequestID        string `json:"request_id"`
			StatusCapability string `json:"status_capability"`
		} `json:"data"`
	}
	if duplicate.Code != http.StatusAccepted || json.Unmarshal(duplicate.Body.Bytes(), &second) != nil || second.Data.RequestID != first.Data.RequestID || second.Data.StatusCapability != "" {
		t.Fatalf("duplicate delete request = %d %s", duplicate.Code, duplicate.Body.String())
	}
	page := ts.do(t, http.MethodGet, first.Data.StatusURL, nil)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || page.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(page.Body.String(), `name="capability"`) {
		t.Fatalf("status capability page = %d %s", page.Code, page.Body.String())
	}
	if _, err := ts.db.Exec(`UPDATE privacy_requests SET available_at = ? WHERE id = ?`, time.Now().Add(-time.Second).Unix(), first.Data.RequestID); err != nil {
		t.Fatal(err)
	}
	if processed, err := ts.svc.ProcessPrivacyDeletion(context.Background(), "handler-delete-worker"); err != nil || !processed {
		t.Fatalf("ProcessPrivacyDeletion = %t, error %v", processed, err)
	}
	consumed := ts.do(t, http.MethodPost, first.Data.StatusURL, url.Values{"capability": {first.Data.StatusCapability}})
	if consumed.Code != http.StatusOK || !strings.Contains(consumed.Body.String(), "finished with status: completed") || strings.Contains(consumed.Body.String(), first.Data.StatusCapability) {
		t.Fatalf("consume status capability = %d %s", consumed.Code, consumed.Body.String())
	}
	replay := ts.do(t, http.MethodPost, first.Data.StatusURL, url.Values{"capability": {first.Data.StatusCapability}})
	if replay.Code != http.StatusOK || !strings.Contains(replay.Body.String(), "invalid, expired, or already used") {
		t.Fatalf("replayed capability result = %d %s", replay.Code, replay.Body.String())
	}
}

func TestPrivacyDeletionAPICancelsOnlyWithFreshProof(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "privacy-cancel-api")
	account, session, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatalf("ResolveSession: %v", err)
	}
	requestPath := ts.base + "/users/data/delete"
	issuePrivacyProof(t, ts, account.ID, session.ID)
	queued := privacyJSONRequest(ts, http.MethodPost, requestPath, `{"confirm":true}`, cookie)
	var accepted struct {
		Data struct {
			RequestID string `json:"request_id"`
		} `json:"data"`
	}
	if queued.Code != http.StatusAccepted || json.Unmarshal(queued.Body.Bytes(), &accepted) != nil || accepted.Data.RequestID == "" {
		t.Fatalf("queue deletion = %d %s", queued.Code, queued.Body.String())
	}
	cancelPath := ts.base + "/users/data/delete/" + accepted.Data.RequestID + "/cancel"
	withoutProof := privacyJSONRequest(ts, http.MethodPost, cancelPath, "{}", cookie)
	if withoutProof.Code != http.StatusUnauthorized || !containsReauthRequired(withoutProof.Body.String()) {
		t.Fatalf("cancel without proof = %d %s", withoutProof.Code, withoutProof.Body.String())
	}
	issuePrivacyProof(t, ts, account.ID, session.ID)
	cancelled := privacyJSONRequest(ts, http.MethodPost, cancelPath, "{}", cookie)
	if cancelled.Code != http.StatusOK || !containsStatus(cancelled.Body.String(), "cancelled") {
		t.Fatalf("cancel deletion = %d %s", cancelled.Code, cancelled.Body.String())
	}
}

func TestPrivacyDeletionAPIRequiresOrganizationOwnershipTransfer(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "privacy-org-owner")
	account, session, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatalf("ResolveSession: %v", err)
	}
	if _, err := ts.svc.CreateOrg(context.Background(), account.ID, service.CreateOrgInput{Slug: "owned-team", Name: "Owned Team"}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	path := ts.base + "/users/data/delete"
	withoutProof := privacyJSONRequest(ts, http.MethodPost, path, `{"confirm":true}`, cookie)
	if withoutProof.Code != http.StatusUnauthorized || !containsReauthRequired(withoutProof.Body.String()) {
		t.Fatalf("owned-account deletion without proof = %d %s", withoutProof.Code, withoutProof.Body.String())
	}
	issuePrivacyProof(t, ts, account.ID, session.ID)
	response := privacyJSONRequest(ts, http.MethodPost, path, `{"confirm":true}`, cookie)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "ORG_OWNERSHIP_TRANSFER_REQUIRED") || !strings.Contains(response.Body.String(), "owned-team") {
		t.Fatalf("delete with owned organization = %d %s", response.Code, response.Body.String())
	}
}

func privacyJSONRequest(ts *testServer, method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	return response
}

func issuePrivacyProof(t *testing.T, ts *testServer, userID, sessionID int64) {
	t.Helper()
	binding := "session:" + strconv.FormatInt(sessionID, 10)
	if _, err := ts.svc.Reauthenticate(context.Background(), userID, binding, "Correct-Horse9-Battery", "", "", ""); err != nil {
		t.Fatalf("Reauthenticate: %v", err)
	}
}

func containsReauthRequired(body string) bool {
	return strings.Contains(body, "REAUTHENTICATION_REQUIRED")
}

func containsStatus(body, status string) bool {
	return strings.Contains(body, `"status": "`+status+`"`)
}
