package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTokenViewHEADDoesNotConsumePendingSecret(t *testing.T) {
	h := &Handler{tokenViews: make(map[int64]tokenViewSecret)}
	issued := httptest.NewRecorder()
	h.setTokenView(issued, httptest.NewRequest(http.MethodPost, "/users/tokens", nil), 7, 11, "usr_one-time-secret")
	cookies := issued.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != tokenViewCookieName {
		t.Fatalf("token view cookies = %#v", cookies)
	}

	headRequest := httptest.NewRequest(http.MethodHead, "/users/tokens", nil)
	headRequest.AddCookie(cookies[0])
	headResponse := httptest.NewRecorder()
	if secret := h.takeTokenView(headResponse, headRequest, 7); secret != "usr_one-time-secret" {
		t.Fatalf("HEAD representation secret = %q, want the pending secret for matching GET metadata", secret)
	}
	if got := headResponse.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("HEAD Cache-Control = %q, want no-store", got)
	}
	if len(headResponse.Result().Cookies()) != 0 {
		t.Errorf("HEAD changed token view cookies: %#v", headResponse.Result().Cookies())
	}

	getRequest := httptest.NewRequest(http.MethodGet, "/users/tokens", nil)
	getRequest.AddCookie(cookies[0])
	getResponse := httptest.NewRecorder()
	if secret := h.takeTokenView(getResponse, getRequest, 7); secret != "usr_one-time-secret" {
		t.Fatalf("GET token secret = %q, want pending one-time secret", secret)
	}
}

func TestUserAgentTokenViewHEADDoesNotConsumePendingSecret(t *testing.T) {
	h := &Handler{}
	issued := httptest.NewRecorder()
	h.setUserAgentTokenView(issued, httptest.NewRequest(http.MethodPost, "/users/agents", nil), 7, 11, "agt_one-time-secret")
	cookies := issued.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != userAgentTokenViewCookieName {
		t.Fatalf("agent token view cookies = %#v", cookies)
	}

	headRequest := httptest.NewRequest(http.MethodHead, "/users/agents/agent_1", nil)
	headRequest.AddCookie(cookies[0])
	headResponse := httptest.NewRecorder()
	if secret := h.takeUserAgentTokenView(headResponse, headRequest, 7); secret != "agt_one-time-secret" {
		t.Fatalf("HEAD representation secret = %q, want the pending secret for matching GET metadata", secret)
	}
	if got := headResponse.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("HEAD Cache-Control = %q, want no-store", got)
	}
	if len(headResponse.Result().Cookies()) != 0 {
		t.Errorf("HEAD changed agent token view cookies: %#v", headResponse.Result().Cookies())
	}

	getRequest := httptest.NewRequest(http.MethodGet, "/users/agents/agent_1", nil)
	getRequest.AddCookie(cookies[0])
	getResponse := httptest.NewRecorder()
	if secret := h.takeUserAgentTokenView(getResponse, getRequest, 7); secret != "agt_one-time-secret" {
		t.Fatalf("GET agent token secret = %q, want pending one-time secret", secret)
	}
}
