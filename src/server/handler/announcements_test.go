package handler

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestDismissedAnnouncementCookieEscapesIDsIndividually(t *testing.T) {
	request := httptest.NewRequest("GET", "/", nil)
	request.AddCookie(&http.Cookie{Name: dismissedAnnouncementsCookie, Value: "maintenance%2Cone,x%2By"})
	got := dismissedAnnouncementValues(request)
	want := []string{"maintenance,one", "x+y"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dismissedAnnouncementValues() = %#v, want %#v", got, want)
	}
}
