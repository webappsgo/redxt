package domain

import (
	"reflect"
	"testing"
)

func TestNormalizeDomainEntry(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{" https://MyApp.com:8443/path?q=1#section ", "myapp.com"},
		{"http://myapp.com.", "myapp.com"},
		{"myapp.com:8080", "myapp.com"},
		{"ftp://myapp.com/path", ""},
		{"https://user@myapp.com/path", ""},
		{"user@myapp.com", ""},
		{"", ""},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			if got := NormalizeDomainEntry(test.input); got != test.want {
				t.Fatalf("NormalizeDomainEntry(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestNormalizeListCollapsesCleanedDuplicates(t *testing.T) {
	got := NormalizeList("https://MyApp.com/path,myapp.com.,ftp://bad.example,api.example.com:8443")
	want := []string{"myapp.com", "api.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeList() = %#v, want %#v", got, want)
	}
}

func TestNormalizeListWithChangesReportsEachChangedEntry(t *testing.T) {
	got, changed := NormalizeListWithChanges("https://MyApp.com/path,myapp.com.,api.example.com:8443,plain.example")
	want := []string{"myapp.com", "api.example.com", "plain.example"}
	wantChanged := []string{"https://MyApp.com/path", "myapp.com.", "api.example.com:8443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeListWithChanges() entries = %#v, want %#v", got, want)
	}
	if !reflect.DeepEqual(changed, wantChanged) {
		t.Fatalf("NormalizeListWithChanges() changed = %#v, want %#v", changed, wantChanged)
	}
}
