package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPClientGetSendsIdentityHeaders(t *testing.T) {
	var gotUA, gotAuth, gotLanguage string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotAuth = r.Header.Get("Authorization")
		gotLanguage = r.Header.Get("Accept-Language")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	client := NewHTTPClient(srv.URL, "adm_0123456789abcdefghijklmnopqrstuv")
	client.Language = "ja"
	var out map[string]any
	if _, err := client.Get("/ping", &out); err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if gotUA != UserAgent() {
		t.Errorf("User-Agent = %q, want %q", gotUA, UserAgent())
	}
	if gotLanguage != "ja" {
		t.Errorf("Accept-Language = %q, want ja", gotLanguage)
	}
	if gotAuth != "Bearer adm_0123456789abcdefghijklmnopqrstuv" {
		t.Errorf("Authorization = %q, want owner-prefixed agent token", gotAuth)
	}
	if out["ok"] != true {
		t.Errorf("decoded body = %v, want ok:true", out)
	}
}

func TestHTTPClientNoServerConfigured(t *testing.T) {
	client := NewHTTPClient("", "")
	if _, err := client.Get("/ping", nil); err == nil {
		t.Fatal("Get() expected error when no server is configured")
	}
}

func TestHTTPClientTrimsTrailingSlash(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	client := NewHTTPClient(srv.URL+"/", "")
	var out map[string]any
	if _, err := client.Get("/ping", &out); err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if gotPath != "/ping" {
		t.Errorf("request path = %q, want /ping (no double slash)", gotPath)
	}
}

func TestHTTPClientLanguageHeaderOnPostAndContextGet(t *testing.T) {
	var languages []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		languages = append(languages, r.Header.Get("Accept-Language"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	client := NewHTTPClient(srv.URL, "token")
	client.Language = "fr"
	if _, err := client.GetContext(context.Background(), "/context", nil); err != nil {
		t.Fatalf("GetContext() error: %v", err)
	}
	if _, err := client.PostJSON(context.Background(), "/post", map[string]bool{"ok": true}, nil); err != nil {
		t.Fatalf("PostJSON() error: %v", err)
	}
	if len(languages) != 2 || languages[0] != "fr" || languages[1] != "fr" {
		t.Fatalf("Accept-Language headers = %v, want [fr fr]", languages)
	}
}
