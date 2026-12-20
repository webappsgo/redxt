package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/redxt/src/health"
)

func TestRunStatusHealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(health.Response{Status: health.StatusHealthy, Version: "1.0.0", Mode: "production"})
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	code := RunStatus(NewHTTPClient(srv.URL, ""), &out, &errOut)
	if code != 0 {
		t.Fatalf("RunStatus() = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("Status: Healthy")) {
		t.Errorf("RunStatus() output missing status line: %s", out.String())
	}
}

func TestRunStatusUnhealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(health.Response{Status: health.StatusUnhealthy})
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	code := RunStatus(NewHTTPClient(srv.URL, ""), &out, &errOut)
	if code != 1 {
		t.Fatalf("RunStatus() = %d, want 1", code)
	}
	if errOut.Len() == 0 {
		t.Fatal("RunStatus() should explain the non-healthy result on stderr")
	}
	if !bytes.HasPrefix(errOut.Bytes(), []byte("Error: ")) {
		t.Fatalf("RunStatus() stderr = %q, want an Error: diagnostic", errOut.String())
	}
	if out.Len() != 0 {
		t.Fatalf("RunStatus() stdout = %q, want empty for a non-healthy result", out.String())
	}
}

func TestRunStatusUnreachable(t *testing.T) {
	var out, errOut bytes.Buffer
	code := RunStatus(NewHTTPClient("", ""), &out, &errOut)
	if code != 1 {
		t.Fatalf("RunStatus() = %d, want 1", code)
	}
	if errOut.Len() == 0 {
		t.Error("RunStatus() should write an error message on failure")
	}
	if !bytes.HasPrefix(errOut.Bytes(), []byte("Error: ")) {
		t.Fatalf("RunStatus() stderr = %q, want an Error: diagnostic", errOut.String())
	}
}

func TestRunStatusUsesRequestedLanguage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(health.Response{Status: health.StatusHealthy, Version: "1.0.0", Mode: "production"})
	}))
	defer server.Close()
	client := NewHTTPClient(server.URL, "")
	var out, errOut bytes.Buffer
	if code := RunStatusWithOutputPolicy(client, &out, &errOut, nil, nil, nil, "ja"); code != 0 {
		t.Fatalf("RunStatusWithOutputPolicy() = %d (stderr: %s)", code, errOut.String())
	}
	for _, want := range []string{"サーバー: " + server.URL, "状態: 正常", "バージョン: 1.0.0", "モード: production"} {
		if !bytes.Contains(out.Bytes(), []byte(want)) {
			t.Errorf("Japanese status output missing %q: %s", want, out.String())
		}
	}
}

func TestRunStatusUnhealthyUsesRequestedLanguage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(health.Response{Status: health.StatusUnhealthy})
	}))
	defer server.Close()
	var out, errOut bytes.Buffer
	if code := RunStatusWithOutputPolicy(NewHTTPClient(server.URL, ""), &out, &errOut, nil, nil, nil, "ja"); code != 1 {
		t.Fatalf("RunStatusWithOutputPolicy() = %d, want 1", code)
	}
	if !bytes.Contains(errOut.Bytes(), []byte("エラー: サーバーの状態確認結果: システムに異常があります")) {
		t.Fatalf("Japanese status error = %q", errOut.String())
	}
}
