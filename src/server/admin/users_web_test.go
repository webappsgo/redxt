package admin

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

func TestAdminUsersPageCreatesAndListsPendingAccount(t *testing.T) {
	h, adminService, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	h.config.Server.Users.Enabled = true
	h.config.Server.Users.Registration.Mode = "open"
	regularUsers, err := service.New(service.Options{Store: store.New(adminService.store.db), Config: h.config})
	if err != nil {
		t.Fatal(err)
	}
	h.regularUsers = regularUsers
	h.publicURLs = nil
	session := createAdmin(t, adminService, setupToken)
	mux := h.Web()
	path := h.config.AdminBasePath() + "/users"
	request := func(method string, target string, body *url.Values) *httptest.ResponseRecorder {
		var reader *strings.Reader
		if body == nil {
			reader = strings.NewReader("")
		} else {
			reader = strings.NewReader(body.Encode())
		}
		req := httptest.NewRequest(method, target, reader)
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		if body != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, req)
		return response
	}
	if page := request(http.MethodGet, path, nil); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="`+path+`"`) || !strings.Contains(page.Body.String(), `href="`+path+`"`) || !strings.Contains(page.Body.String(), "No user accounts exist.") {
		t.Fatalf("GET users page = %d: %s", page.Code, page.Body.String())
	}
	localizedRequest := httptest.NewRequest(http.MethodGet, path, nil)
	localizedRequest.Header.Set("Accept-Language", "de")
	localizedRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	localizedPage := httptest.NewRecorder()
	mux.ServeHTTP(localizedPage, localizedRequest)
	if localizedPage.Code != http.StatusOK || !strings.Contains(localizedPage.Body.String(), "Benutzer") || !strings.Contains(localizedPage.Body.String(), "Benutzername") || !strings.Contains(localizedPage.Body.String(), "Konten (0)") || strings.Contains(localizedPage.Body.String(), "Manage regular user accounts.") {
		t.Fatalf("German users page = %d: %s", localizedPage.Code, localizedPage.Body.String())
	}
	form := url.Values{"username": {"managed-user"}, "email": {"managed@example.test"}, "role": {"user"}}
	if response := request(http.MethodPost, path, &form); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("create without public origin = %d, want 503: %s", response.Code, response.Body.String())
	}
	count, err := regularUsers.Store().CountUsers(context.Background())
	if err != nil || count != 0 {
		t.Fatalf("user count after origin refusal = %d, %v; want 0", count, err)
	}
	h.config.Server.PublicOrigin = "https://accounts.example.test"
	h.config.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	h.config.Server.Notifications.Email.SMTP.Port = 1
	h.config.Server.Notifications.Email.SMTP.TLS = "none"
	created := request(http.MethodPost, path, &form)
	if created.Code != http.StatusCreated || created.Header().Get("Cache-Control") != "no-store" || !strings.Contains(created.Body.String(), "https://accounts.example.test/server/auth/activate/") {
		t.Fatalf("create user page = %d headers=%v body=%s", created.Code, created.Header(), created.Body.String())
	}
	if strings.Contains(created.Body.String(), "managed@example.test") || !strings.Contains(created.Body.String(), "m******@example.test") {
		t.Fatalf("user page did not mask email address: %s", created.Body.String())
	}
	if page := request(http.MethodGet, path, nil); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Pending activation") || !strings.Contains(page.Body.String(), "m******@example.test") {
		t.Fatalf("user list page = %d: %s", page.Code, page.Body.String())
	}
}

func TestAdminUsersPageSendsActivationEmailWhenSMTPAcceptsMessage(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	message := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		_, _ = fmt.Fprintln(conn, "220 test SMTP")
		var body strings.Builder
		inData := false
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			command := strings.TrimSpace(line)
			if inData {
				if command == "." {
					message <- body.String()
					inData = false
					_, _ = fmt.Fprintln(conn, "250 message accepted")
					continue
				}
				body.WriteString(line)
				continue
			}
			switch {
			case strings.HasPrefix(strings.ToUpper(command), "DATA"):
				inData = true
				_, _ = fmt.Fprintln(conn, "354 send message")
			case strings.HasPrefix(strings.ToUpper(command), "QUIT"):
				_, _ = fmt.Fprintln(conn, "221 bye")
				return
			default:
				_, _ = fmt.Fprintln(conn, "250 ok")
			}
		}
	}()

	h, adminService, setupToken := newTestHandler(t, nil)
	h.config.Server.Users.Enabled = true
	h.config.Server.Users.Registration.Mode = "open"
	h.config.Server.PublicOrigin = "https://accounts.example.test"
	regularUsers, err := service.New(service.Options{Store: store.New(adminService.store.db), Config: h.config})
	if err != nil {
		t.Fatal(err)
	}
	h.regularUsers = regularUsers
	h.config.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	h.config.Server.Notifications.Email.SMTP.Port = listener.Addr().(*net.TCPAddr).Port
	h.config.Server.Notifications.Email.SMTP.TLS = "none"
	h.config.SetSMTPRuntime("127.0.0.1", listener.Addr().(*net.TCPAddr).Port, true)
	h.config.Server.Notifications.Email.From.Email = "no-reply@accounts.example.test"
	session := createAdmin(t, adminService, setupToken)
	form := url.Values{"username": {"mail-user"}, "email": {"mail-user@example.test"}, "role": {"user"}}
	request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/users", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), "Activation email sent") || strings.Contains(response.Body.String(), "/activate/") {
		t.Fatalf("create with SMTP = %d: %s", response.Code, response.Body.String())
	}
	select {
	case received := <-message:
		if !strings.Contains(received, "mail-user@example.test") || !strings.Contains(received, "https://accounts.example.test/server/auth/activate/") {
			t.Fatalf("activation email did not include expected recipient and link: %s", received)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SMTP server did not receive the activation message")
	}
}
