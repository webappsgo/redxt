package notificationws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/webappsgo/redxt/src/server/model"
)

type memoryStore struct {
	mu    sync.Mutex
	items map[int64][]model.Notification
}

func newMemoryStore() *memoryStore {
	return &memoryStore{items: make(map[int64][]model.Notification)}
}

func (s *memoryStore) ListNotifications(_ context.Context, _ string, ownerID int64, unreadOnly bool) ([]model.Notification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	items := append([]model.Notification(nil), s.items[ownerID]...)
	if unreadOnly {
		filtered := items[:0]
		for _, item := range items {
			if item.Unread() {
				filtered = append(filtered, item)
			}
		}
		items = filtered
	}
	return items, nil
}

func (s *memoryStore) UnreadNotificationCount(_ context.Context, _ string, ownerID int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, item := range s.items[ownerID] {
		if item.Unread() {
			count++
		}
	}
	return count, nil
}

func (s *memoryStore) MarkNotificationRead(_ context.Context, _ string, ownerID int64, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.items[ownerID] {
		if s.items[ownerID][i].ID == id {
			s.items[ownerID][i].ReadAt = time.Now()
			return nil
		}
	}
	return errors.New("notification not found")
}

func (s *memoryStore) MarkAllNotificationsRead(_ context.Context, _ string, ownerID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.items[ownerID] {
		s.items[ownerID][i].ReadAt = time.Now()
	}
	return nil
}

func TestWebSocketSendsUnreadAndNewNotificationsAndHandlesReadAll(t *testing.T) {
	store := newMemoryStore()
	store.items[7] = []model.Notification{{ID: "existing", OwnerID: 7, Level: "info", Title: "Existing", CreatedAt: time.Now()}}
	conn, shutdown := dialNotificationSocket(t, NewManager(), store, 7)
	defer shutdown()
	assertServerMessage(t, conn, "unread_count", 1, "")

	if err := conn.Write(context.Background(), websocket.MessageText, []byte(`{"type":"read_all"}`)); err != nil {
		t.Fatalf("send read_all: %v", err)
	}
	assertServerMessage(t, conn, "unread_count", 0, "")

	store.mu.Lock()
	store.items[7] = append(store.items[7], model.Notification{
		ID: "new", OwnerID: 7, Level: "warning", Title: "New event", Body: "Details", Link: "/users/settings", CreatedAt: time.Now().UTC(),
	})
	store.mu.Unlock()
	message := assertServerMessage(t, conn, "notification", -1, "new")
	if message.Link != "/users/settings" {
		t.Fatalf("notification frame link = %q, want same-origin path", message.Link)
	}
	assertServerMessage(t, conn, "unread_count", 1, "")
}

func TestWebSocketRejectsMalformedClientMessages(t *testing.T) {
	conn, shutdown := dialNotificationSocket(t, NewManager(), newMemoryStore(), 3)
	defer shutdown()
	assertServerMessage(t, conn, "unread_count", 0, "")
	if err := conn.Write(context.Background(), websocket.MessageText, []byte(`{"type":"subscribe","user_id":4}`)); err != nil {
		t.Fatalf("send malformed message: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _, err := conn.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("close status = %v, want policy violation (1008): %v", websocket.CloseStatus(err), err)
	}
}

func TestWebSocketCapsConnectionsPerAccount(t *testing.T) {
	manager := NewManager()
	store := newMemoryStore()
	connections := make([]*websocket.Conn, 0, maxConnectionsPerAccount+1)
	shutdowns := make([]func(), 0, maxConnectionsPerAccount+1)
	for i := 0; i <= maxConnectionsPerAccount; i++ {
		conn, shutdown := dialNotificationSocket(t, manager, store, 11)
		connections = append(connections, conn)
		shutdowns = append(shutdowns, shutdown)
		if got := assertServerMessage(t, conn, "unread_count", 0, ""); got.Type != "unread_count" {
			t.Fatalf("connection %d did not receive its initial unread count", i+1)
		}
	}
	defer func() {
		for _, shutdown := range shutdowns {
			shutdown()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _, err := connections[0].Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
		t.Fatalf("oldest connection close status = %v, want try again later (1013): %v", websocket.CloseStatus(err), err)
	}
}

func TestOriginMatchesRequiresExactPublicOrigin(t *testing.T) {
	testCases := []struct {
		name   string
		origin string
		want   bool
	}{
		{name: "same origin", origin: "https://example.test", want: true},
		{name: "different host", origin: "https://attacker.test"},
		{name: "different scheme", origin: "http://example.test"},
		{name: "missing origin"},
		{name: "null origin", origin: "null"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.test/ws", nil)
			if testCase.origin != "" {
				req.Header.Set("Origin", testCase.origin)
			}
			if got := OriginMatches(req, "https://example.test"); got != testCase.want {
				t.Fatalf("OriginMatches(%q) = %t, want %t", testCase.origin, got, testCase.want)
			}
		})
	}
}

type testServerMessage struct {
	Type      string    `json:"type"`
	ID        string    `json:"id"`
	Count     *int      `json:"count"`
	Level     string    `json:"level"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	Link      string    `json:"link"`
	CreatedAt time.Time `json:"created_at"`
}

func dialNotificationSocket(t *testing.T, manager *Manager, store Store, ownerID int64) (*websocket.Conn, func()) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		manager.Serve(w, r, store, "user", ownerID)
	}))
	address := "ws" + strings.TrimPrefix(server.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, _, err := websocket.Dial(ctx, address, nil)
	cancel()
	if err != nil {
		server.Close()
		t.Fatalf("dial notification WebSocket: %v", err)
	}
	return conn, func() {
		_ = conn.Close(websocket.StatusNormalClosure, "test complete")
		server.Close()
	}
}

func assertServerMessage(t *testing.T, conn *websocket.Conn, wantType string, wantCount int, wantID string) testServerMessage {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read WebSocket message: %v", err)
	}
	var message testServerMessage
	if err := json.Unmarshal(data, &message); err != nil {
		t.Fatalf("decode WebSocket message %s: %v", data, err)
	}
	if message.Type != wantType || (wantCount >= 0 && (message.Count == nil || *message.Count != wantCount)) || (wantID != "" && message.ID != wantID) {
		t.Fatalf("WebSocket message = %+v, want type=%q count=%d id=%q", message, wantType, wantCount, wantID)
	}
	return message
}
