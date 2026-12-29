package notificationws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/webappsgo/redxt/src/server/model"
)

const (
	maxConnectionsPerAccount = 5
	maxFrameSize             = 64 << 10
	pollInterval             = time.Second
	pingInterval             = 25 * time.Second
	pongTimeout              = 60 * time.Second
	writeTimeout             = 5 * time.Second
)

// Store is the owner-scoped notification API needed by one WebSocket.
type Store interface {
	ListNotifications(context.Context, string, int64, bool) ([]model.Notification, error)
	UnreadNotificationCount(context.Context, string, int64) (int, error)
	MarkNotificationRead(context.Context, string, int64, string) error
	MarkAllNotificationsRead(context.Context, string, int64) error
}

// Manager enforces the per-account concurrent connection cap.
type Manager struct {
	mu          sync.Mutex
	connections map[string][]*websocket.Conn
}

// NewManager returns an empty WebSocket connection manager.
func NewManager() *Manager {
	return &Manager{connections: make(map[string][]*websocket.Conn)}
}

// Serve upgrades one authenticated account connection and runs the bounded
// notification protocol until the client or request closes it.
func (m *Manager) Serve(w http.ResponseWriter, r *http.Request, store Store, ownerType string, ownerID int64) {
	if m == nil || store == nil || ownerID < 1 || (ownerType != "admin" && ownerType != "user") {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	conn.SetReadLimit(maxFrameSize)
	key := ownerType + ":" + strconv.FormatInt(ownerID, 10)
	if evicted := m.add(key, conn); evicted != nil {
		go func() {
			_ = evicted.Close(websocket.StatusTryAgainLater, "connection limit")
		}()
	}
	defer func() {
		m.remove(key, conn)
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	known := make(map[string]struct{}, 100)
	if err := seedNotificationHistory(ctx, store, ownerType, ownerID, known); err != nil {
		_ = conn.Close(websocket.StatusInternalError, "notification store unavailable")
		return
	}
	count, err := store.UnreadNotificationCount(ctx, ownerType, ownerID)
	if err != nil || writeJSON(ctx, conn, unreadCountMessage(count)) != nil {
		_ = conn.Close(websocket.StatusInternalError, "notification store unavailable")
		return
	}

	reads := make(chan clientMessage, 1)
	readErrors := make(chan error, 1)
	go readClientMessages(ctx, conn, reads, readErrors)
	poll := time.NewTicker(pollInterval)
	defer poll.Stop()
	ping := time.NewTicker(pingInterval)
	defer ping.Stop()
	pongDeadline := time.NewTimer(pongTimeout)
	defer pongDeadline.Stop()
	lastCount := count
	for {
		select {
		case <-ctx.Done():
			return
		case err := <-readErrors:
			if err != nil {
				if errors.Is(err, errInvalidMessage) {
					_ = conn.Close(websocket.StatusPolicyViolation, "invalid message")
				}
				return
			}
		case message := <-reads:
			switch message.Type {
			case "pong":
				pongDeadline.Reset(pongTimeout)
			case "read":
				if err := store.MarkNotificationRead(ctx, ownerType, ownerID, message.ID); err != nil {
					_ = conn.Close(websocket.StatusPolicyViolation, "notification not found")
					return
				}
			case "read_all":
				if err := store.MarkAllNotificationsRead(ctx, ownerType, ownerID); err != nil {
					_ = conn.Close(websocket.StatusInternalError, "notification store unavailable")
					return
				}
			default:
				_ = conn.Close(websocket.StatusPolicyViolation, "invalid message")
				return
			}
			count, err := store.UnreadNotificationCount(ctx, ownerType, ownerID)
			if err != nil || writeJSON(ctx, conn, unreadCountMessage(count)) != nil {
				return
			}
			lastCount = count
		case <-pongDeadline.C:
			_ = conn.Close(websocket.StatusGoingAway, "pong timeout")
			return
		case <-poll.C:
			items, err := store.ListNotifications(ctx, ownerType, ownerID, false)
			if err != nil {
				_ = conn.Close(websocket.StatusInternalError, "notification store unavailable")
				return
			}
			for i := len(items) - 1; i >= 0; i-- {
				item := items[i]
				if _, exists := known[item.ID]; exists {
					continue
				}
				known[item.ID] = struct{}{}
				msg := serverMessage{Type: "notification", ID: item.ID, Level: item.Level, Title: item.Title, Body: item.Body, Link: item.Link, CreatedAt: item.CreatedAt}
				if writeJSON(ctx, conn, msg) != nil {
					return
				}
			}
			if len(known) > 100 {
				known = make(map[string]struct{}, len(items))
				for _, item := range items {
					known[item.ID] = struct{}{}
				}
			}
			count, err := store.UnreadNotificationCount(ctx, ownerType, ownerID)
			if err != nil {
				_ = conn.Close(websocket.StatusInternalError, "notification store unavailable")
				return
			}
			if count != lastCount {
				if writeJSON(ctx, conn, unreadCountMessage(count)) != nil {
					return
				}
				lastCount = count
			}
		case <-ping.C:
			if writeJSON(ctx, conn, serverMessage{Type: "ping"}) != nil {
				return
			}
		}
	}
}

func unreadCountMessage(count int) serverMessage {
	return serverMessage{Type: "unread_count", Count: &count}
}

// OriginMatches requires an exact browser origin match with the trusted
// public origin resolved by the server's proxy configuration.
func OriginMatches(r *http.Request, trustedOrigin string) bool {
	requestOrigin := r.Header.Get("Origin")
	if requestOrigin == "" || trustedOrigin == "" {
		return false
	}
	requestURL, err := url.Parse(requestOrigin)
	if err != nil || requestURL.Scheme == "" || requestURL.Host == "" || requestURL.User != nil || requestURL.Path != "" || requestURL.RawQuery != "" || requestURL.Fragment != "" {
		return false
	}
	trustedURL, err := url.Parse(trustedOrigin)
	if err != nil || trustedURL.Scheme == "" || trustedURL.Host == "" || trustedURL.User != nil {
		return false
	}
	return strings.EqualFold(requestURL.Scheme, trustedURL.Scheme) && strings.EqualFold(requestURL.Host, trustedURL.Host)
}

func (m *Manager) add(key string, conn *websocket.Conn) *websocket.Conn {
	m.mu.Lock()
	defer m.mu.Unlock()
	connections := append(m.connections[key], conn)
	var evicted *websocket.Conn
	if len(connections) > maxConnectionsPerAccount {
		evicted = connections[0]
		connections = connections[1:]
	}
	m.connections[key] = connections
	return evicted
}

func (m *Manager) remove(key string, conn *websocket.Conn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	connections := m.connections[key]
	for i, candidate := range connections {
		if candidate == conn {
			connections = append(connections[:i], connections[i+1:]...)
			break
		}
	}
	if len(connections) == 0 {
		delete(m.connections, key)
	} else {
		m.connections[key] = connections
	}
}

func seedNotificationHistory(ctx context.Context, store Store, ownerType string, ownerID int64, known map[string]struct{}) error {
	items, err := store.ListNotifications(ctx, ownerType, ownerID, false)
	if err != nil {
		return err
	}
	for _, item := range items {
		known[item.ID] = struct{}{}
	}
	return nil
}

type clientMessage struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

type serverMessage struct {
	Type      string    `json:"type"`
	ID        string    `json:"id,omitempty"`
	Level     string    `json:"level,omitempty"`
	Title     string    `json:"title,omitempty"`
	Body      string    `json:"body,omitempty"`
	Link      string    `json:"link,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	Count     *int      `json:"count,omitempty"`
}

var errInvalidMessage = errors.New("notification websocket: invalid message")

func readClientMessages(ctx context.Context, conn *websocket.Conn, messages chan<- clientMessage, failures chan<- error) {
	for {
		messageType, data, err := conn.Read(ctx)
		if err != nil {
			failures <- err
			return
		}
		if messageType != websocket.MessageText {
			failures <- errInvalidMessage
			return
		}
		var message clientMessage
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&message) != nil || message.Type == "" || (message.Type == "read" && message.ID == "") || (message.Type != "read" && message.ID != "") {
			failures <- errInvalidMessage
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			failures <- errInvalidMessage
			return
		}
		select {
		case messages <- message:
		case <-ctx.Done():
			return
		}
	}
}

func writeJSON(ctx context.Context, conn *websocket.Conn, value serverMessage) error {
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, data)
}
