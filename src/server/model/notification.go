package model

import "time"

// Notification is one persisted, owner-scoped WebUI notification.
type Notification struct {
	ID        string    `json:"id"`
	OwnerID   int64     `json:"-"`
	Level     string    `json:"type"`
	Title     string    `json:"title"`
	Body      string    `json:"message"`
	Link      string    `json:"link"`
	ReadAt    time.Time `json:"read_at,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	Read      bool      `json:"read"`
}

// Unread reports whether the notification has not been acknowledged.
func (n Notification) Unread() bool { return n.ReadAt.IsZero() }
