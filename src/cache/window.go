package cache

import (
	"context"
	"time"
)

// WindowDecision is the result of atomically counting one event in a
// distributed sliding window.
type WindowDecision struct {
	Allowed    bool
	Count      int
	RetryAfter time.Duration
}

// WindowCounter is implemented by cache backends that can atomically enforce
// a shared sliding window across processes.
type WindowCounter interface {
	AllowWindow(context.Context, string, int, time.Duration, time.Time) (WindowDecision, error)
}
