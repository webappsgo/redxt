package servertiming

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type contextKey struct{}

// Collector stores elapsed time by public Server-Timing metric name.
type Collector struct {
	mu        sync.Mutex
	durations map[string]time.Duration
}

// New creates an empty per-request timing collector.
func New() *Collector {
	return &Collector{durations: make(map[string]time.Duration)}
}

// WithContext attaches a collector to a request context.
func WithContext(ctx context.Context, collector *Collector) context.Context {
	return context.WithValue(ctx, contextKey{}, collector)
}

// Add records a duration when ctx carries a collector.
func Add(ctx context.Context, name string, duration time.Duration) {
	collector, _ := ctx.Value(contextKey{}).(*Collector)
	collector.Add(name, duration)
}

// Add records a duration under a bounded metric name.
func (c *Collector) Add(name string, duration time.Duration) {
	if c == nil || duration < 0 || (name != "db" && name != "render") {
		return
	}
	c.mu.Lock()
	c.durations[name] += duration
	c.mu.Unlock()
}

// Header formats subsystem measurements and the full response duration.
func (c *Collector) Header(total time.Duration) string {
	parts := make([]string, 0, 3)
	if c != nil {
		c.mu.Lock()
		for _, name := range []string{"db", "render"} {
			if duration := c.durations[name]; duration > 0 {
				parts = append(parts, name+";dur="+milliseconds(duration))
			}
		}
		c.mu.Unlock()
	}
	parts = append(parts, "total;dur="+milliseconds(total))
	return strings.Join(parts, ", ")
}

// AddResponse records a response-rendering duration when the writer supports
// debug timing. It is a no-op for ordinary production response writers.
func AddResponse(w http.ResponseWriter, name string, duration time.Duration) {
	if recorder, ok := w.(interface {
		AddServerTiming(string, time.Duration)
	}); ok {
		recorder.AddServerTiming(name, duration)
	}
}

func milliseconds(duration time.Duration) string {
	return strconv.FormatFloat(float64(duration.Microseconds())/1000, 'f', 1, 64)
}
