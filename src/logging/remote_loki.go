package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/metrics"
	"github.com/webappsgo/redxt/src/retry"
)

const (
	remoteLokiQueueSize     = 10000
	remoteLokiBatchSize     = 1000
	remoteLokiFlushInterval = time.Second
)

type lokiMessage struct {
	at    time.Time
	level string
	line  string
}

type lokiStream struct {
	Labels map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

type lokiPush struct {
	Streams []lokiStream `json:"streams"`
}

type lokiSink struct {
	config  config.RemoteLoki
	url     *url.URL
	client  *http.Client
	queue   chan lokiMessage
	stop    chan struct{}
	done    chan struct{}
	dropped atomic.Uint64
	close   sync.Once

	mu              sync.RWMutex
	state           string
	lastSuccessAt   *time.Time
	lastFailureCode *string
}

func newLokiSink(cfg config.RemoteLoki) (*lokiSink, error) {
	parsed, err := url.Parse(cfg.URL)
	if err != nil || !config.ValidLokiPushURL(cfg.URL) {
		return nil, errors.New("invalid Loki push URL")
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           safeLokiDial(parsed.Scheme),
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	sink := &lokiSink{
		config: cfg,
		url:    parsed,
		client: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		queue:  make(chan lokiMessage, remoteLokiQueueSize), stop: make(chan struct{}), done: make(chan struct{}),
		state: "idle",
	}
	go sink.run()
	return sink, nil
}

func safeLokiDial(scheme string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve Loki host: %w", err)
		}
		if len(ips) == 0 {
			return nil, errors.New("no addresses returned for Loki host")
		}
		if scheme == "http" {
			for _, item := range ips {
				if !item.IP.IsPrivate() && !item.IP.IsLoopback() {
					return nil, errors.New("plain HTTP Loki host is not a private or loopback address")
				}
			}
		}
		var last error
		for _, item := range ips {
			conn, dialErr := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(item.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			last = dialErr
		}
		return nil, last
	}
}

func (s *lokiSink) enqueue(event lokiMessage) bool {
	select {
	case <-s.stop:
		return false
	default:
	}
	select {
	case s.queue <- event:
		return true
	default:
		s.dropped.Add(1)
		return false
	}
}

func (s *lokiSink) Dropped() uint64 { return s.dropped.Load() }

func (s *lokiSink) Close() {
	s.close.Do(func() { close(s.stop) })
	<-s.done
	if transport, ok := s.client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

func (s *lokiSink) Status() metrics.LokiDeliveryStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return metrics.LokiDeliveryStatus{
		Enabled: true, State: s.state, QueueDepth: len(s.queue),
		LastSuccessAt: cloneTimePointer(s.lastSuccessAt), LastFailureCode: cloneStringPointer(s.lastFailureCode),
	}
}

func (s *lokiSink) run() {
	defer close(s.done)
	for {
		select {
		case <-s.stop:
			return
		case first := <-s.queue:
			batch := []lokiMessage{first}
			timer := time.NewTimer(remoteLokiFlushInterval)
		collect:
			for len(batch) < remoteLokiBatchSize {
				select {
				case event := <-s.queue:
					batch = append(batch, event)
				case <-timer.C:
					break collect
				case <-s.stop:
					if !timer.Stop() {
						<-timer.C
					}
					return
				}
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			s.push(batch)
		}
	}
}

func (s *lokiSink) push(batch []lokiMessage) {
	streams := map[string]*lokiStream{}
	for _, event := range batch {
		labels := map[string]string{"service": "redxt", "level": event.level}
		if s.config.Environment != "" {
			labels["environment"] = s.config.Environment
		}
		key := event.level
		stream := streams[key]
		if stream == nil {
			stream = &lokiStream{Labels: labels}
			streams[key] = stream
		}
		stream.Values = append(stream.Values, [2]string{strconv.FormatInt(event.at.UnixNano(), 10), event.line})
	}
	body := lokiPush{Streams: make([]lokiStream, 0, len(streams))}
	for _, stream := range streams {
		body.Streams = append(body.Streams, *stream)
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		s.setFailure("encode_error")
		return
	}
	s.setState("sending")
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	err = pushLoki(ctx, s.client, s.url.String(), s.config, encoded, retry.DefaultPolicy())
	cancel()
	if err != nil {
		var deliveryErr *lokiDeliveryError
		if errors.As(err, &deliveryErr) {
			s.setFailure(deliveryErr.code)
		} else {
			s.setFailure("request_error")
		}
		return
	}
	s.setSuccess(time.Now().UTC())
}

type lokiDeliveryError struct {
	code             string
	err              error
	failedBeforeSend bool
}

func (e *lokiDeliveryError) Error() string { return e.err.Error() }

func (e *lokiDeliveryError) Unwrap() error { return e.err }

func pushLoki(ctx context.Context, client *http.Client, target string, cfg config.RemoteLoki, encoded []byte, policy retry.Policy) error {
	if client == nil {
		return errors.New("loki HTTP client is required")
	}
	policy.Retryable = func(err error) bool {
		var deliveryErr *lokiDeliveryError
		return errors.As(err, &deliveryErr) && deliveryErr.failedBeforeSend && retry.IsRetryable(deliveryErr.err)
	}
	return retry.DoWithPolicy(ctx, policy, func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(encoded))
		if err != nil {
			return &lokiDeliveryError{code: "request_error", err: err}
		}
		req.Header.Set("Content-Type", "application/json")
		if cfg.Tenant != "" {
			req.Header.Set("X-Scope-OrgID", cfg.Tenant)
		}
		if cfg.Token.Push != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token.Push)
		} else if cfg.Username != "" {
			req.SetBasicAuth(cfg.Username, cfg.Password)
		}
		var headersWritten atomic.Bool
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			WroteHeaders: func() { headersWritten.Store(true) },
		}))
		response, requestErr := client.Do(req)
		if requestErr != nil {
			return &lokiDeliveryError{code: "network_error", err: requestErr, failedBeforeSend: !headersWritten.Load()}
		}
		defer func() { _ = response.Body.Close() }()
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			return nil
		}
		code := "http_4xx"
		if response.StatusCode >= 500 {
			code = "http_5xx"
		}
		return &lokiDeliveryError{code: code, err: retry.HTTPError(response)}
	})
}

func (s *lokiSink) setState(state string) {
	s.mu.Lock()
	s.state = state
	s.mu.Unlock()
}

func (s *lokiSink) setSuccess(at time.Time) {
	s.mu.Lock()
	s.state = "idle"
	s.lastSuccessAt = &at
	s.lastFailureCode = nil
	s.mu.Unlock()
}

func (s *lokiSink) setFailure(code string) {
	if code == "" {
		code = "delivery_error"
	}
	s.mu.Lock()
	s.state = "error"
	s.lastFailureCode = &code
	s.mu.Unlock()
}

func cloneTimePointer(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneStringPointer(value *string) *string {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func lokiLevel(level int) string {
	switch {
	case level >= 8:
		return "error"
	case level >= 4:
		return "warn"
	case level >= 0:
		return "info"
	default:
		return "debug"
	}
}

func (l *Logger) forwardLoki(at time.Time, level slog.Level, line string) {
	if l.remoteLoki == nil {
		return
	}
	line = redactRemoteLogLine(line, l.sensitiveValues)
	before := l.remoteLoki.Dropped()
	if !l.remoteLoki.enqueue(lokiMessage{at: at, level: lokiLevel(int(level)), line: sanitize(line)}) {
		dropped := l.remoteLoki.Dropped()
		l.observeRemoteDrops("loki", dropped)
		if dropped > before {
			l.reportRemoteFailure("Loki", errors.New("queue is full"))
		}
	}
}

func (l *Logger) LokiStatus() metrics.LokiDeliveryStatus {
	if l.remoteLoki == nil {
		return metrics.LokiDeliveryStatus{Enabled: false, State: "disabled"}
	}
	return l.remoteLoki.Status()
}
