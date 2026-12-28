package security

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

type keyserverRecord struct {
	PublishedAt time.Time `json:"published_at,omitempty"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt,omitempty"`
	Final       bool      `json:"final,omitempty"`
}

type keyserverState map[string]map[string]keyserverRecord

// PublishSecurityKey submits one public key to each configured keyserver,
// preserving retry state across process restarts.
func PublishSecurityKey(ctx context.Context, configDir, fingerprint, armored string, servers []string, now time.Time) error {
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return publishSecurityKeyWithClient(ctx, configDir, fingerprint, armored, servers, now, client)
}

func publishSecurityKeyWithClient(ctx context.Context, configDir, fingerprint, armored string, servers []string, now time.Time, client *http.Client) error {
	statePath := filepath.Join(configDir, "security", "keyservers.state")
	state, err := readKeyserverState(statePath)
	if err != nil {
		return err
	}
	if state[fingerprint] == nil {
		state[fingerprint] = make(map[string]keyserverRecord)
	}
	var firstErr error
	for _, host := range servers {
		if err := ctx.Err(); err != nil {
			return err
		}
		record := state[fingerprint][host]
		if !record.PublishedAt.IsZero() || record.Final || (!record.NextAttempt.IsZero() && now.Before(record.NextAttempt)) || record.Attempts >= 8 {
			continue
		}
		record.Attempts++
		status, err, retryBeforeSend := submitKeyserver(ctx, client, host, armored)
		if err == nil && status == http.StatusOK {
			record.PublishedAt, record.NextAttempt = now.UTC(), time.Time{}
		} else if err != nil && retryBeforeSend {
			record.NextAttempt = now.Add(keyserverBackoff(record.Attempts)).UTC()
			if record.Attempts >= 8 {
				record.NextAttempt = time.Time{}
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("publish to %s: %w", host, err)
			}
		} else {
			record.Final = true
			if firstErr == nil {
				if err != nil {
					firstErr = fmt.Errorf("publish to %s: %w", host, err)
				} else {
					firstErr = fmt.Errorf("keyserver %s rejected key with HTTP %d", host, status)
				}
			}
		}
		state[fingerprint][host] = record
		if saveErr := writeKeyserverState(statePath, state); saveErr != nil {
			return saveErr
		}
	}
	return firstErr
}

func keyserverBackoff(attempt int) time.Duration {
	delay := time.Minute
	for i := 1; i < attempt && delay < 6*time.Hour; i++ {
		delay *= 2
	}
	if delay > 6*time.Hour {
		return 6 * time.Hour
	}
	return delay
}

func submitKeyserver(ctx context.Context, client *http.Client, host, armored string) (int, error, bool) {
	var request *http.Request
	var err error
	if host == "keys.openpgp.org" {
		body, marshalErr := json.Marshal(map[string]string{"keytext": armored})
		if marshalErr != nil {
			return 0, marshalErr, false
		}
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, "https://keys.openpgp.org/vks/v1/upload", bytes.NewReader(body))
		if err == nil {
			request.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{"keytext": {armored}}
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/pks/add", strings.NewReader(form.Encode()))
		if err == nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return 0, err, false
	}
	var requestWritten atomic.Bool
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { requestWritten.Store(true) },
	}))
	response, err := client.Do(request)
	if err != nil {
		return 0, err, !requestWritten.Load()
	}
	defer func() { _ = response.Body.Close() }()
	if host == "keys.openpgp.org" && response.StatusCode == http.StatusOK {
		var result struct {
			Fingerprint string `json:"key_fpr"`
			Status      string `json:"status"`
		}
		decoder := json.NewDecoder(io.LimitReader(response.Body, 64<<10))
		if err := decoder.Decode(&result); err != nil {
			return response.StatusCode, fmt.Errorf("decode VKS response: %w", err), false
		}
		if result.Fingerprint == "" || result.Status == "" {
			return response.StatusCode, fmt.Errorf("VKS response omitted key_fpr or status"), false
		}
		return response.StatusCode, nil, false
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	return response.StatusCode, readErr, false
}

func readKeyserverState(path string) (keyserverState, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return make(keyserverState), nil
	}
	if err != nil {
		return nil, err
	}
	var state keyserverState
	if err := json.Unmarshal(content, &state); err != nil {
		return nil, fmt.Errorf("decode keyserver state: %w", err)
	}
	if state == nil {
		state = make(keyserverState)
	}
	return state, nil
}

func writeKeyserverState(path string, state keyserverState) error {
	content, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	return atomicPrivateFile(path, append(content, '\n'), 0o600)
}
