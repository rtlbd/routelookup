package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultUserAgent identifies RouteLookup to providers.
var DefaultUserAgent = "RouteLookup (+https://github.com/rtlbd/routelookup)"

// maxBody caps provider responses.
const maxBody = 1 << 20

// Client is a small JSON-over-HTTP client with retry, exponential backoff,
// rate-limit handling and secret redaction. It is shared by all adapters.
type Client struct {
	HTTP       *http.Client
	MaxRetries int
	BaseDelay  time.Duration
	UserAgent  string
}

// NewClient returns a client with sensible transport settings. Provider
// endpoints are fixed, operator-configured hosts, so the standard proxy
// environment variables are honoured here (unlike target connections).
func NewClient(maxRetries int) *Client {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &Client{
		HTTP:       &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		MaxRetries: maxRetries,
		BaseDelay:  250 * time.Millisecond,
		UserAgent:  DefaultUserAgent,
	}
}

// Request describes one provider call.
type Request struct {
	Provider string
	URL      string
	Header   http.Header
	Timeout  time.Duration
	// Secrets are scrubbed from every error message.
	Secrets []string
	// Backoff, if set, is extended on 429 responses.
	Backoff *Backoff
	// OnResponse lets adapters inspect headers (e.g. quota counters).
	OnResponse func(*http.Response)
}

// StatusError is returned for unexpected HTTP statuses.
type StatusError struct {
	Provider string
	Code     int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: unexpected HTTP status %d", e.Provider, e.Code)
}

// GetJSON performs a GET and decodes the JSON body into dst, retrying
// transient failures (network errors, 5xx) with jittered exponential backoff.
// HTTP 429 is never retried immediately: it sets the provider backoff and
// returns a *RateLimitError so the manager can fall back.
func (c *Client) GetJSON(ctx context.Context, r Request, dst any) error {
	var lastErr error
	for attempt := 0; attempt <= c.MaxRetries; attempt++ {
		if attempt > 0 {
			delay := c.BaseDelay * time.Duration(1<<(attempt-1))
			delay += time.Duration(rand.Int64N(int64(delay/2) + 1))
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return redact(ctx.Err(), r.Secrets)
			case <-t.C:
			}
		}
		retry, err := c.once(ctx, r, dst)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retry || ctx.Err() != nil {
			break
		}
	}
	return redact(lastErr, r.Secrets)
}

func (c *Client) once(ctx context.Context, r Request, dst any) (retry bool, err error) {
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return false, fmt.Errorf("%s: build request: %w", r.Provider, stripURL(err))
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// Network errors and per-attempt timeouts are transient; GetJSON
		// stops retrying once the caller's context is done.
		return true, fmt.Errorf("%s: request failed: %w", r.Provider, stripURL(err))
	}
	defer resp.Body.Close()
	if r.OnResponse != nil {
		r.OnResponse(resp)
	}
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := ParseRetryAfter(resp.Header.Get("Retry-After"), time.Minute)
		if r.Backoff != nil {
			r.Backoff.Set(wait)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		return false, &RateLimitError{Provider: r.Provider, RetryAfter: wait}
	case resp.StatusCode >= 500:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		return true, &StatusError{Provider: r.Provider, Code: resp.StatusCode}
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		return false, fmt.Errorf("%s: authentication failed (HTTP %d); check the API key/token", r.Provider, resp.StatusCode)
	case resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusBadRequest:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		return false, &StatusError{Provider: r.Provider, Code: resp.StatusCode}
	}
	// 2xx, 400 and 404 bodies are decoded: several providers report
	// "invalid/reserved address" as JSON with those statuses.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return true, fmt.Errorf("%s: read body: %w", r.Provider, err)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		if resp.StatusCode >= 400 {
			return false, &StatusError{Provider: r.Provider, Code: resp.StatusCode}
		}
		return false, fmt.Errorf("%s: invalid JSON response: %v", r.Provider, err)
	}
	return false, nil
}

// ParseRetryAfter parses a Retry-After header (seconds or HTTP date).
func ParseRetryAfter(v string, def time.Duration) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return def
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
		return 0
	}
	return def
}

// stripURL removes the request URL (which may contain an API key in its
// query string) from *url.Error values.
func stripURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

// redact scrubs secrets from an error's message while preserving errors.Is.
func redact(err error, secrets []string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	changed := false
	for _, s := range secrets {
		if s != "" && strings.Contains(msg, s) {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
			changed = true
		}
	}
	if !changed {
		return err
	}
	return &redactedError{msg: msg, err: err}
}
