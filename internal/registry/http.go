// Package registry fetches package metadata from public sources: the npm registry, the Go
// module proxy, deps.dev and OSV. None of them needs an API key.
package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// ErrNotFound means the source has no record: a private package, an unknown version, or
// one the source has not ingested yet.
var ErrNotFound = errors.New("not found")

// maxBody caps a response: the largest npm packuments are tens of MB.
const maxBody = 64 << 20

type httpClient struct {
	c         *http.Client
	userAgent string
	retries   int
	backoff   time.Duration
}

func newHTTPClient(userAgent string) *httpClient {
	return &httpClient{
		c:         &http.Client{Timeout: 60 * time.Second},
		userAgent: userAgent,
		retries:   3,
		backoff:   500 * time.Millisecond,
	}
}

func (h *httpClient) getJSON(ctx context.Context, url string, v any) error {
	return h.do(ctx, http.MethodGet, url, nil, v)
}

func (h *httpClient) postJSON(ctx context.Context, url string, body, v any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return h.do(ctx, http.MethodPost, url, b, v)
}

// do retries transport errors, 429 and 5xx with exponential backoff, honouring Retry-After.
func (h *httpClient) do(ctx context.Context, method, url string, body []byte, v any) error {
	var err error
	for attempt := 0; ; attempt++ {
		err = h.once(ctx, method, url, body, v)
		var t *transient
		if err == nil || !errors.As(err, &t) || attempt == h.retries {
			return err
		}
		wait := h.backoff << attempt
		if t.retryAfter > 0 {
			wait = min(t.retryAfter, 30*time.Second)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (h *httpClient) once(ctx context.Context, method, url string, body []byte, v any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", h.userAgent)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &transient{err: fmt.Errorf("%s %s: %w", method, url, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return ErrNotFound
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return &transient{
			err:        fmt.Errorf("%s %s: HTTP %d", method, url, resp.StatusCode),
			retryAfter: time.Duration(secs) * time.Second,
		}
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("%s %s: HTTP %d", method, url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return &transient{err: fmt.Errorf("%s %s: reading body: %w", method, url, err)}
	}
	if len(data) > maxBody {
		return fmt.Errorf("%s %s: response larger than %d MB", method, url, maxBody>>20)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s %s: decoding: %w", method, url, err)
	}
	return nil
}

type transient struct {
	err        error
	retryAfter time.Duration
}

func (t *transient) Error() string { return t.err.Error() }
func (t *transient) Unwrap() error { return t.err }
