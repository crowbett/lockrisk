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
	"sync"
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

	mu     sync.Mutex
	cache  map[string][]byte // GET bodies by URL, for one run
	failed map[string]error  // GETs that failed after retries, so they are not retried again
}

// maxCached bounds the bodies kept in the cache; large npm packuments are not kept.
const maxCached = 4 << 20

func newHTTPClient(userAgent string) *httpClient {
	return &httpClient{
		c:         &http.Client{Timeout: 60 * time.Second},
		userAgent: userAgent,
		retries:   3,
		backoff:   500 * time.Millisecond,
	}
}

func (h *httpClient) getJSON(ctx context.Context, url string, v any) error {
	data, err := h.get(ctx, url)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("GET %s: decoding: %w", url, err)
	}
	return nil
}

// get returns a GET body, from the cache when this run fetched the URL before.
func (h *httpClient) get(ctx context.Context, url string) ([]byte, error) {
	h.mu.Lock()
	data, ok := h.cache[url]
	err := h.failed[url]
	h.mu.Unlock()
	if ok || err != nil {
		return data, err
	}
	data, err = h.do(ctx, http.MethodGet, url, nil)
	if err != nil {
		if ctx.Err() == nil {
			h.mu.Lock()
			if h.failed == nil {
				h.failed = map[string]error{}
			}
			h.failed[url] = err
			h.mu.Unlock()
		}
		return nil, err
	}
	if len(data) <= maxCached {
		h.mu.Lock()
		if h.cache == nil {
			h.cache = map[string][]byte{}
		}
		h.cache[url] = data
		h.mu.Unlock()
	}
	return data, nil
}

func (h *httpClient) postJSON(ctx context.Context, url string, body, v any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	data, err := h.do(ctx, http.MethodPost, url, b)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("POST %s: decoding: %w", url, err)
	}
	return nil
}

// do retries transport errors, 429 and 5xx with exponential backoff, honouring Retry-After.
func (h *httpClient) do(ctx context.Context, method, url string, body []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		data, err := h.once(ctx, method, url, body)
		var t *transient
		if err == nil || !errors.As(err, &t) || attempt == h.retries {
			return data, err
		}
		wait := h.backoff << attempt
		if t.retryAfter > 0 {
			wait = min(t.retryAfter, 30*time.Second)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (h *httpClient) once(ctx context.Context, method, url string, body []byte) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", h.userAgent)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &transient{err: fmt.Errorf("%s %s: %w", method, url, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return nil, ErrNotFound
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return nil, &transient{
			err:        fmt.Errorf("%s %s: HTTP %d", method, url, resp.StatusCode),
			retryAfter: time.Duration(secs) * time.Second,
		}
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s %s: HTTP %d", method, url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, &transient{err: fmt.Errorf("%s %s: reading body: %w", method, url, err)}
	}
	if len(data) > maxBody {
		return nil, fmt.Errorf("%s %s: response larger than %d MB", method, url, maxBody>>20)
	}
	return data, nil
}

type transient struct {
	err        error
	retryAfter time.Duration
}

func (t *transient) Error() string { return t.err.Error() }
func (t *transient) Unwrap() error { return t.err }
