package registry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestClient(t *testing.T, h http.Handler) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := New(Endpoints{NPM: srv.URL + "/npm", GoProxy: srv.URL + "/go", DepsDev: srv.URL + "/dd", OSV: srv.URL + "/osv"}, "lockrisk-test")
	c.h.backoff = time.Millisecond
	return c
}

func TestNPMVersion(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/npm/@scope%2fpkg/1.0.0":
			w.Write([]byte(`{"_npmUser":{"name":"GitHub Actions"},"scripts":{"test":"x","postinstall":"node i.js"},
				"dist":{"attestations":{"url":"u","provenance":{"predicateType":"https://slsa.dev/provenance/v1"}}}}`))
		case "/npm/plain/2.0.0":
			w.Write([]byte(`{"_npmUser":{"name":"alice"},"scripts":{"test":"x"},"dist":{}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	ctx := context.Background()
	v, err := c.NPMVersion(ctx, "@scope/pkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if v.Publisher != "GitHub Actions" || !v.Provenance || v.InstallScripts["postinstall"] != "node i.js" || len(v.InstallScripts) != 1 {
		t.Fatalf("got %+v", v)
	}
	v, err = c.NPMVersion(ctx, "plain", "2.0.0")
	if err != nil || v.Provenance || v.InstallScripts != nil || v.Publisher != "alice" {
		t.Fatalf("got %+v, %v", v, err)
	}
	if _, err := c.NPMVersion(ctx, "plain", "9.9.9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing version: err = %v", err)
	}
}

func TestPublishedAt(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/go/github.com/!burnt!sushi/toml/@v/v1.4.0.info":
			w.Write([]byte(`{"Version":"v1.4.0","Time":"2024-05-23T12:37:56Z"}`))
		case "/dd/v3/systems/npm/packages/@types%2Fnode/versions/22.0.0":
			w.Write([]byte(`{"publishedAt":"2024-07-28T10:07:17Z"}`))
		case "/npm/fresh": // deps.dev has not ingested fresh@1.0.1 yet
			w.Write([]byte(`{"time":{"1.0.1":"2026-12-02T00:00:00Z"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	ctx := context.Background()
	for _, tc := range []struct{ eco, name, ver, want string }{
		{"Go", "github.com/BurntSushi/toml", "v1.4.0", "2024-05-23T12:37:56Z"},
		{"npm", "@types/node", "22.0.0", "2024-07-28T10:07:17Z"},
		{"npm", "fresh", "1.0.1", "2026-12-02T00:00:00Z"},
	} {
		got, err := c.PublishedAt(ctx, tc.eco, tc.name, tc.ver)
		if err != nil || got.Format(time.RFC3339) != tc.want {
			t.Errorf("%s %s: got %v, %v", tc.name, tc.ver, got, err)
		}
	}
	if _, err := c.PublishedAt(ctx, "npm", "fresh", "2.0.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown version: err = %v", err)
	}
}

func TestRetriesTransientErrors(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.Write([]byte(`{"_npmUser":{"name":"bob"}}`))
		}
	}))
	v, err := c.NPMVersion(context.Background(), "x", "1.0.0")
	if err != nil || v.Publisher != "bob" || calls.Load() != 3 {
		t.Fatalf("got %+v, %v after %d calls", v, err, calls.Load())
	}
}

func TestGivesUpAfterRetries(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	_, err := c.NPMVersion(context.Background(), "x", "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "HTTP 503") || calls.Load() != 4 {
		t.Fatalf("err = %v after %d calls", err, calls.Load())
	}
}

func TestVulns(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/osv/v1/querybatch":
			var req struct {
				Queries []osvQuery `json:"queries"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			var res []string
			for _, q := range req.Queries {
				switch {
				case q.Package.Name == "lodash" && q.PageToken == "":
					res = append(res, `{"vulns":[{"id":"GHSA-1"}],"next_page_token":"p2"}`)
				case q.Package.Name == "lodash":
					res = append(res, `{"vulns":[{"id":"GHSA-2"}]}`)
				case q.Package.Name == "golang.org/x/net":
					res = append(res, `{"vulns":[{"id":"GO-2022-0969"},{"id":"GHSA-1"}]}`)
				default:
					res = append(res, `{}`)
				}
			}
			w.Write([]byte(`{"results":[` + strings.Join(res, ",") + `]}`))
		case r.URL.Path == "/osv/v1/vulns/GHSA-1":
			w.Write([]byte(`{"summary":"Prototype Pollution","database_specific":{"severity":"HIGH"}}`))
		case r.URL.Path == "/osv/v1/vulns/GHSA-2":
			w.Write([]byte(`{"details":"First line\nmore","database_specific":{"severity":"moderate"}}`))
		case r.URL.Path == "/osv/v1/vulns/GO-2022-0969":
			w.Write([]byte(`{"summary":"DoS in net/http"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	got, err := c.Vulns(context.Background(), []Query{
		{"npm", "lodash", "4.17.15"}, {"npm", "chalk", "5.4.1"}, {"Go", "golang.org/x/net", "v0.1.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || len(got[0]) != 2 || len(got[1]) != 0 || len(got[2]) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0][1] != (Vuln{"GHSA-2", "First line", "MODERATE"}) || got[2][0] != (Vuln{"GO-2022-0969", "DoS in net/http", ""}) {
		t.Fatalf("details: %+v", got)
	}
}

func TestEscaping(t *testing.T) {
	if got := goEscape("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Errorf("goEscape = %s", got)
	}
	if got := npmName("@types/node"); got != "@types%2fnode" {
		t.Errorf("npmName = %s", got)
	}
}
