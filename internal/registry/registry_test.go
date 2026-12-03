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
	c := New(Endpoints{NPM: srv.URL + "/npm", GoProxy: srv.URL + "/go", DepsDev: srv.URL + "/dd", OSV: srv.URL + "/osv", Crates: srv.URL + "/crates", PyPI: srv.URL + "/pypi"}, "lockrisk-test")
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
		switch r.URL.Path {
		case "/osv/v1/querybatch":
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
		case "/osv/v1/vulns/GHSA-1":
			w.Write([]byte(`{"summary":"Prototype Pollution","database_specific":{"severity":"HIGH"}}`))
		case "/osv/v1/vulns/GHSA-2":
			w.Write([]byte(`{"details":"First line\nmore","database_specific":{"severity":"moderate"}}`))
		case "/osv/v1/vulns/GO-2022-0969":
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
	if !sameVuln(got[0][1], Vuln{ID: "GHSA-2", Summary: "First line", Severity: "MODERATE"}) || !sameVuln(got[2][0], Vuln{ID: "GO-2022-0969", Summary: "DoS in net/http"}) {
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

func TestCratesAndPyPI(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/crates/it/oa/itoa":
			w.Write([]byte(`{"vers":"1.0.10","yanked":true}` + "\n" + `{"vers":"1.0.11","yanked":false,"pubtime":"2026-11-09T01:42:29Z"}` + "\n"))
		case "/crates/3/s/syn":
			w.Write([]byte(`{"vers":"2.0.0","yanked":false}` + "\n"))
		case "/dd/v3/systems/cargo/packages/syn/versions/2.0.0":
			w.Write([]byte(`{"publishedAt":"2023-03-18T00:00:00Z"}`))
		case "/pypi/pypi/requests/2.32.3/json":
			w.Write([]byte(`{"info":{"yanked":false},"urls":[
				{"filename":"requests-2.32.3-py3-none-any.whl","packagetype":"bdist_wheel","upload_time_iso_8601":"2024-05-29T15:37:47.027275Z"},
				{"filename":"requests-2.32.3.tar.gz","packagetype":"sdist","upload_time_iso_8601":"2024-05-29T15:37:49.536140Z"}]}`))
		case "/pypi/integrity/requests/2.32.3/requests-2.32.3.tar.gz/provenance":
			w.Write([]byte(`{"attestation_bundles":[{"publisher":{"kind":"GitHub"}}],"version":1}`))
		default:
			http.NotFound(w, r)
		}
	}))
	ctx := context.Background()
	v, err := c.CrateVersion(ctx, "itoa", "1.0.10")
	if err != nil || !v.Yanked {
		t.Fatalf("itoa 1.0.10: %+v %v", v, err)
	}
	for _, tc := range []struct{ eco, name, ver, want string }{
		{"crates.io", "itoa", "1.0.11", "2026-11-09T01:42:29Z"},
		{"crates.io", "syn", "2.0.0", "2023-03-18T00:00:00Z"}, // no pubtime in the index: deps.dev
		{"PyPI", "requests", "2.32.3", "2024-05-29T15:37:47Z"},
	} {
		got, err := c.PublishedAt(ctx, tc.eco, tc.name, tc.ver)
		if err != nil || got.UTC().Truncate(time.Second).Format(time.RFC3339) != tc.want {
			t.Errorf("%s %s: %v %v", tc.name, tc.ver, got, err)
		}
	}
	if _, err := c.CrateVersion(ctx, "itoa", "9.9.9"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing crate version: %v", err)
	}
	p, err := c.PyPIVersion(ctx, "requests", "2.32.3")
	if err != nil || !p.HasWheel || !p.HasSdist || p.File != "requests-2.32.3.tar.gz" {
		t.Fatalf("pypi: %+v %v", p, err)
	}
	if ok, err := c.PyPIProvenance(ctx, "requests", "2.32.3", p.File); !ok || err != nil {
		t.Errorf("provenance: %v %v", ok, err)
	}
	if ok, err := c.PyPIProvenance(ctx, "requests", "2.32.3", "other.whl"); ok || err != nil {
		t.Errorf("missing provenance: %v %v", ok, err)
	}
}

func TestCrateIndexPath(t *testing.T) {
	for name, want := range map[string]string{"a": "1/a", "ab": "2/ab", "syn": "3/s/syn", "Serde": "se/rd/serde"} {
		if got := crateIndexPath(name); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestCachesGETs(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write([]byte(`{"_npmUser":{"name":"x"}}`))
	}))
	for range 3 {
		if _, err := c.NPMVersion(context.Background(), "x", "1.0.0"); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("%d requests for one URL", calls.Load())
	}
}

func TestDedupe(t *testing.T) {
	got := Dedupe([]Vuln{
		{ID: "PYSEC-2023-192", Aliases: []string{"CVE-2023-43804", "GHSA-v845-jxx5-vc9f"}},
		{ID: "GHSA-v845-jxx5-vc9f", Severity: "HIGH", Aliases: []string{"CVE-2023-43804"}},
		{ID: "GO-2024-1", Aliases: []string{"CVE-2024-9"}},
		{ID: "GHSA-aaaa", Aliases: []string{"CVE-2024-9"}},
		{ID: "OSV-1"},
	})
	var ids []string
	for _, v := range got {
		ids = append(ids, v.ID+":"+v.Severity)
	}
	if strings.Join(ids, " ") != "GHSA-v845-jxx5-vc9f:HIGH GHSA-aaaa: OSV-1:" {
		t.Fatalf("got %v", ids)
	}
}

func TestFirstSentence(t *testing.T) {
	if got := firstSentence("urllib3 is a client. It leaks cookies.\nmore"); got != "urllib3 is a client." {
		t.Errorf("got %q", got)
	}
	long := strings.Repeat("word ", 60)
	if got := firstSentence(long); len(got) > maxSummary+3 || !strings.HasSuffix(got, "…") {
		t.Errorf("not truncated: %q", got)
	}
}

func sameVuln(a, b Vuln) bool {
	return a.ID == b.ID && a.Summary == b.Summary && a.Severity == b.Severity
}

func TestInformationalAndFailedGETsCached(t *testing.T) {
	var calls atomic.Int32
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/osv/v1/querybatch":
			w.Write([]byte(`{"results":[{"vulns":[{"id":"RUSTSEC-2024-0436"}]}]}`))
		case "/osv/v1/vulns/RUSTSEC-2024-0436":
			w.Write([]byte(`{"id":"RUSTSEC-2024-0436","summary":" paste - no longer maintained","affected":[{"database_specific":{"informational":"unmaintained"}}]}`))
		default:
			calls.Add(1)
			http.NotFound(w, r)
		}
	}))
	ctx := context.Background()
	got, err := c.Vulns(ctx, []Query{{Ecosystem: "crates.io", Name: "paste", Version: "1.0.15"}})
	if err != nil || len(got) != 1 || len(got[0]) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	if v := got[0][0]; v.Informational != "unmaintained" || v.Summary != "paste - no longer maintained" {
		t.Errorf("got %+v", v)
	}
	for range 2 {
		if _, err := c.CrateVersion(ctx, "ghost", "0.1.0"); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("a failed GET was fetched %d times", calls.Load())
	}
}
