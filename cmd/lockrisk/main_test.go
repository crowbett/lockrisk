package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crowbett/lockrisk/internal/registry"
)

const lockV1 = `{"lockfileVersion":3,"packages":{"":{"name":"app"},
 "node_modules/worm":{"version":"1.0.0","resolved":"https://registry.npmjs.org/worm/-/worm-1.0.0.tgz"},
 "node_modules/calm":{"version":"2.0.0","resolved":"https://registry.npmjs.org/calm/-/calm-2.0.0.tgz"}}}`

const lockV2 = `{"lockfileVersion":3,"packages":{"":{"name":"app"},
 "node_modules/worm":{"version":"1.0.1","resolved":"https://registry.npmjs.org/worm/-/worm-1.0.1.tgz","hasInstallScript":true},
 "node_modules/calm":{"version":"2.0.0","resolved":"https://registry.npmjs.org/calm/-/calm-2.0.0.tgz"}}}`

// fakeRegistry serves just enough of npm, deps.dev and OSV for worm@1.0.0 -> 1.0.1.
func fakeRegistry(t *testing.T) {
	t.Helper()
	fresh := time.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/worm/1.0.0":
			w.Write([]byte(`{"_npmUser":{"name":"alice"},"dist":{"attestations":{"provenance":{}}}}`))
		case "/npm/worm/1.0.1":
			w.Write([]byte(`{"_npmUser":{"name":"alice"},"scripts":{"postinstall":"node bundle.js"},"dist":{}}`))
		case "/dd/v3/systems/npm/packages/worm/versions/1.0.1":
			w.Write([]byte(`{"publishedAt":"` + fresh + `"}`))
		case "/osv/v1/querybatch":
			w.Write([]byte(`{"results":[{},{}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	prev := endpoints
	endpoints = registry.Endpoints{NPM: srv.URL + "/npm", GoProxy: srv.URL + "/go", DepsDev: srv.URL + "/dd", OSV: srv.URL + "/osv"}
	t.Cleanup(func() { endpoints = prev })
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func repoWithChange(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "config", "user.email", "test@example.com")
	git(t, dir, "config", "user.name", "test")
	git(t, dir, "config", "commit.gpgsign", "false")
	os.MkdirAll(filepath.Join(dir, "web"), 0o755)
	os.WriteFile(filepath.Join(dir, "web", "package-lock.json"), []byte(lockV1), 0o644)
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "base")
	os.WriteFile(filepath.Join(dir, "web", "package-lock.json"), []byte(lockV2), 0o644)
	return dir
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestGitWorktree(t *testing.T) {
	fakeRegistry(t)
	t.Chdir(filepath.Join(repoWithChange(t), "web"))

	code, out, stderr := runCLI(t, "--base", "main")
	if code != 1 {
		t.Fatalf("exit %d, stderr %s\n%s", code, stderr, out)
	}
	for _, want := range []string{
		"**3 high** across 1 added or updated package versions in `web/package-lock.json`.",
		"| high | `worm` | 1.0.0 → 1.0.1 | fresh-release | published 3h ago",
		"| high | `worm` | 1.0.0 → 1.0.1 | install-script | `postinstall` added: `node bundle.js` |",
		"| high | `worm` | 1.0.0 → 1.0.1 | provenance-dropped |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "calm") {
		t.Error("unchanged package reported")
	}

	if code, _, _ := runCLI(t, "--base", "main", "--fail-on", "none"); code != 0 {
		t.Errorf("--fail-on none: exit %d", code)
	}
	if code, out, _ := runCLI(t, "--base", "main", "--fail-on", "none", "go.sum"); code != 0 || !strings.Contains(out, "No supported lockfile changed.") {
		t.Errorf("path filter: exit %d\n%s", code, out)
	}
}

func TestOldNewJSON(t *testing.T) {
	fakeRegistry(t)
	dir := t.TempDir()
	oldF, newF := filepath.Join(dir, "old.json"), filepath.Join(dir, "package-lock.json")
	os.WriteFile(oldF, []byte(lockV1), 0o644)
	os.WriteFile(newF, []byte(lockV2), 0o644)
	reportF := filepath.Join(dir, "report.json")
	code, _, stderr := runCLI(t, "--old", oldF, "--new", newF, "--format", "json", "--out", reportF, "--fail-on", "medium")
	if code != 1 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	data, _ := os.ReadFile(reportF)
	var got struct {
		Counts   map[string]int
		Findings []struct{ Signal string }
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err, string(data))
	}
	if got.Counts["high"] != 3 || len(got.Findings) != 3 {
		t.Fatalf("got %s", data)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--old", "a"},
		{"--old", "a", "--new", "b", "--base", "main"},
		{"--base", "main", "--format", "xml"},
		{"--base", "main", "--fail-on", "critical"},
		{"--base", "main", "--min-age", "soon"},
	} {
		if code, _, _ := runCLI(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if code, _, _ := runCLI(t, "--version"); code != 0 {
		t.Errorf("--version: exit %d", code)
	}
}

func TestParseAge(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 168 * time.Hour, "36h": 36 * time.Hour, "0d": 0} {
		if got, err := parseAge(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"-1d", "xd", "", "-5h"} {
		if _, err := parseAge(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
