package gitsrc

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := git(dir, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newTestRepo makes a repository with an identity that never touches global config.
func newTestRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	run(t, dir, "init", "-q", "-b", "main")
	run(t, dir, "config", "user.email", "test@example.com")
	run(t, dir, "config", "user.name", "test")
	run(t, dir, "config", "commit.gpgsign", "false")
	return dir
}

func TestRepo(t *testing.T) {
	dir := newTestRepo(t)
	write(t, dir, "go.sum", "a v1 h1:x=\n")
	write(t, dir, "web/package-lock.json", "{}")
	run(t, dir, "add", "-A")
	run(t, dir, "commit", "-q", "-m", "base")
	run(t, dir, "checkout", "-q", "-b", "feature")
	write(t, dir, "go.sum", "a v2 h1:y=\n")
	run(t, dir, "commit", "-q", "-am", "bump")
	run(t, dir, "checkout", "-q", "main")
	write(t, dir, "main-only.txt", "x")
	run(t, dir, "add", "-A")
	run(t, dir, "commit", "-q", "-m", "main moves on")
	run(t, dir, "checkout", "-q", "feature")
	write(t, dir, "web/package-lock.json", `{"lockfileVersion":3}`)

	r, err := Open(filepath.Join(dir, "web"))
	if err != nil {
		t.Fatal(err)
	}
	base, ok, err := r.Base("main", "")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	got, err := r.Changed(base, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"go.sum", "web/package-lock.json"}) {
		t.Fatalf("worktree diff = %v (main-only.txt must not appear)", got)
	}
	got, _ = r.Changed(base, "feature")
	if !slices.Equal(got, []string{"go.sum"}) {
		t.Fatalf("commit diff = %v", got)
	}
	data, ok, err := r.Read(base, "go.sum")
	if err != nil || !ok || string(data) != "a v1 h1:x=\n" {
		t.Fatalf("Read base = %q %v %v", data, ok, err)
	}
	data, _, _ = r.Read("", "web/package-lock.json")
	if string(data) != `{"lockfileVersion":3}` {
		t.Fatalf("Read worktree = %q", data)
	}
	if _, ok, err := r.Read(base, "missing.json"); ok || err != nil {
		t.Fatalf("missing file: %v %v", ok, err)
	}
	if _, _, err := r.Base("no-such-branch", ""); err == nil {
		t.Fatal("bad ref accepted")
	}
}
