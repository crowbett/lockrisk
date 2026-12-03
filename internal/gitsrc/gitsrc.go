// Package gitsrc reads lockfiles at git revisions by shelling out to git.
package gitsrc

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Repo is a git working tree.
type Repo struct {
	Root string
}

// Open finds the repository that contains dir.
func Open(dir string) (*Repo, error) {
	out, err := git(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	return &Repo{Root: strings.TrimSpace(out)}, nil
}

// Base returns the commit to compare against: the merge base of base and head (HEAD when
// head is empty), so changes that landed on the base branch after the fork are not
// attributed to this one. In a shallow clone where no merge base is reachable it returns
// base itself and ok=false.
func (r *Repo) Base(base, head string) (commit string, ok bool, err error) {
	commit, err = r.rev(base)
	if err != nil {
		return "", false, err
	}
	if head == "" {
		head = "HEAD"
	}
	mb, err := git(r.Root, "merge-base", commit, head)
	if err != nil {
		return commit, false, nil //nolint:nilerr // no reachable merge base (shallow clone): fall back to base, reported by the caller
	}
	return strings.TrimSpace(mb), true, nil
}

func (r *Repo) rev(ref string) (string, error) {
	out, err := git(r.Root, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("git: %q is not a commit in %s (fetch it first?)", ref, r.Root)
	}
	return strings.TrimSpace(out), nil
}

// Changed lists files that differ between base and head, or between base and the working
// tree when head is empty. Paths are relative to the repository root.
func (r *Repo) Changed(base, head string) ([]string, error) {
	args := []string{"diff", "--name-only", "--no-renames", "-z", base}
	if head != "" {
		h, err := r.rev(head)
		if err != nil {
			return nil, err
		}
		args = append(args, h)
	}
	out, err := git(r.Root, args...)
	if err != nil {
		return nil, err
	}
	var files []string
	for f := range strings.SplitSeq(out, "\x00") {
		if f != "" {
			files = append(files, f)
		}
	}
	return files, nil
}

// Read returns a file at a revision, or from the working tree when rev is empty.
// exists is false when the file is not there.
func (r *Repo) Read(rev, path string) (data []byte, exists bool, err error) {
	if rev == "" {
		data, err := os.ReadFile(filepath.Join(r.Root, filepath.FromSlash(path)))
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return data, err == nil, err
	}
	spec := rev + ":" + path
	if _, err := git(r.Root, "cat-file", "-e", spec); err != nil {
		return nil, false, nil //nolint:nilerr // cat-file -e fails exactly when the path is absent at rev
	}
	out, err := git(r.Root, "cat-file", "blob", spec)
	if err != nil {
		return nil, false, err
	}
	return []byte(out), true, nil
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...) //nolint:gosec,noctx // fixed binary, short local calls; arguments are refs and paths, never a shell
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return stdout.String(), nil
}
