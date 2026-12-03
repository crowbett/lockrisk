// Command lockrisk flags supply-chain risk signals in the dependency versions a change adds
// to its lockfiles.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/crowbett/lockrisk/internal/check"
	"github.com/crowbett/lockrisk/internal/diff"
	"github.com/crowbett/lockrisk/internal/gitsrc"
	"github.com/crowbett/lockrisk/internal/lockfile"
	"github.com/crowbett/lockrisk/internal/registry"
	"github.com/crowbett/lockrisk/internal/report"
)

// version is set by -ldflags "-X main.version=..." in release builds.
var version = ""

// endpoints is swapped for fake servers in tests.
var endpoints = registry.DefaultEndpoints

const usage = `lockrisk flags supply-chain risk signals in lockfile changes.

Usage:
  lockrisk --base REF [--head REF] [flags] [lockfile ...]
  lockrisk --old FILE --new FILE [flags]

With --base, lockrisk compares every supported lockfile that changed between the merge
base of REF and --head (default: the working tree). Naming lockfiles limits it to those.
Supported: package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, go.sum,
Cargo.lock, uv.lock, poetry.lock.

Exit status: 0 no finding at or above --fail-on, 1 at least one, 2 usage or runtime error.

Flags:
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type options struct {
	base, head, oldFile, newFile, format, out string
	failOn                                    check.Severity
	minAge                                    time.Duration
	maxLookups, concurrency                   int
	paths                                     []string
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	opts, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "lockrisk:", err)
		return 2
	}
	rep, err := build(ctx, opts, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "lockrisk:", err)
		return 2
	}
	if err := write(rep, opts, stdout); err != nil {
		fmt.Fprintln(stderr, "lockrisk:", err)
		return 2
	}
	if opts.failOn > 0 {
		for _, f := range rep.Result.Findings {
			if f.Severity >= opts.failOn {
				return 1
			}
		}
	}
	return 0
}

func write(rep report.Report, o options, stdout io.Writer) error {
	render := rep.Markdown
	if o.format == "json" {
		render = rep.JSON
	}
	if o.out == "" || o.out == "-" {
		return render(stdout)
	}
	f, err := os.Create(o.out)
	if err != nil {
		return err
	}
	if err := render(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func parseFlags(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("lockrisk", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.base, "base", "", "git `ref` to compare against (a branch, tag or commit)")
	fs.StringVar(&o.head, "head", "", "git `ref` holding the new lockfiles (default: the working tree)")
	fs.StringVar(&o.oldFile, "old", "", "old lockfile `path`, compared with --new instead of using git")
	fs.StringVar(&o.newFile, "new", "", "new lockfile `path`; its file name selects the format")
	fs.StringVar(&o.format, "format", "markdown", "output `format`: markdown or json")
	fs.StringVar(&o.out, "out", "-", "write the report to `file` (- for stdout)")
	failOn := fs.String("fail-on", "high", "exit 1 when a finding is at least this `severity`: high, medium, low or none")
	minAge := fs.String("min-age", "7d", "flag versions published less than this `age` ago (e.g. 7d, 36h)")
	fs.IntVar(&o.maxLookups, "max-lookups", 500, "check at most `n` package versions; the rest are reported as not checked")
	fs.IntVar(&o.concurrency, "concurrency", 8, "parallel registry lookups")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if *showVersion {
		fmt.Fprintln(stderr, "lockrisk", buildVersion())
		return o, flag.ErrHelp
	}
	o.paths = fs.Args()
	var err error
	if o.failOn, err = check.ParseSeverity(*failOn); err != nil {
		return o, fmt.Errorf("--fail-on: %w", err)
	}
	if o.minAge, err = parseAge(*minAge); err != nil {
		return o, fmt.Errorf("--min-age: %w", err)
	}
	switch {
	case o.format != "markdown" && o.format != "json":
		return o, fmt.Errorf("--format must be markdown or json, not %q", o.format)
	case (o.oldFile == "") != (o.newFile == ""):
		return o, errors.New("--old and --new go together")
	case o.oldFile != "" && (o.base != "" || o.head != "" || len(o.paths) > 0):
		return o, errors.New("--old/--new cannot be combined with --base, --head or lockfile arguments")
	case o.oldFile == "" && o.base == "":
		fs.Usage()
		return o, errors.New("need --base REF, or --old and --new")
	case o.maxLookups < 1 || o.concurrency < 1:
		return o, errors.New("--max-lookups and --concurrency must be at least 1")
	}
	return o, nil
}

// parseAge accepts Go durations plus a whole-day "d" suffix.
func parseAge(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid age %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid age %q", s)
	}
	return d, nil
}

// pair is the two versions of one lockfile.
type pair struct {
	path     string
	old, cur []byte
	oldOK    bool
}

func build(ctx context.Context, o options, stderr io.Writer) (report.Report, error) {
	rep := report.Report{Version: buildVersion()}
	pairs, err := collect(o, stderr)
	if err != nil {
		return rep, err
	}
	for _, p := range pairs {
		cur, err := lockfile.Parse(p.path, p.cur)
		if err != nil {
			return rep, err
		}
		var old []lockfile.Package
		if p.oldOK {
			if old, err = lockfile.Parse(p.path, p.old); err != nil {
				fmt.Fprintf(stderr, "lockrisk: warning: old %v; treating every package as new\n", err)
				old = nil
			}
		}
		res := diff.Compute(p.path, old, cur)
		rep.Changes = append(rep.Changes, res.Changes...)
		rep.Lockfiles = append(rep.Lockfiles, report.Lockfile{Path: p.path, Changed: len(res.Changes), Removed: res.Removed})
	}
	src := registry.New(endpoints, "lockrisk/"+buildVersion())
	rep.Result = check.Run(ctx, check.Config{
		MinAge:      o.minAge,
		Now:         time.Now(),
		MaxLookups:  o.maxLookups,
		Concurrency: o.concurrency,
	}, src, rep.Changes)
	return rep, ctx.Err()
}

func collect(o options, stderr io.Writer) ([]pair, error) {
	if o.oldFile != "" {
		old, err := os.ReadFile(o.oldFile)
		if err != nil {
			return nil, err
		}
		cur, err := os.ReadFile(o.newFile)
		if err != nil {
			return nil, err
		}
		if !lockfile.Supported(o.newFile) {
			return nil, fmt.Errorf("%s: unsupported lockfile name", o.newFile)
		}
		return []pair{{path: o.newFile, old: old, cur: cur, oldOK: true}}, nil
	}
	repo, err := gitsrc.Open(".")
	if err != nil {
		return nil, err
	}
	base, ok, err := repo.Base(o.base, o.head)
	if err != nil {
		return nil, err
	}
	if !ok {
		fmt.Fprintf(stderr, "lockrisk: no merge base of %s and %s (shallow clone?); comparing against %s directly\n", o.base, headName(o.head), o.base)
	}
	changed, err := repo.Changed(base, o.head)
	if err != nil {
		return nil, err
	}
	want, err := rootRelative(repo.Root, o.paths)
	if err != nil {
		return nil, err
	}
	var pairs []pair
	for _, path := range changed {
		if !lockfile.Supported(path) || (len(want) > 0 && !slices.Contains(want, path)) {
			continue
		}
		cur, exists, err := repo.Read(o.head, path)
		if err != nil {
			return nil, err
		}
		if !exists { // deleted: nothing new can come from it
			continue
		}
		old, oldOK, err := repo.Read(base, path)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, pair{path: path, old: old, cur: cur, oldOK: oldOK})
	}
	return pairs, nil
}

// rootRelative turns command-line lockfile paths into the repository-relative, slash-separated
// form git reports.
func rootRelative(root string, paths []string) ([]string, error) {
	var out []string
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		// git reports the symlink-resolved root (/private/var on macOS), so resolve the
		// argument too; a deleted lockfile no longer exists, so resolve its directory.
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			abs = r
		} else if d, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
			abs = filepath.Join(d, filepath.Base(abs))
		}
		rel, err := filepath.Rel(root, abs)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil, fmt.Errorf("%s is outside the repository %s", p, root)
		}
		out = append(out, filepath.ToSlash(rel))
	}
	return out, nil
}

func headName(h string) string {
	if h == "" {
		return "the working tree"
	}
	return h
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
