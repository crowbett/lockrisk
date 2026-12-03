// Package check evaluates the risk signals for each package version a lockfile change introduces.
package check

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/crowbett/lockrisk/internal/diff"
	"github.com/crowbett/lockrisk/internal/lockfile"
	"github.com/crowbett/lockrisk/internal/popular"
	"github.com/crowbett/lockrisk/internal/registry"
)

// Severity ranks findings. The zero value is "none".
type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
)

func (s Severity) String() string {
	switch s {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	}
	return "none"
}

// ParseSeverity reads "none", "low", "medium" or "high".
func ParseSeverity(s string) (Severity, error) {
	for _, v := range []Severity{0, Low, Medium, High} {
		if s == v.String() {
			return v, nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want none, low, medium or high)", s)
}

// Signal names are stable identifiers, documented in docs/signals.md.
const (
	FreshRelease      = "fresh-release"
	InstallScript     = "install-script"
	ProvenanceDropped = "provenance-dropped"
	PublisherChanged  = "publisher-changed"
	KnownVuln         = "known-vuln"
	NonRegistrySource = "non-registry-source"
	Yanked            = "yanked"
	Typosquat         = "typosquat"
	RegistryChanged   = "registry-changed"
)

// Finding is one risk signal on one change.
type Finding struct {
	Change   diff.Change
	Signal   string
	Severity Severity
	Detail   string
}

// Unchecked records a check that could not run, so a clean report never hides a gap.
type Unchecked struct {
	Change diff.Change
	Reason string
}

// Sources is the metadata the checks read; *registry.Client implements it.
type Sources interface {
	NPMVersion(ctx context.Context, name, version string) (registry.NPMVersion, error)
	PublishedAt(ctx context.Context, eco, name, version string) (time.Time, error)
	Vulns(ctx context.Context, qs []registry.Query) ([][]registry.Vuln, error)
	CrateVersion(ctx context.Context, name, version string) (registry.CrateVersion, error)
	PyPIVersion(ctx context.Context, name, version string) (registry.PyPIVersion, error)
	PyPIProvenance(ctx context.Context, name, version, file string) (bool, error)
}

// Config tunes a run.
type Config struct {
	// MinAge is the release age below which a version is flagged as fresh.
	MinAge time.Duration
	// Now is the reference time for release ages.
	Now time.Time
	// MaxLookups caps the changes that get network checks; the rest are reported unchecked.
	MaxLookups int
	// Concurrency bounds parallel lookups.
	Concurrency int
}

// freshHigh is the age below which a fresh release is high severity.
const freshHigh = 72 * time.Hour

// Result is the outcome of a run.
type Result struct {
	Findings  []Finding
	Unchecked []Unchecked
	// GraphOnly counts Go module versions skipped because none of their code is built.
	GraphOnly int
}

// Run checks every change.
func Run(ctx context.Context, cfg Config, src Sources, changes []diff.Change) Result {
	var (
		res     Result
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, max(cfg.Concurrency, 1))
		lookups []diff.Change
	)
	add := func(f ...Finding) {
		mu.Lock()
		res.Findings = append(res.Findings, f...)
		mu.Unlock()
	}
	skip := func(c diff.Change, format string, a ...any) {
		mu.Lock()
		res.Unchecked = append(res.Unchecked, Unchecked{c, fmt.Sprintf(format, a...)})
		mu.Unlock()
	}
	for _, c := range changes {
		switch {
		case c.Package.GraphOnly:
			res.GraphOnly++
			continue
		case c.Package.Source != "":
			add(Finding{c, NonRegistrySource, Medium, fmt.Sprintf(
				"installed from %#q, not a registry: the publish-time, provenance and publisher checks cannot run", c.Package.Source)})
			continue
		case c.Package.Registry != "":
			skip(c, "comes from %s, a registry lockrisk does not query", c.Package.Registry)
			continue
		case cfg.MaxLookups > 0 && len(lookups) >= cfg.MaxLookups:
			skip(c, "over the lookup budget (--max-lookups %d)", cfg.MaxLookups)
			continue
		}
		lookups = append(lookups, c)
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			checkOne(ctx, cfg, src, c, add, skip)
		}()
	}
	wg.Wait()
	checkVulns(ctx, src, lookups, add, skip)
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		return changeKey(a.Change) < changeKey(b.Change)
	})
	sort.SliceStable(res.Unchecked, func(i, j int) bool {
		return changeKey(res.Unchecked[i].Change) < changeKey(res.Unchecked[j].Change)
	})
	return res
}

func changeKey(c diff.Change) string {
	return c.Lockfile + "\x00" + c.Package.Name + "\x00" + c.Package.Version
}

type addFunc func(...Finding)
type skipFunc func(diff.Change, string, ...any)

func checkOne(ctx context.Context, cfg Config, src Sources, c diff.Change, add addFunc, skip skipFunc) {
	p := c.Package
	if !c.Added() && c.FromPackage.Registry != "" && p.Registry == "" && p.Source == "" {
		add(Finding{c, RegistryChanged, High, fmt.Sprintf("%s came from %s; %s comes from the public registry. If the name is yours, a public package with the same name may have taken its place (dependency confusion)", c.From, c.FromPackage.Registry, p.Version)})
	}
	age := time.Duration(-1) // unknown
	published, pubErr := src.PublishedAt(ctx, string(p.Ecosystem), p.Name, p.Version)
	if pubErr != nil {
		skip(c, "publish time: %s", reason(pubErr))
	} else if age = cfg.Now.Sub(published); age < cfg.MinAge {
		sev := Medium
		if age < min(cfg.MinAge, freshHigh) {
			sev = High
		}
		add(Finding{c, FreshRelease, sev, fmt.Sprintf("published %s ago (%s)", humanAge(age), published.UTC().Format("2006-01-02 15:04 UTC"))})
	}
	if c.Added() {
		checkName(c, age, add)
	}
	switch p.Ecosystem {
	case lockfile.NPM:
		checkNPM(ctx, src, c, age, add, skip)
	case lockfile.Crates:
		checkCrate(ctx, src, c, pubErr != nil, add, skip)
	case lockfile.PyPI:
		checkPyPI(ctx, src, c, pubErr != nil, add, skip)
	}
}

// typosquatTargets is how many of an ecosystem's most-used names a new dependency is
// compared with. Beyond about a thousand, real packages one edit apart become common.
const typosquatTargets = 1000

// establishedName is the release age past which a lookalike name is probably a real,
// long-lived package (expresso, jslint) rather than a fresh squat.
const establishedName = 365 * 24 * time.Hour

func checkName(c diff.Change, age time.Duration, add addFunc) {
	l := popular.For(string(c.Package.Ecosystem))
	if l == nil {
		return
	}
	target, ok := l.Lookalike(c.Package.Name, typosquatTargets)
	if !ok {
		return
	}
	sev := Medium
	if age > establishedName {
		sev = Low
	}
	add(Finding{c, Typosquat, sev, fmt.Sprintf("new dependency whose name is one edit from %#q, one of the %d most-used %s packages: check it is the one you meant", target, typosquatTargets, c.Package.Ecosystem)})
}

// recentPublisher is the release age within which a publisher change is medium severity.
// An older release by a different maintainer is usually a handover, not a takeover.
const recentPublisher = 90 * 24 * time.Hour

func checkNPM(ctx context.Context, src Sources, c diff.Change, age time.Duration, add addFunc, skip skipFunc) {
	p := c.Package
	cur, err := src.NPMVersion(ctx, p.Name, p.Version)
	if err != nil {
		skip(c, "registry metadata: %s", reason(err))
		// The lockfile's own flag still says whether an install script runs.
		if p.InstallScript && (c.Added() || !c.FromPackage.InstallScript) {
			add(Finding{c, InstallScript, scriptSeverity(c), "runs an install script (from the lockfile's hasInstallScript flag)"})
		}
		return
	}
	var old registry.NPMVersion
	haveOld := false
	if !c.Added() && c.FromPackage.Source == "" {
		if old, err = src.NPMVersion(ctx, p.Name, c.From); err != nil {
			skip(c, "registry metadata for previous version %s: %s", c.From, reason(err))
		} else {
			haveOld = true
		}
	}
	// Without the previous version's metadata, the old lockfile's hasInstallScript flag is the baseline.
	comparable := c.Added() || haveOld || !c.FromPackage.InstallScript
	if d := scriptDiff(old.InstallScripts, cur.InstallScripts, comparable, c.Added()); d != "" {
		add(Finding{c, InstallScript, scriptSeverity(c), d})
	}
	if !haveOld {
		return
	}
	if old.Provenance && !cur.Provenance {
		add(Finding{c, ProvenanceDropped, High, fmt.Sprintf("%s had a provenance attestation; %s has none", c.From, p.Version)})
	}
	trusted := cur.Publisher == "GitHub Actions" && cur.Provenance
	if old.Publisher != "" && cur.Publisher != "" && old.Publisher != cur.Publisher && !trusted {
		sev := Medium
		if age > recentPublisher {
			sev = Low
		}
		add(Finding{c, PublisherChanged, sev, fmt.Sprintf("published by %#q; %s was published by %#q", cur.Publisher, c.From, old.Publisher)})
	}
}

// scriptSeverity: a script newly added to an existing package is the classic worm pattern.
func scriptSeverity(c diff.Change) Severity {
	if c.Added() {
		return Medium
	}
	return High
}

// scriptDiff describes new or changed install scripts. Without a trustworthy baseline
// (comparable false) only a newly added package's scripts are reported.
func scriptDiff(old, cur map[string]string, comparable, added bool) string {
	if !comparable || len(cur) == 0 {
		return ""
	}
	var parts []string
	for _, name := range []string{"preinstall", "install", "postinstall"} {
		cmd, ok := cur[name]
		if !ok {
			continue
		}
		switch prev, had := old[name]; {
		case added:
			parts = append(parts, fmt.Sprintf("runs %#q: %#q", name, cmd))
		case !had:
			parts = append(parts, fmt.Sprintf("%#q added: %#q", name, cmd))
		case prev != cmd:
			parts = append(parts, fmt.Sprintf("%#q changed: %#q -> %#q", name, prev, cmd))
		}
	}
	return strings.Join(parts, "; ")
}

func checkVulns(ctx context.Context, src Sources, cs []diff.Change, add addFunc, skip skipFunc) {
	if len(cs) == 0 {
		return
	}
	var qs []registry.Query
	for _, c := range cs {
		p := c.Package
		qs = append(qs, registry.Query{Ecosystem: string(p.Ecosystem), Name: p.Name, Version: p.Version})
		if !c.Added() {
			qs = append(qs, registry.Query{Ecosystem: string(p.Ecosystem), Name: p.Name, Version: c.From})
		}
	}
	vulns, err := src.Vulns(ctx, qs)
	if err != nil {
		for _, c := range cs {
			skip(c, "vulnerability lookup: %s", reason(err))
		}
		return
	}
	i := 0
	for _, c := range cs {
		cur := vulns[i]
		i++
		had := map[string]bool{}
		if !c.Added() {
			for _, v := range vulns[i] {
				had[v.ID] = true
				for _, a := range v.Aliases {
					had[a] = true
				}
			}
			i++
		}
		for _, v := range registry.Dedupe(cur) {
			if had[v.ID] || slices.ContainsFunc(v.Aliases, func(a string) bool { return had[a] }) {
				continue
			}
			sev, label := vulnSeverity(v)
			add(Finding{c, KnownVuln, sev, fmt.Sprintf("[%s](https://osv.dev/vulnerability/%s) (%s): %s", v.ID, v.ID, label, v.Summary)})
		}
	}
}

func vulnSeverity(v registry.Vuln) (Severity, string) {
	if v.Informational != "" { // RustSec: unmaintained, unsound, notice
		return Low, "informational: " + v.Informational
	}
	switch v.Severity {
	case "CRITICAL", "HIGH":
		return High, strings.ToLower(v.Severity)
	case "MODERATE", "MEDIUM":
		return Medium, strings.ToLower(v.Severity)
	case "LOW":
		return Low, "low"
	}
	return Medium, "unrated"
}

func reason(err error) string {
	if errors.Is(err, registry.ErrNotFound) {
		return "no record found (a private package, or not published there yet)"
	}
	return err.Error()
}

func humanAge(d time.Duration) string {
	switch {
	case d < 0:
		return "0h (clock skew)"
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
