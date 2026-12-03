package check

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/crowbett/lockrisk/internal/diff"
	"github.com/crowbett/lockrisk/internal/lockfile"
	"github.com/crowbett/lockrisk/internal/registry"
)

var now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

type fake struct {
	npm       map[string]registry.NPMVersion // name@version
	published map[string]time.Time
	vulns     map[string][]registry.Vuln
	vulnErr   error
	crates    map[string]registry.CrateVersion
	pypi      map[string]registry.PyPIVersion
	prov      map[string]bool // name@version/file
}

func (f *fake) CrateVersion(_ context.Context, name, version string) (registry.CrateVersion, error) {
	v, ok := f.crates[name+"@"+version]
	if !ok {
		return v, registry.ErrNotFound
	}
	return v, nil
}

func (f *fake) PyPIVersion(_ context.Context, name, version string) (registry.PyPIVersion, error) {
	v, ok := f.pypi[name+"@"+version]
	if !ok {
		return v, registry.ErrNotFound
	}
	return v, nil
}

func (f *fake) PyPIProvenance(_ context.Context, name, version, file string) (bool, error) {
	return f.prov[name+"@"+version+"/"+file], nil
}

func (f *fake) NPMVersion(_ context.Context, name, version string) (registry.NPMVersion, error) {
	v, ok := f.npm[name+"@"+version]
	if !ok {
		return v, registry.ErrNotFound
	}
	return v, nil
}

func (f *fake) PublishedAt(_ context.Context, _, name, version string) (time.Time, error) {
	t, ok := f.published[name+"@"+version]
	if !ok {
		return t, registry.ErrNotFound
	}
	return t, nil
}

func (f *fake) Vulns(_ context.Context, qs []registry.Query) ([][]registry.Vuln, error) {
	if f.vulnErr != nil {
		return nil, f.vulnErr
	}
	out := make([][]registry.Vuln, len(qs))
	for i, q := range qs {
		out[i] = f.vulns[q.Name+"@"+q.Version]
	}
	return out, nil
}

func npmChange(name, from, to string) diff.Change {
	c := diff.Change{Lockfile: "package-lock.json", Package: lockfile.Package{Ecosystem: lockfile.NPM, Name: name, Version: to}, From: from}
	if from != "" {
		c.FromPackage = lockfile.Package{Ecosystem: lockfile.NPM, Name: name, Version: from}
	}
	return c
}

func old() time.Time { return now.AddDate(-1, 0, 0) }

func cfg() Config { return Config{MinAge: 7 * 24 * time.Hour, Now: now, Concurrency: 4} }

func summary(r Result) string {
	var b strings.Builder
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "%s %s %s: %s\n", f.Severity, f.Signal, f.Change.Package.ID(), f.Detail)
	}
	for _, u := range r.Unchecked {
		fmt.Fprintf(&b, "unchecked %s: %s\n", u.Change.Package.ID(), u.Reason)
	}
	return b.String()
}

func TestSignals(t *testing.T) {
	src := &fake{
		npm: map[string]registry.NPMVersion{
			"worm@1.0.0":     {Publisher: "alice", Provenance: true},
			"worm@1.0.1":     {Publisher: "mallory", InstallScripts: map[string]string{"postinstall": "node bundle.js"}},
			"calm@2.0.0":     {Publisher: "alice", Provenance: true},
			"calm@2.1.0":     {Publisher: "GitHub Actions", Provenance: true},
			"native@1.0.0":   {Publisher: "bob", InstallScripts: map[string]string{"postinstall": "node install.js"}},
			"native@1.1.0":   {Publisher: "bob", InstallScripts: map[string]string{"postinstall": "node install.js"}},
			"newdep@0.1.0":   {Publisher: "carol", InstallScripts: map[string]string{"install": "node-gyp rebuild"}},
			"lodash@4.17.15": {Publisher: "jdalton"},
			"handover@1.0.0": {Publisher: "jdalton"},
			"handover@2.0.0": {Publisher: "bnjmnt4n"},
			"lodash@4.17.21": {Publisher: "jdalton"},
		},
		published: map[string]time.Time{
			"worm@1.0.1":     now.Add(-5 * time.Hour),
			"calm@2.1.0":     now.Add(-5 * 24 * time.Hour),
			"native@1.1.0":   old(),
			"newdep@0.1.0":   old(),
			"lodash@4.17.21": old(),
			"handover@2.0.0": old(),
		},
		vulns: map[string][]registry.Vuln{
			"lodash@4.17.21": {{ID: "GHSA-old", Severity: "HIGH"}, {ID: "GHSA-new", Severity: "LOW", Summary: "x"}},
			"lodash@4.17.15": {{ID: "GHSA-old", Severity: "HIGH"}},
		},
	}
	changes := []diff.Change{
		npmChange("worm", "1.0.0", "1.0.1"),
		npmChange("calm", "2.0.0", "2.1.0"),
		npmChange("native", "1.0.0", "1.1.0"),
		npmChange("newdep", "", "0.1.0"),
		npmChange("lodash", "4.17.15", "4.17.21"),
		npmChange("handover", "1.0.0", "2.0.0"),
	}
	got := summary(Run(context.Background(), cfg(), src, changes))
	want := `high fresh-release worm@1.0.1: published 5h ago (2026-12-03 07:00 UTC)
high install-script worm@1.0.1: ` + "`postinstall` added: `node bundle.js`" + `
high provenance-dropped worm@1.0.1: 1.0.0 had a provenance attestation; 1.0.1 has none
medium fresh-release calm@2.1.0: published 5d ago (2026-11-28 12:00 UTC)
medium install-script newdep@0.1.0: ` + "runs `install`: `node-gyp rebuild`" + `
medium publisher-changed worm@1.0.1: published by ` + "`mallory`; 1.0.0 was published by `alice`" + `
low publisher-changed handover@2.0.0: published by ` + "`bnjmnt4n`; 1.0.0 was published by `jdalton`" + `
low known-vuln lodash@4.17.21: [GHSA-new](https://osv.dev/vulnerability/GHSA-new) (low): x
`
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestGapsAreReported(t *testing.T) {
	c := npmChange("private", "1.0.0", "1.1.0")
	c.Package.InstallScript = true
	g := diff.Change{Lockfile: "go.sum", Package: lockfile.Package{Ecosystem: lockfile.Go, Name: "example.com/m", Version: "v1.0.0", GraphOnly: true}}
	gitdep := npmChange("gitdep", "", "1.0.0")
	gitdep.Package.Source = "git+ssh://git@github.com/x/y.git"
	res := Run(context.Background(), cfg(), &fake{vulnErr: errors.New("osv down")}, []diff.Change{c, g, gitdep})
	got := summary(res)
	for _, want := range []string{
		"high install-script private@1.1.0: runs an install script (from the lockfile's hasInstallScript flag)",
		"medium non-registry-source gitdep@1.0.0: installed from `git+ssh://git@github.com/x/y.git`",
		"unchecked private@1.1.0: publish time: no record found",
		"unchecked private@1.1.0: registry metadata: no record found",
		"unchecked private@1.1.0: vulnerability lookup: osv down",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if res.GraphOnly != 1 || strings.Contains(got, "example.com/m") || strings.Contains(got, "unchecked gitdep") {
		t.Errorf("graph-only or non-registry change was looked up:\n%s", got)
	}
}

func TestLookupBudget(t *testing.T) {
	src := &fake{published: map[string]time.Time{}}
	var cs []diff.Change
	for i := range 5 {
		name := fmt.Sprintf("p%d", i)
		src.published[name+"@1.0.0"] = old()
		cs = append(cs, diff.Change{Lockfile: "go.sum", Package: lockfile.Package{Ecosystem: lockfile.Go, Name: name, Version: "1.0.0"}})
	}
	c := cfg()
	c.MaxLookups = 3
	res := Run(context.Background(), c, src, cs)
	if len(res.Findings) != 0 || len(res.Unchecked) != 2 || !strings.Contains(res.Unchecked[0].Reason, "--max-lookups 3") {
		t.Fatalf("got\n%s", summary(res))
	}
}

func TestParseSeverity(t *testing.T) {
	for _, s := range []string{"none", "low", "medium", "high"} {
		v, err := ParseSeverity(s)
		if err != nil || v.String() != s {
			t.Errorf("%s -> %v %v", s, v, err)
		}
	}
	if _, err := ParseSeverity("critical"); err == nil {
		t.Error("accepted critical")
	}
}
