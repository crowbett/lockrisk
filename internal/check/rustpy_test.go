package check

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/crowbett/lockrisk/internal/diff"
	"github.com/crowbett/lockrisk/internal/lockfile"
	"github.com/crowbett/lockrisk/internal/registry"
)

func change(eco lockfile.Ecosystem, name, from, to string) diff.Change {
	c := diff.Change{Lockfile: "x.lock", Package: lockfile.Package{Ecosystem: eco, Name: name, Version: to}, From: from}
	if from != "" {
		c.FromPackage = lockfile.Package{Ecosystem: eco, Name: name, Version: from}
	}
	return c
}

func TestCratesAndPyPI(t *testing.T) {
	src := &fake{
		published: map[string]time.Time{},
		crates: map[string]registry.CrateVersion{
			"badcrate@0.2.1":  {Yanked: true},
			"goodcrate@1.0.1": {},
		},
		pypi: map[string]registry.PyPIVersion{
			"lib@1.0.0":    {HasWheel: true, HasSdist: true, File: "lib-1.0.0.tar.gz"},
			"lib@1.0.1":    {HasSdist: true, File: "lib-1.0.1.tar.gz"},
			"pulled@2.0.0": {Yanked: true, YankedReason: "broken wheel", HasWheel: true, File: "pulled-2.0.0-py3-none-any.whl"},
			"oldpkg@0.6.2": {HasSdist: true, File: "oldpkg-0.6.2.tar.gz"},
		},
		prov: map[string]bool{"lib@1.0.0/lib-1.0.0.tar.gz": true},
	}
	private := change(lockfile.PyPI, "internal-tool", "", "3.0.0")
	private.Package.Registry = "https://pypi.corp.example/simple"
	res := Run(context.Background(), cfg(), src, []diff.Change{
		change(lockfile.Crates, "badcrate", "0.2.0", "0.2.1"),
		change(lockfile.Crates, "goodcrate", "1.0.0", "1.0.1"),
		change(lockfile.PyPI, "lib", "1.0.0", "1.0.1"),
		change(lockfile.PyPI, "pulled", "", "2.0.0"),
		change(lockfile.PyPI, "oldpkg", "", "0.6.2"),
		private,
	})
	got := summary(res)
	for _, want := range []string{
		"high yanked badcrate@0.2.1: yanked from crates.io",
		"high provenance-dropped lib@1.0.1: 1.0.0 had a provenance attestation; 1.0.1 has none",
		"high yanked pulled@2.0.0: yanked from PyPI: broken wheel",
		"medium install-script lib@1.0.1: 1.0.0 shipped wheels; 1.0.1 ships only a source distribution",
		"low install-script oldpkg@0.6.2: only a source distribution",
		"unchecked internal-tool@3.0.0: comes from https://pypi.corp.example/simple, a registry lockrisk does not query",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "goodcrate@1.0.1: ") && !strings.Contains(got, "unchecked goodcrate@1.0.1: publish time") {
		t.Errorf("clean crate flagged:\n%s", got)
	}
}

func TestTyposquat(t *testing.T) {
	src := &fake{
		published: map[string]time.Time{
			"exppress@1.0.0": now.Add(-30 * 24 * time.Hour),
			"expresso@0.9.2": now.Add(-10 * 365 * 24 * time.Hour),
			"lodahs@2.0.0":   now.Add(-30 * 24 * time.Hour),
			"lodahs@2.0.1":   now.Add(-30 * 24 * time.Hour),
			"express@5.0.0":  now.Add(-30 * 24 * time.Hour),
		},
		npm: map[string]registry.NPMVersion{
			"exppress@1.0.0": {}, "expresso@0.9.2": {}, "lodahs@2.0.0": {}, "lodahs@2.0.1": {}, "express@5.0.0": {},
		},
		pypi: map[string]registry.PyPIVersion{"reqeusts@2.0.0": {HasWheel: true}},
	}
	src.published["reqeusts@2.0.0"] = now.Add(-2 * 24 * time.Hour)
	res := Run(context.Background(), cfg(), src, []diff.Change{
		change(lockfile.NPM, "exppress", "", "1.0.0"),
		change(lockfile.NPM, "expresso", "", "0.9.2"),
		change(lockfile.NPM, "lodahs", "2.0.0", "2.0.1"), // already in the lockfile: not new
		change(lockfile.NPM, "express", "", "5.0.0"),
		change(lockfile.PyPI, "reqeusts", "", "2.0.0"),
	})
	got := summary(res)
	for _, want := range []string{
		"medium typosquat exppress@1.0.0: new dependency whose name is one edit from `express`",
		"low typosquat expresso@0.9.2:",
		"medium typosquat reqeusts@2.0.0: new dependency whose name is one edit from `requests`, one of the 1000 most-used PyPI packages",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	for _, bad := range []string{"typosquat lodahs", "typosquat express@"} {
		if strings.Contains(got, bad) {
			t.Errorf("unexpected %q in\n%s", bad, got)
		}
	}
}

func TestRegistryChangedInformationalAndOneGapRow(t *testing.T) {
	src := &fake{
		published: map[string]time.Time{"internal-tool@3.1.0": old(), "paste@1.0.15": old()},
		pypi:      map[string]registry.PyPIVersion{"internal-tool@3.1.0": {HasWheel: true}},
		crates:    map[string]registry.CrateVersion{"paste@1.0.15": {}},
		vulns: map[string][]registry.Vuln{
			"paste@1.0.15": {{ID: "RUSTSEC-2024-0436", Summary: "paste - no longer maintained", Informational: "unmaintained"}},
		},
	}
	moved := change(lockfile.PyPI, "internal-tool", "3.0.0", "3.1.0")
	moved.FromPackage.Registry = "https://pypi.corp.example/simple"
	res := Run(context.Background(), cfg(), src, []diff.Change{
		moved,
		change(lockfile.Crates, "paste", "", "1.0.15"),
		change(lockfile.Crates, "ghost", "", "0.1.0"), // not in the index at all
	})
	got := summary(res)
	for _, want := range []string{
		"high registry-changed internal-tool@3.1.0: 3.0.0 came from https://pypi.corp.example/simple; 3.1.0 comes from the public registry",
		"low known-vuln paste@1.0.15: [RUSTSEC-2024-0436](https://osv.dev/vulnerability/RUSTSEC-2024-0436) (informational: unmaintained): paste - no longer maintained",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if n := strings.Count(got, "unchecked ghost@0.1.0"); n != 1 {
		t.Errorf("ghost has %d unchecked rows, want 1:\n%s", n, got)
	}
}
