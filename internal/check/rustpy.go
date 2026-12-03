package check

import (
	"context"
	"fmt"

	"github.com/crowbett/lockrisk/internal/diff"
	"github.com/crowbett/lockrisk/internal/registry"
)

// pubFailed: the publish-time lookup, which reads the same document, already failed and
// was recorded, so a second failure here adds no row.
func checkCrate(ctx context.Context, src Sources, c diff.Change, pubFailed bool, add addFunc, skip skipFunc) {
	v, err := src.CrateVersion(ctx, c.Package.Name, c.Package.Version)
	if err != nil {
		if !pubFailed {
			skip(c, "crates.io index: %s", reason(err))
		}
		return
	}
	if v.Yanked {
		add(Finding{c, Yanked, High, "yanked from crates.io: its authors withdrew it, often for a serious bug or a compromise"})
	}
}

func checkPyPI(ctx context.Context, src Sources, c diff.Change, pubFailed bool, add addFunc, skip skipFunc) {
	p := c.Package
	cur, err := src.PyPIVersion(ctx, p.Name, p.Version)
	if err != nil {
		if !pubFailed {
			skip(c, "PyPI metadata: %s", reason(err))
		}
		if p.SdistOnly && (c.Added() || !c.FromPackage.SdistOnly) {
			add(Finding{c, InstallScript, sdistSeverity(c), "only a source distribution (from the lockfile): installing it runs its build backend"})
		}
		return
	}
	if cur.Yanked {
		detail := "yanked from PyPI"
		if cur.YankedReason != "" {
			detail += ": " + cur.YankedReason
		}
		add(Finding{c, Yanked, High, detail})
	}
	var old registry.PyPIVersion
	haveOld := false
	if !c.Added() && c.FromPackage.Source == "" {
		if old, err = src.PyPIVersion(ctx, p.Name, c.From); err != nil {
			skip(c, "PyPI metadata for previous version %s: %s", c.From, reason(err))
		} else {
			haveOld = true
		}
	}
	if cur.HasSdist && !cur.HasWheel {
		switch {
		case c.Added():
			add(Finding{c, InstallScript, Low, "only a source distribution: installing it runs its build backend (setup.py)"})
		case haveOld && old.HasWheel:
			add(Finding{c, InstallScript, Medium, fmt.Sprintf("%s shipped wheels; %s ships only a source distribution, so installing it runs its build backend", c.From, p.Version)})
		}
	}
	if !haveOld || old.File == "" {
		return
	}
	oldProv, err := src.PyPIProvenance(ctx, p.Name, c.From, old.File)
	if err != nil {
		skip(c, "PyPI provenance for %s: %s", c.From, reason(err))
		return
	}
	if !oldProv {
		return
	}
	curProv := false
	if cur.File != "" {
		if curProv, err = src.PyPIProvenance(ctx, p.Name, p.Version, cur.File); err != nil {
			skip(c, "PyPI provenance: %s", reason(err))
			return
		}
	}
	if !curProv {
		add(Finding{c, ProvenanceDropped, High, fmt.Sprintf("%s had a provenance attestation; %s has none", c.From, p.Version)})
	}
}

func sdistSeverity(c diff.Change) Severity {
	if c.Added() {
		return Low
	}
	return Medium
}
