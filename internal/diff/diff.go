// Package diff turns two parsed lockfiles into the package versions a change introduces.
package diff

import (
	"sort"

	"github.com/crowbett/lockrisk/internal/lockfile"
)

// Change is one package version that the new lockfile has and the old one did not.
type Change struct {
	Lockfile string
	Package  lockfile.Package
	// From is the version it replaces, or "" for a package that is new to the lockfile.
	From string
	// FromPackage is the old lockfile's entry for From (zero when From is "").
	FromPackage lockfile.Package
	// Alongside is set when From is still in the new lockfile: the change adds another
	// copy of the package next to it rather than replacing it.
	Alongside bool
}

// Added reports whether the package is new to the lockfile.
func (c Change) Added() bool { return c.From == "" }

// Result is what one lockfile's change introduces and removes.
type Result struct {
	Changes []Change
	// Removed counts package versions the old lockfile had and the new one does not.
	Removed int
}

// Compute compares two parses of one lockfile. For a version that is new, From is the
// highest old version of the same package below it, else the lowest old version (a downgrade).
func Compute(lockfilePath string, old, cur []lockfile.Package) Result {
	type name struct {
		eco  lockfile.Ecosystem
		name string
	}
	oldBy := map[name]map[string]lockfile.Package{}
	for _, p := range old {
		n := name{p.Ecosystem, p.Name}
		if oldBy[n] == nil {
			oldBy[n] = map[string]lockfile.Package{}
		}
		oldBy[n][ident(p)] = p
	}
	var res Result
	inNew := map[name]map[string]bool{}
	for _, p := range cur {
		n := name{p.Ecosystem, p.Name}
		if inNew[n] == nil {
			inNew[n] = map[string]bool{}
		}
		inNew[n][ident(p)] = true
	}
	for _, p := range cur {
		n := name{p.Ecosystem, p.Name}
		if _, had := oldBy[n][ident(p)]; had {
			continue
		}
		c := Change{Lockfile: lockfilePath, Package: p}
		if from, ok := previous(oldBy[n], p.Version); ok {
			c.From, c.FromPackage = from.Version, from
			c.Alongside = inNew[n][ident(from)]
		}
		res.Changes = append(res.Changes, c)
	}
	for n, vers := range oldBy {
		for v := range vers {
			if !inNew[n][v] {
				res.Removed++
			}
		}
	}
	sort.Slice(res.Changes, func(i, j int) bool {
		a, b := res.Changes[i].Package, res.Changes[j].Package
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return Compare(a.Version, b.Version) < 0
	})
	return res
}

// ident tells copies of one version apart by where they come from.
func ident(p lockfile.Package) string {
	return p.Version + "\x00" + p.Source + "\x00" + p.Registry
}

func previous(old map[string]lockfile.Package, v string) (lockfile.Package, bool) {
	var below, lowest lockfile.Package
	var haveBelow, haveLowest bool
	for _, p := range old {
		ov := p.Version
		// Ties between copies of one version break on origin, so the choice is stable.
		if Compare(ov, v) < 0 && (!haveBelow || Compare(ov, below.Version) > 0 || (ov == below.Version && ident(p) < ident(below))) {
			below, haveBelow = p, true
		}
		if !haveLowest || Compare(ov, lowest.Version) < 0 || (ov == lowest.Version && ident(p) < ident(lowest)) {
			lowest, haveLowest = p, true
		}
	}
	if haveBelow {
		return below, true
	}
	return lowest, haveLowest
}
