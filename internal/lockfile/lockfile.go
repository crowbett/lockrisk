// Package lockfile parses dependency lockfiles into a flat list of resolved packages.
package lockfile

import (
	"fmt"
	"sort"
	"strings"
)

// Ecosystem names match OSV's ecosystem strings.
type Ecosystem string

const (
	NPM Ecosystem = "npm"
	Go  Ecosystem = "Go"
)

// Package is one resolved package version in a lockfile.
type Package struct {
	Ecosystem Ecosystem
	Name      string
	Version   string
	// InstallScript is npm's hasInstallScript flag as recorded in the lockfile.
	InstallScript bool
	// GraphOnly marks a Go module whose go.sum lists only its go.mod hash: it is in the
	// module graph, but none of its code is built.
	GraphOnly bool
	// Source is set when the package does not come from a registry (git, tarball URL, file).
	Source string
	// Registry is set when the package comes from a registry other than the ecosystem's
	// public one (a private index or mirror), which lockrisk does not query.
	Registry string
	// SdistOnly marks a Python package locked with a source distribution and no wheels:
	// installing it runs its build backend.
	SdistOnly bool
}

// ID is name@version.
func (p Package) ID() string { return p.Name + "@" + p.Version }

var parsers = map[string]func([]byte) ([]Package, error){
	"package-lock.json":   parseNPM,
	"npm-shrinkwrap.json": parseNPM,
	"pnpm-lock.yaml":      parsePNPM,
	"yarn.lock":           parseYarn,
	"go.sum":              parseGoSum,
	"Cargo.lock":          parseCargo,
	"uv.lock":             parseUV,
	"poetry.lock":         parsePoetry,
}

// Supported reports whether the file's base name is a lockfile this package can parse.
func Supported(p string) bool {
	_, ok := parsers[base(p)]
	return ok
}

// base is the file name for slash- or backslash-separated paths: git reports slashes,
// Windows command lines use backslashes.
func base(p string) string {
	return p[strings.LastIndexAny(p, `/\`)+1:]
}

// dedupe merges entries for the same package version (nested copies in npm, peer variants
// in pnpm), keeping any install-script flag and non-registry source.
func dedupe(pkgs []Package) []Package {
	// Copies from different places (crates.io and a git repository, say) stay separate:
	// each is checked on its own terms.
	type key struct {
		eco                             Ecosystem
		name, version, source, registry string
	}
	at := map[key]int{}
	var out []Package
	for _, p := range pkgs {
		k := key{p.Ecosystem, p.Name, p.Version, p.Source, p.Registry}
		if j, ok := at[k]; ok {
			out[j].InstallScript = out[j].InstallScript || p.InstallScript
			out[j].SdistOnly = out[j].SdistOnly || p.SdistOnly
			continue
		}
		at[k] = len(out)
		out = append(out, p)
	}
	return out
}

// Parse parses a lockfile, choosing the format from its base name.
func Parse(p string, data []byte) ([]Package, error) {
	parse, ok := parsers[base(p)]
	if !ok {
		return nil, fmt.Errorf("%s: unsupported lockfile", p)
	}
	pkgs, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		return pkgs[i].Version < pkgs[j].Version
	})
	return pkgs, nil
}
