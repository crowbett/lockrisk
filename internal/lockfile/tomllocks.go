package lockfile

import (
	"regexp"
	"strings"
)

// Crates is OSV's ecosystem name for crates.io; PyPI is the Python Package Index.
const (
	Crates Ecosystem = "crates.io"
	PyPI   Ecosystem = "PyPI"
)

// parseCargo reads Cargo.lock. Packages without a source are workspace members.
func parseCargo(data []byte) ([]Package, error) {
	tables, err := tomlPackages(data)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, t := range tables {
		src := t["source"]
		if src == "" || t["name"] == "" || t["version"] == "" {
			continue
		}
		p := Package{Ecosystem: Crates, Name: t["name"], Version: t["version"]}
		switch {
		case src == "registry+https://github.com/rust-lang/crates.io-index", src == "sparse+https://index.crates.io/":
		case strings.HasPrefix(src, "registry+"), strings.HasPrefix(src, "sparse+"):
			p.Registry = src
		default: // git+https://...?rev=...#commit, path dependencies have no source
			p.Source = src
		}
		out = append(out, p)
	}
	return dedupe(out), nil
}

// parseUV reads uv.lock. Packages from the project itself (editable, virtual, path and
// directory sources) are skipped.
func parseUV(data []byte) ([]Package, error) {
	tables, err := tomlPackages(data)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, t := range tables {
		if t["name"] == "" || t["version"] == "" {
			continue
		}
		p := Package{Ecosystem: PyPI, Name: normalizePyPI(t["name"]), Version: t["version"]}
		switch {
		case t["source.registry"] != "":
			if !isPyPI(t["source.registry"]) {
				p.Registry = t["source.registry"]
			}
			p.SdistOnly = t["sdist.url"] != "" && (t["wheels"] == "" || t["wheels"] == "[]")
		case t["source.git"] != "":
			p.Source = "git+" + t["source.git"]
		case t["source.url"] != "":
			p.Source = t["source.url"]
		default:
			continue
		}
		out = append(out, p)
	}
	return dedupe(out), nil
}

// parsePoetry reads poetry.lock. A package with no [package.source] table comes from PyPI.
func parsePoetry(data []byte) ([]Package, error) {
	tables, err := tomlPackages(data)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, t := range tables {
		if t["name"] == "" || t["version"] == "" {
			continue
		}
		p := Package{Ecosystem: PyPI, Name: normalizePyPI(t["name"]), Version: t["version"]}
		switch t["source.type"] {
		case "":
		case "legacy":
			if !isPyPI(t["source.url"]) {
				p.Registry = t["source.url"]
			}
		case "git":
			p.Source = "git+" + t["source.url"] + "#" + t["source.resolved_reference"]
		case "url":
			p.Source = t["source.url"]
		default: // file, directory: local code
			continue
		}
		out = append(out, p)
	}
	return dedupe(out), nil
}

func isPyPI(index string) bool {
	return strings.TrimSuffix(index, "/") == "https://pypi.org/simple"
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// normalizePyPI applies PEP 503 name normalisation.
func normalizePyPI(name string) string {
	return strings.ToLower(pypiSeparators.ReplaceAllString(name, "-"))
}
