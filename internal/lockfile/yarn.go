package lockfile

import (
	"bufio"
	"bytes"
	"strings"
)

// parseYarn reads yarn.lock in both formats: classic (yarn 1, `version "1.0.0"`) and
// berry (yarn 2+, `version: 1.0.0` with a `resolution:` field and a __metadata block).
// Each entry is a top-level key listing the specifiers it satisfies, then indented fields.
func parseYarn(data []byte) ([]Package, error) {
	var (
		out []Package
		cur *yarnEntry
	)
	flush := func() {
		if cur != nil {
			if p, ok := cur.pkg(); ok {
				out = append(out, p)
			}
		}
		cur = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' {
			flush()
			key := strings.TrimSuffix(line, ":")
			if key != "__metadata" {
				cur = &yarnEntry{specs: key}
			}
			continue
		}
		if cur == nil || strings.HasPrefix(line, "    ") { // nested maps (dependencies...)
			continue
		}
		field := strings.TrimSpace(line)
		k, v, ok := strings.Cut(field, ": ") // berry
		if !ok {
			k, v, _ = strings.Cut(field, " ") // classic
		}
		v = unquote(strings.TrimSpace(v))
		switch k {
		case "version":
			cur.version = v
		case "resolved": // classic: the tarball URL
			cur.resolved = v
		case "resolution": // berry: name@protocol:reference
			cur.resolution = v
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return dedupe(out), nil
}

type yarnEntry struct {
	specs, version, resolved, resolution string
}

func (e *yarnEntry) pkg() (Package, bool) {
	if e.resolution != "" {
		return e.berry()
	}
	// Classic: the first specifier names the package: name@range or alias@npm:real@range.
	spec, _, _ := strings.Cut(e.specs, ",")
	spec = unquote(strings.TrimSpace(spec))
	name, rng := splitAt(spec)
	if real, ok := strings.CutPrefix(rng, "npm:"); ok {
		name, _ = splitAt(real)
	}
	p := Package{Ecosystem: NPM, Name: name, Version: e.version}
	if e.resolved != "" && !isRegistryTarball(e.resolved) {
		p.Source = e.resolved
	}
	if strings.HasPrefix(rng, "file:") || strings.HasPrefix(rng, "link:") {
		return p, false
	}
	return p, name != "" && e.version != ""
}

func (e *yarnEntry) berry() (Package, bool) {
	name, ref := splitAt(e.resolution)
	p := Package{Ecosystem: NPM, Name: name, Version: e.version}
	switch {
	case strings.HasPrefix(ref, "npm:"):
	case strings.HasPrefix(ref, "workspace:"), strings.HasPrefix(ref, "link:"), strings.HasPrefix(ref, "portal:"),
		strings.HasPrefix(ref, "patch:"): // patches sit beside the unpatched npm entry, which is checked
		return p, false
	default: // git, https tarballs, file: archives
		p.Source = ref
	}
	return p, name != "" && e.version != ""
}

// splitAt splits name@rest, allowing a leading @ for scoped names.
func splitAt(s string) (name, rest string) {
	if len(s) < 2 {
		return s, ""
	}
	i := strings.IndexByte(s[1:], '@')
	if i < 0 {
		return s, ""
	}
	return s[:i+1], s[i+2:]
}
