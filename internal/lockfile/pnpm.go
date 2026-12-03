package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

// parsePNPM reads the top-level "packages:" map of pnpm-lock.yaml, lockfileVersion 5.x,
// 6.x and 9.x, line by line (no YAML library: lockrisk has no dependencies). Keys look like
//
//	9.x  chalk@5.4.1, '@types/node@22.0.0', left-pad@https://codeload.github.com/...
//	6.x  /chalk@5.4.1, /react-dom@18.2.0(react@18.2.0), '@codeload.github.com/...'
//	5.x  /chalk/5.4.1, /@types/node/22.0.0
//
// A "name:" or "version:" field under the key overrides the key (tarball and git entries).
func parsePNPM(data []byte) ([]Package, error) {
	var (
		version string
		out     []Package
		cur     *pnpmEntry
		inPkgs  bool
	)
	flush := func() {
		if cur != nil {
			if p, ok := cur.pkg(version); ok {
				out = append(out, p)
			}
		}
		cur = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \r")
		if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case indent == 0:
			flush()
			key, val, _ := strings.Cut(line, ":")
			if key == "lockfileVersion" {
				version = unquote(strings.TrimSpace(val))
			}
			inPkgs = key == "packages"
		case !inPkgs:
		case indent == 2:
			flush()
			key := unquote(strings.TrimSuffix(strings.TrimSpace(line), ":"))
			cur = &pnpmEntry{key: key}
		case indent == 4 && cur != nil:
			k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
			v = strings.TrimSpace(v)
			switch k {
			case "name":
				cur.name = unquote(v)
			case "version":
				cur.version = unquote(v)
			case "resolution":
				cur.resolution = v
			case "requiresBuild":
				cur.requiresBuild = v == "true"
			}
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if version == "" {
		return nil, fmt.Errorf("no lockfileVersion: not a pnpm lockfile")
	}
	if major, _, _ := strings.Cut(version, "."); major != "5" && major != "6" && major != "9" {
		return nil, fmt.Errorf("lockfileVersion %s is not supported (5.x, 6.x and 9.x are)", version)
	}
	return dedupe(out), nil
}

type pnpmEntry struct {
	key, name, version, resolution string
	requiresBuild                  bool
}

func (e *pnpmEntry) pkg(lockVersion string) (Package, bool) {
	key := strings.TrimPrefix(e.key, "/")
	if i := strings.IndexByte(key, '('); i > 0 { // peer-dependency suffix
		key = key[:i]
	}
	var name, ver string
	if strings.HasPrefix(lockVersion, "5") {
		if i := strings.LastIndexByte(key, '/'); i > 0 {
			name, ver = key[:i], key[i+1:]
			ver, _, _ = strings.Cut(ver, "_") // 5.x peer suffix: 18.2.0_react@18.2.0
		}
	} else if i := strings.IndexByte(key[min(1, len(key)):], '@'); i >= 0 {
		name, ver = key[:i+1], key[i+2:]
	}
	if e.name != "" {
		name = e.name
	}
	if e.version != "" {
		ver = e.version
	}
	p := Package{Ecosystem: NPM, Name: name, Version: ver, InstallScript: e.requiresBuild}
	switch res := e.resolution; {
	case strings.Contains(res, "type: directory"):
		return p, false // a local folder: the project's own code
	case strings.Contains(res, "tarball:"):
		p.Source = flowValue(res, "tarball")
	case strings.Contains(res, "type: git") || strings.Contains(res, "repo:"):
		p.Source = "git+" + flowValue(res, "repo") + "#" + flowValue(res, "commit")
	}
	if p.Source != "" && isRegistryTarball(p.Source) {
		p.Source = ""
	}
	if name == "" || ver == "" {
		return p, false
	}
	return p, true
}

// flowValue reads key's value from a YAML flow mapping such as {tarball: https://x, integrity: y}.
func flowValue(flow, key string) string {
	flow = strings.Trim(strings.TrimSpace(flow), "{}")
	for part := range strings.SplitSeq(flow, ", ") {
		if k, v, ok := strings.Cut(part, ": "); ok && strings.TrimSpace(k) == key {
			return unquote(strings.TrimSpace(v))
		}
	}
	return ""
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
