package lockfile

import (
	"encoding/json"
	"fmt"
	"strings"
)

type npmLock struct {
	LockfileVersion int                 `json:"lockfileVersion"`
	Packages        map[string]npmEntry `json:"packages"`
}

type npmEntry struct {
	Name             string `json:"name"`
	Version          string `json:"version"`
	Resolved         string `json:"resolved"`
	Link             bool   `json:"link"`
	HasInstallScript bool   `json:"hasInstallScript"`
}

// parseNPM reads the "packages" map of a lockfileVersion 2 or 3 package-lock.json.
// The root entry, workspace folders and links are skipped: they are the project's own code.
func parseNPM(data []byte) ([]Package, error) {
	var l npmLock
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if l.LockfileVersion < 2 || l.Packages == nil {
		return nil, fmt.Errorf("lockfileVersion %d is not supported: regenerate it with npm 7 or later (lockfileVersion 2 or 3)", l.LockfileVersion)
	}
	type key struct{ name, version string }
	byKey := map[key]int{}
	var out []Package
	for k, e := range l.Packages {
		i := strings.LastIndex(k, "node_modules/")
		if i < 0 || e.Link || e.Version == "" {
			continue
		}
		name := k[i+len("node_modules/"):]
		if e.Name != "" { // an alias: node_modules/<alias> installs package <name>
			name = e.Name
		}
		p := Package{Ecosystem: NPM, Name: name, Version: e.Version, InstallScript: e.HasInstallScript}
		if e.Resolved != "" && !isRegistryTarball(e.Resolved) {
			p.Source = e.Resolved
		}
		kk := key{name, e.Version}
		if j, ok := byKey[kk]; ok { // the same version nested in several places
			out[j].InstallScript = out[j].InstallScript || p.InstallScript
			if out[j].Source == "" {
				out[j].Source = p.Source
			}
			continue
		}
		byKey[kk] = len(out)
		out = append(out, p)
	}
	return out, nil
}

// isRegistryTarball matches registry tarball URLs (https://host/.../-/name-1.0.0.tgz),
// including private registries that mirror the npm layout.
func isRegistryTarball(u string) bool {
	return strings.HasPrefix(u, "https://") && strings.Contains(u, "/-/") && strings.HasSuffix(u, ".tgz")
}
