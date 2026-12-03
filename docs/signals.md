# Signals

lockrisk checks each package version a change adds or updates. Signal names are stable,
and they are the `signal` field in `--format json`.

| Signal | Severity | Ecosystems | Source |
|---|---|---|---|
| `fresh-release` | high under 72 h (or under `--min-age`, if that is shorter); medium under `--min-age` | npm, Go, Cargo, PyPI | deps.dev, falling back to the npm packument; the Go module proxy; the crates.io sparse index; the PyPI JSON API |
| `install-script` | npm: high when added to or changed in an existing package; medium on a new package. PyPI: medium when a version drops its wheels; low for a new sdist-only package | npm, PyPI | npm registry version document, falling back to the lockfile's `hasInstallScript` flag; PyPI file list |
| `provenance-dropped` | high | npm, PyPI | npm registry `dist.attestations`; PyPI integrity API (PEP 740) |
| `publisher-changed` | medium; low when the new version is over 90 days old | npm | npm registry `_npmUser` |
| `known-vuln` | the advisory's own rating: critical or high → high, moderate → medium, low → low, unrated → medium; RustSec informational notices (unmaintained, unsound) → low | npm, Go, Cargo, PyPI | OSV |
| `non-registry-source` | medium | npm, Cargo, PyPI | the lockfile's `resolved`, `resolution` or `source` field |
| `typosquat` | medium; low when the version is over a year old | npm, Cargo, PyPI | embedded lists of the most-used names (see `internal/popular`) |
| `registry-changed` | high | Cargo, PyPI | the lockfile's registry: the old version came from a private index, the new one from the public registry |
| `yanked` | high | Cargo, PyPI | crates.io sparse index `yanked`; PyPI `yanked` and `yanked_reason` |

## Why these

- **fresh-release.** Malicious versions are usually reported and pulled within days, so waiting
  out a short quarantine avoids most of them. That is the idea behind pnpm's `minimumReleaseAge`.
- **install-script.** `preinstall`, `install` and `postinstall` run on every developer machine
  and CI runner that installs the package. A script appearing in a patch release of a package
  that never had one is the classic worm pattern.
- **provenance-dropped.** A version built by a CI pipeline with npm provenance, followed by
  one without it, often means someone published from a stolen token instead of the pipeline.
- **publisher-changed.** Maintainers do change, but a new publisher on a fresh release is
  worth a look. A change to "GitHub Actions" with provenance (npm trusted publishing) is not reported.
- **known-vuln.** Only advisories that affect the new version and did not affect the version
  it replaces are reported, so an upgrade is not blamed for vulnerabilities it inherited.
- **non-registry-source.** git and tarball URLs bypass the registry, so none of the other
  checks can run on them.
- **typosquat.** A dependency new to the lockfile whose name is one edit (an insertion,
  deletion, substitution or swap of adjacent letters) or a separator change away from one of
  the 1000 most-used names in its ecosystem: `exppress`, `reqeusts`, `react_dom`. Names
  under five characters and names in the same npm scope are not compared. Measured on
  real packages ranked just below the lists' cutoff, about 0.3% (npm) to 0.6% (PyPI) of
  legitimate names match, and those are mostly old, so a version over a year old is low.
- **registry-changed.** An internal package that starts resolving from the public registry is
  the dependency-confusion attack: someone published a public package under your private name.
- **yanked.** Authors yank a release they want nobody to install: a broken build, a
  security bug, or a compromised upload. Locking one in is almost always a mistake.

On PyPI, `install-script` means the version ships only a source distribution, so installing
it runs its build backend (`setup.py`) on the machine. Advisories that alias one another
(a GHSA, its PYSEC copy, the CVE) are reported once, under the GHSA ID when there is one.
Packages from a private registry or mirror are listed under "checks could not run".

## What lockrisk does not claim

A clean report means none of these signals fired. It does not mean a package is safe.
Every check that could not run (a private package, a registry outage, or the
`--max-lookups` budget) is listed under "checks could not run", and the headline says so.
