# Changelog

## v0.1.2 (2026-12-03)

- `registry-changed` signal: a Cargo or Python package that moves from a private index to the public registry (dependency confusion).
- RustSec informational notices (unmaintained, unsound) are rated low, not medium.
- Copies of one version from different places (crates.io and git) are checked separately; before, the git copy hid the registry copy's checks.
- A package version with many advisories gets one row listing them, critical first; JSON keeps every finding.
- The action uses the release binary on Windows runners too (it built from source there).
- A failed lookup is retried once per run and reported once. Lockfiles with a UTF-8 BOM parse.

## v0.1.1 (2026-12-03)

- A version added next to one that stays locked now reads "3.0.0 (beside 4.0.0)", not as a downgrade; JSON gains `"alongside": true`.
- Release binaries carry GitHub build provenance attestations (`gh attestation verify`).
- Security policy with private vulnerability reporting.

## v0.1.0 (2026-12-03)

First release.

- Lockfiles: npm (`package-lock.json`, `npm-shrinkwrap.json`, lockfileVersion 2 and 3), pnpm (`pnpm-lock.yaml` 5.x, 6.x, 9.x), yarn (`yarn.lock` classic and berry), Go (`go.sum`), Rust (`Cargo.lock`) and Python (`uv.lock`, `poetry.lock`).
- Signals: `fresh-release`, `install-script`, `provenance-dropped`, `publisher-changed`, `known-vuln`, `non-registry-source`, `yanked` and `typosquat`. See `docs/signals.md`.
- Sources: the npm registry, the Go module proxy, the crates.io sparse index, PyPI, deps.dev and OSV. All are keyless. Aliased advisories (GHSA, PYSEC, RUSTSEC, CVE) are reported once.
- Every check that could not run (a lookup failure, a private registry, the `--max-lookups` budget) is listed, and the headline says so.
- Markdown and JSON reports; exit status 1 when a finding reaches `--fail-on`.
- A composite GitHub Action that keeps one comment per pull request up to date and writes the job summary.
- Release binaries for Linux, macOS and Windows (amd64, arm64) with SHA-256 checksums. At a release tag the action downloads and verifies the binary instead of building from source.
