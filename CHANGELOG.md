# Changelog

## v0.1.0 (2026-12-03)

- Release binaries for Linux, macOS and Windows (amd64, arm64) with SHA-256 checksums. At a release tag the action downloads and verifies the binary instead of building from source.
- Rust (`Cargo.lock`) and Python (`uv.lock`, `poetry.lock`), read from the crates.io sparse index and PyPI.
- `yanked` signal (crates.io, PyPI); PyPI provenance (PEP 740) and sdist-only checks; packages from private registries are reported as unchecked.
- `typosquat` signal: a new dependency named one edit from a top-1000 npm, PyPI or crates.io package. Lists are embedded and refreshed with `go generate ./internal/popular`.
- Aliased advisories (GHSA, PYSEC, CVE) are reported once; long advisory text is cut to its first sentence.
- pnpm (`pnpm-lock.yaml` 5.x, 6.x, 9.x) and yarn (`yarn.lock` classic and berry).
- First version: npm (`package-lock.json`, `npm-shrinkwrap.json`, lockfileVersion 2 and 3) and `go.sum`.
- Signals: `fresh-release`, `install-script`, `provenance-dropped`, `publisher-changed`, `known-vuln`, `non-registry-source`.
- Markdown and JSON reports; a composite GitHub Action that keeps one comment per pull request up to date.
